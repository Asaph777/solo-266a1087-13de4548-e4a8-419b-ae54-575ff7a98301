"""Kernel-module validation for ``lib/modules/<release>/`` entries.

The service treats file bodies as opaque blobs; when an order or a download
names a kernel ``release``, every ``.ko`` / ``.ko.gz`` module under
``lib/modules/<release>/`` must prove to be a real loadable module before the
order is committed (or the bytes are exported):

* 64-bit, little-endian, current-version ELF with ``e_type == ET_REL``;
* a fully in-bounds section header table and section-name string table,
  i.e. no truncated section headers, section names or section data;
* a single ``.modinfo`` section containing a unique ``name=`` record, a
  ``vermagic=`` record whose first word equals the release, and ``depends=``
  records that name only present modules without forming a cycle;
* ``.ko.gz`` members are gunzipped through a fixed-size buffer with a hard
  decompression ceiling, so a compression bomb cannot exhaust memory.

All ELF access uses seek + bounded ``read`` calls on the content-addressed
blob files: the peak extra memory is a handful of fixed-size buffers and does
not grow with module size or with the number of modules in a package.
"""

import os
import struct
import zlib

from .errors import RejectError

# ---- ELF constants -------------------------------------------------------
ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EV_CURRENT = 1
ET_REL = 1

EI_CLASS = 4
EI_DATA = 5
EI_VERSION = 6

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_STRTAB = 3
SHT_NOBITS = 8

SHN_UNDEF = 0
SHN_XINDEX = 0xFFFF

# e_ident(16) + e_type H + e_machine H + e_version I + e_entry Q + e_phoff Q
# + e_shoff Q + e_flags I + e_ehsize H + e_phentsize H + e_phnum H
# + e_shentsize H + e_shnum H + e_shstrndx H
_ELF64_EHDR = struct.Struct("<16sHHIQQQIHHHHHH")
assert _ELF64_EHDR.size == 64
# sh_name I sh_type I sh_flags Q sh_addr Q sh_offset Q sh_size Q
# sh_link I sh_info I sh_addralign Q sh_entsize Q
_ELF64_SHDR = struct.Struct("<IIQQQQIIQQ")
assert _ELF64_SHDR.size == 64

_GZ_WBITS = 16 + zlib.MAX_WBITS
_GZ_CHUNK = 64 * 1024
_READ_CHUNK = 64 * 1024
_MODINFO_RECORD_MAX = 64 * 1024
_MODINFO = b".modinfo"


def _add64(a, b):
    total = a + b
    if total > 0xFFFFFFFFFFFFFFFF or total < a:
        raise RejectError("elf_overflow", offset=a)
    return total


def _read_exact(f, size, what, path, offset):
    data = f.read(size)
    if len(data) != size:
        raise RejectError(
            "truncated_elf", offset=offset, path=path,
            detail=f"short read while expecting {what} ({size} bytes)",
        )
    return data


def _read_shdr(f, shoff, index, path):
    off = _add64(shoff, index * _ELF64_SHDR.size)
    f.seek(off)
    raw = _read_exact(f, _ELF64_SHDR.size, "section header", path, off)
    return _ELF64_SHDR.unpack(raw)


def _section_name(f, str_off, str_size, name_off, path):
    if name_off >= str_size:
        raise RejectError(
            "section_name_out_of_bounds", offset=str_off + name_off, path=path,
            detail="sh_name points past the section-name string table",
        )
    f.seek(_add64(str_off, name_off))
    # Section names are short NUL-terminated strings; cap the read at the
    # remaining table size, one bounded chunk at a time.
    remaining = str_size - name_off
    out = bytearray()
    while remaining:
        chunk = f.read(min(_READ_CHUNK, remaining))
        if not chunk:
            raise RejectError("truncated_elf",
                              offset=str_off + name_off + len(out), path=path)
        nul = chunk.find(b"\x00")
        if nul >= 0:
            out += chunk[:nul]
            return bytes(out)
        out += chunk
        remaining -= len(chunk)
    raise RejectError("section_name_unterminated",
                      offset=str_off + name_off, path=path)


def _parse_modinfo(f, section, release, path):
    """Stream the .modinfo section and validate name/vermagic/depends."""
    sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, \
        sh_info, sh_align, sh_entsize = section
    if sh_type == SHT_NOBITS:
        raise RejectError("modinfo_missing", path=path,
                          detail=".modinfo section occupies no file space")
    f.seek(sh_offset)
    remaining = sh_size
    carry = b""
    name = None
    vermagic = None
    depends = []
    seen_dep = set()
    name_count = 0
    vermagic_count = 0

    def handle_record(rec, rec_off):
        nonlocal name, vermagic, name_count, vermagic_count
        if len(rec) > _MODINFO_RECORD_MAX:
            raise RejectError("modinfo_record_too_long",
                              offset=sh_offset + rec_off, path=path)
        try:
            text = rec.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RejectError(
                "modinfo_decode_error", offset=sh_offset + rec_off + (
                    exc.start or 0), path=path, detail="non-UTF8 .modinfo record")
        if "=" not in text:
            raise RejectError("modinfo_bad_record",
                              offset=sh_offset + rec_off, path=path,
                              detail=f"record without '=': {text[:64]!r}")
        key, value = text.split("=", 1)
        if not key:
            raise RejectError("modinfo_bad_record",
                              offset=sh_offset + rec_off, path=path,
                              detail="empty .modinfo key")
        if key == "name":
            name_count += 1
            if name_count > 1:
                raise RejectError("duplicate_modinfo_name", path=path,
                                  detail=f"name={value!r} appears more than once")
            if not value:
                raise RejectError("modinfo_empty_name", path=path)
            name = value
        elif key == "vermagic":
            vermagic_count += 1
            if vermagic_count > 1:
                raise RejectError("duplicate_modinfo_vermagic", path=path,
                                  detail="vermagic appears more than once")
            if not value:
                raise RejectError("modinfo_empty_vermagic", path=path)
            vermagic = value
        elif key == "depends":
            for dep in value.split(","):
                dep = dep.strip()
                if dep and dep not in seen_dep:
                    seen_dep.add(dep)
                    depends.append(dep)

    record_start = 0
    while remaining:
        chunk = f.read(min(_READ_CHUNK, remaining))
        if not chunk:
            raise RejectError("truncated_elf",
                              offset=sh_offset + (sh_size - remaining),
                              path=path)
        remaining -= len(chunk)
        data = carry + chunk
        base = record_start          # section-relative offset of data[0]
        pos = 0
        while True:
            nul = data.find(b"\x00", pos)
            if nul < 0:
                # Retain the tail for the next pump; a record longer than the
                # cap is rejected instead of buffering without bound.
                carry = data[pos:]
                record_start = base + pos
                if len(carry) > _MODINFO_RECORD_MAX:
                    raise RejectError(
                        "modinfo_record_too_long",
                        offset=sh_offset + record_start, path=path)
                break
            handle_record(data[pos:nul], base + pos)
            pos = nul + 1
        else:  # pragma: no cover - defensive
            carry = b""
    if carry:
        # The section ends without a terminating NUL.
        raise RejectError("modinfo_unterminated",
                          offset=sh_offset + sh_size - len(carry), path=path)

    if name is None:
        raise RejectError("modinfo_missing_name", path=path,
                          detail=".modinfo has no name= record")
    if vermagic is None:
        raise RejectError("modinfo_missing_vermagic", path=path)
    first_word = vermagic.split(None, 1)[0]
    if first_word != release:
        raise RejectError(
            "vermagic_mismatch", path=path,
            detail=f"vermagic first word {first_word!r} != release {release!r}")
    return name, depends


def validate_elf(f, release, path):
    """Validate a seekable ELF module body.

    Returns ``(module_name, depends_list)`` or raises :class:`RejectError`
    with ``path`` and an absolute byte offset into the module.
    """
    f.seek(0)
    ident = _read_exact(f, 16, "ELF identification", path, 0)
    if ident[:4] != ELF_MAGIC:
        raise RejectError("bad_elf_magic", offset=0, path=path,
                          detail=f"got {ident[:4]!r}")
    if ident[EI_CLASS] != ELFCLASS64:
        raise RejectError("not_elf64", offset=EI_CLASS, path=path,
                          detail=f"EI_CLASS={ident[EI_CLASS]}")
    if ident[EI_DATA] != ELFDATA2LSB:
        raise RejectError("not_little_endian", offset=EI_DATA, path=path,
                          detail=f"EI_DATA={ident[EI_DATA]}")
    if ident[EI_VERSION] != EV_CURRENT:
        raise RejectError("bad_elf_version", offset=EI_VERSION, path=path,
                          detail=f"EI_VERSION={ident[EI_VERSION]}")

    rest = _read_exact(f, _ELF64_EHDR.size - 16, "ELF header", path, 16)
    (_ident, e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
     e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
     e_shstrndx) = _ELF64_EHDR.unpack(ident + rest)

    if e_type != ET_REL:
        raise RejectError("not_et_rel", offset=16, path=path,
                          detail=f"e_type={e_type}")
    if e_version != EV_CURRENT:
        raise RejectError("bad_elf_version", offset=20, path=path,
                          detail=f"e_version={e_version}")
    if e_ehsize != _ELF64_EHDR.size:
        raise RejectError("bad_elf_header", offset=52, path=path,
                          detail=f"e_ehsize={e_ehsize}")
    if e_shoff == 0 or e_shnum == 0:
        raise RejectError("missing_section_table", path=path)
    if e_shstrndx == SHN_XINDEX:
        # Extended section numbering (index stored in section 0) is never
        # used by kernel modules and is rejected rather than parsed.
        raise RejectError("unsupported_section_indexing", path=path)
    if e_shentsize != _ELF64_SHDR.size:
        raise RejectError("bad_section_entry_size", offset=58, path=path,
                          detail=f"e_shentsize={e_shentsize}")
    if e_shstrndx == SHN_UNDEF or e_shstrndx >= e_shnum:
        raise RejectError("bad_shstrndx", offset=62, path=path,
                          detail=f"e_shstrndx={e_shstrndx} shnum={e_shnum}")

    size = f.seek(0, os.SEEK_END)
    table_end = _add64(e_shoff, e_shnum * _ELF64_SHDR.size)
    if table_end > size:
        raise RejectError("section_table_truncated", offset=e_shoff,
                          path=path,
                          detail=f"section table ends at {table_end} > {size}")

    # Validate the section-name string table first so every sh_name can be
    # resolved without risking an out-of-bounds read.
    str_hdr = _read_shdr(f, e_shoff, e_shstrndx, path)
    (st_name, st_type, st_flags, st_addr, st_off, st_size, st_link,
     st_info, st_align, st_entsize) = str_hdr
    if st_type != SHT_STRTAB:
        raise RejectError("bad_shstrtab", offset=e_shoff, path=path,
                          detail=f"shstrtab section type={st_type}")
    if st_type != SHT_NOBITS and _add64(st_off, st_size) > size:
        raise RejectError("shstrtab_truncated", offset=st_off, path=path,
                          detail=f"name table ends at {st_off + st_size}"
                                 f" > {size}")

    modinfo_section = None
    for index in range(e_shnum):
        sh = _read_shdr(f, e_shoff, index, path)
        (sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size, sh_link,
         sh_info, sh_align, sh_entsize) = sh
        if sh_type == SHT_NOBITS:
            continue
        end = _add64(sh_off, sh_size)
        if end > size:
            raise RejectError(
                "section_out_of_bounds", offset=sh_off, path=path,
                detail=f"section {index} ends at {end} > file size {size}")
        name = _section_name(f, st_off, st_size, sh_name, path)
        if name == _MODINFO:
            if modinfo_section is not None:
                raise RejectError("duplicate_modinfo_section", path=path)
            modinfo_section = sh

    if modinfo_section is None:
        raise RejectError("modinfo_missing", path=path)
    return _parse_modinfo(f, modinfo_section, release, path)


def gunzip_to_temp(open_src, tmp_path, limit, path):
    """Stream a gzip member into ``tmp_path`` with a decompression ceiling.

    Returns the number of decompressed bytes.  Raises a :class:`RejectError`
    carrying the logical (decompressed) offset on any decode failure.  The
    source is a blob opened by the caller; the temp file is unlinked by the
    caller.
    """
    dec = zlib.decompressobj(_GZ_WBITS)
    produced = 0
    with open_src as src, open(tmp_path, "wb") as out:
        while True:
            comp = src.read(_GZ_CHUNK)
            if not comp:
                try:
                    tail = dec.flush()
                except zlib.error as exc:
                    raise RejectError("module_gzip_decode_error",
                                      offset=produced, path=path, detail=str(exc))
                if tail:
                    produced += len(tail)
                    if produced > limit:
                        raise RejectError(
                            "module_decompression_limit_exceeded",
                            offset=produced, path=path,
                            detail=f"limit {limit} bytes")
                    out.write(tail)
                if not dec.eof:
                    raise RejectError(
                        "module_gzip_truncated", offset=produced, path=path,
                        detail="gzip member ends before end of stream")
                return produced
            try:
                data = dec.decompress(comp)
            except zlib.error as exc:
                raise RejectError("module_gzip_decode_error",
                                  offset=produced, path=path, detail=str(exc))
            if data:
                produced += len(data)
                if produced > limit:
                    raise RejectError(
                        "module_decompression_limit_exceeded",
                        offset=produced, path=path,
                        detail=f"limit {limit} bytes")
                out.write(data)
            if dec.eof:
                # A module blob is a single gzip member; trailing bytes are
                # forbidden so a patched-in second stream cannot hide data.
                if dec.unused_data:
                    raise RejectError("module_gzip_trailing_data",
                                      offset=produced, path=path)
                try:
                    tail = dec.flush()
                except zlib.error as exc:
                    raise RejectError("module_gzip_decode_error",
                                      offset=produced, path=path, detail=str(exc))
                produced += len(tail)
                if produced > limit:
                    raise RejectError(
                        "module_decompression_limit_exceeded",
                        offset=produced, path=path,
                        detail=f"limit {limit} bytes")
                out.write(tail)
                return produced


def module_prefix(release):
    return f"lib/modules/{release}/"


def is_module_path(path, prefix):
    # ``prefix`` always ends in '/', so startswith already anchors the
    # release boundary (release="a" cannot match "lib/modules/a-evil/...").
    return (path.startswith(prefix)
            and (path.endswith(".ko") or path.endswith(".ko.gz")))


def _module_path_match(path):
    """Match ``lib/modules/<release>/...`` for any release; return release."""
    parts = path.split("/")
    if len(parts) < 4 or parts[0] != "lib" or parts[1] != "modules":
        return None
    release = parts[2]
    if not release:
        return None
    if not (path.endswith(".ko") or path.endswith(".ko.gz")):
        return None
    return release


def validate_manifest_modules(manifest, release, validate_blob):
    """Validate every module blob reachable from ``manifest``.

    With a concrete ``release`` only ``lib/modules/<release>/`` entries are
    considered; with ``release=None`` every ``lib/modules/*`` entry is
    validated (the vermagic release is then read from each entry path).

    ``validate_blob(path, blob_id)`` performs the ELF/gzip checks and returns
    ``(name, depends)``.  Returns a module index::

        {name: {"paths": [archive paths], "depends": [names],
                "blob_id": sha256}}

    Hardlink aliases (several paths, one blob) are validated once; two blobs
    publishing the same module name are rejected.
    """
    prefix = module_prefix(release) if release else None
    blob_results = {}
    index = {}

    def result_for(path, blob_id):
        if blob_id not in blob_results:
            blob_results[blob_id] = validate_blob(path, blob_id)
        return blob_results[blob_id]

    for entry in manifest:
        if entry.get("type") != "regular":
            continue
        path = entry["path"]
        if prefix is not None:
            if not is_module_path(path, prefix):
                continue
        elif _module_path_match(path) is None:
            continue
        name, depends = result_for(path, entry["blob_id"])
        record = index.get(name)
        if record is None:
            index[name] = {
                "paths": [path],
                "depends": list(depends),
                "blob_id": entry["blob_id"],
            }
        else:
            if record["blob_id"] != entry["blob_id"]:
                raise RejectError(
                    "duplicate_module_name", path=path,
                    detail=f"module name {name!r} already published by "
                           f"{record['paths'][0]} with a different body")
            if path not in record["paths"]:
                record["paths"].append(path)

    check_dependency_graph(index)
    return index


def check_dependency_graph(index):
    """Reject missing dependencies and dependency cycles (iterative DFS)."""
    for name, record in index.items():
        for dep in record["depends"]:
            if dep not in index:
                raise RejectError(
                    "module_dependency_missing",
                    path=record["paths"][0],
                    detail=f"module {name!r} depends on missing {dep!r}")
    # WHITE / GREY / BLACK iterative DFS; the stack holds (name, edge cursor).
    WHITE, GREY, BLACK = 0, 1, 2
    color = {name: WHITE for name in index}
    for root in index:
        if color[root] != WHITE:
            continue
        stack = [(root, 0)]
        color[root] = GREY
        while stack:
            node, cursor = stack[-1]
            deps = index[node]["depends"]
            if cursor < len(deps):
                dep = deps[cursor]
                stack[-1] = (node, cursor + 1)
                if color[dep] == GREY:
                    cycle = [n for n, _ in stack] + [dep]
                    raise RejectError(
                        "module_dependency_cycle",
                        path=index[dep]["paths"][0],
                        detail=" -> ".join(cycle))
                if color[dep] == WHITE:
                    color[dep] = GREY
                    stack.append((dep, 0))
            else:
                color[node] = BLACK
                stack.pop()


def dependency_closure(index, requested):
    """Return the set of module names reachable from ``requested``."""
    kept = set()
    stack = list(requested)
    while stack:
        name = stack.pop()
        if name in kept:
            continue
        kept.add(name)
        stack.extend(index[name]["depends"])
    return kept

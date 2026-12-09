"""Builders for minimal ELF64 little-endian ET_REL kernel modules.

Test-only helper: produces the smallest structurally valid module the
service accepts (ELF header + .modinfo + .text + section-name table +
section header table), plus mutation helpers for every rejection path.
"""

import gzip
import io
import struct

ELFCLASS64 = 2
ELFDATA2LSB = 1
EV_CURRENT = 1
ET_REL = 1
EM_X86_64 = 62

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_STRTAB = 3

_EHDR = struct.Struct("<16sHHIQQQIHHHHHH")
_SHDR = struct.Struct("<IIQQQQIIQQ")


def modinfo_bytes(name, vermagic, depends=(), extra=()):
    records = [f"name={name}", f"vermagic={vermagic}"]
    for dep in depends:
        records.append(f"depends={dep}")
    records.extend(extra)
    return b"".join(r.encode() + b"\x00" for r in records)


def elf_module(name="mymod", release="6.1.0-test", depends=(),
               modinfo_extra=(), text=b"\x90", ident_overrides=None,
               header_overrides=None, truncate=0, shdr_overrides=None,
               shstrtab_overrides=None, modinfo_overrides=None):
    """Assemble a minimal valid ELF64-LE ET_REL module in a bytearray."""
    modinfo = modinfo_bytes(name, f"{release} SMP mod_unload ",
                            depends=depends, extra=modinfo_extra)
    if modinfo_overrides is not None:
        modinfo = modinfo_overrides
    shstr = b"\x00.modinfo\x00.shstrtab\x00.text\x00"
    name_modinfo = 1
    name_shstrtab = 10
    name_text = 21

    ehsize = _EHDR.size
    off_modinfo = ehsize
    off_text = off_modinfo + len(modinfo)
    # Keep every section offset 4-aligned like a real assembler output, so
    # the module also works as a cpio body with 4-byte padding.
    text_pad = (-len(text)) % 4
    off_text += text_pad
    off_shstr = off_text + len(text)
    shoff = off_shstr + len(shstr)
    shnum = 4
    shentsize = _SHDR.size

    ident = bytearray(b"\x7fELF")
    ident.append(ELFCLASS64)
    ident.append(ELFDATA2LSB)
    ident.append(EV_CURRENT)
    ident += b"\x00" * 9
    if ident_overrides:
        for idx, value in ident_overrides.items():
            ident[idx] = value
    ident = bytes(ident)

    shdrs = [
        (0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0),
        (name_modinfo, SHT_PROGBITS, 0, 0, off_modinfo, len(modinfo),
         0, 0, 1, 0),
        (name_shstrtab, SHT_STRTAB, 0, 0, off_shstr, len(shstr),
         0, 0, 1, 0),
        (name_text, SHT_PROGBITS, 0, 0, off_text, len(text),
         0, 0, 1, 0),
    ]
    if shdr_overrides:
        for idx, fields in shdr_overrides.items():
            base = list(shdrs[idx])
            for field_idx, value in fields.items():
                base[field_idx] = value
            shdrs[idx] = tuple(base)

    header = [
        ident, ET_REL, EM_X86_64, EV_CURRENT, 0, 0, shoff, 0,
        ehsize, 0, 0, shentsize, shnum, 2,
    ]
    if header_overrides:
        for idx, value in header_overrides.items():
            header[idx] = value

    blob = bytearray()
    blob += _EHDR.pack(*header)
    blob += modinfo
    blob += b"\x00" * text_pad
    blob += text
    blob += shstr if shstrtab_overrides is None else shstrtab_overrides
    for sh in shdrs:
        blob += _SHDR.pack(*sh)
    if truncate:
        blob = blob[:-truncate] if truncate < len(blob) else bytearray()
    return bytes(blob)


def gz(data):
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as f:
        f.write(data)
    return buf.getvalue()

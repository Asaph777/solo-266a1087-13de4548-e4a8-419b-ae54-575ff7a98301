"""Unit tests for the kernel-module ELF/gzip/modinfo validators.

Run with:  python -I -m unittest tests.test_elfmod -v
"""

import gzip
import io
import os
import shutil
import tempfile
import unittest

from tests import elf_builder as eb
from app import elfmod
from app.errors import RejectError

RELEASE = "6.1.0-test"
PATH = f"lib/modules/{RELEASE}/mymod.ko"


def validate(blob, release=RELEASE, path=PATH):
    return elfmod.validate_elf(io.BytesIO(blob), release, path)


class ElfValidationTests(unittest.TestCase):
    def test_minimal_module_passes(self):
        blob = eb.elf_module(name="mymod", release=RELEASE,
                            depends=("dep1", "dep2"))
        name, deps = validate(blob)
        self.assertEqual(name, "mymod")
        self.assertEqual(deps, ["dep1", "dep2"])

    def test_real_elf_header_layout_accepted(self):
        # The synthesized module must look like a genuine ELF64 LE ET_REL:
        # sanity-check the bytes independently of the service parser.
        blob = eb.elf_module()
        self.assertEqual(blob[:4], b"\x7fELF")
        self.assertEqual(blob[4], 2)   # ELFCLASS64
        self.assertEqual(blob[5], 1)   # ELFDATA2LSB
        self.assertEqual(int.from_bytes(blob[16:18], "little"), 1)  # ET_REL

    def test_bad_magic_reports_offset_zero(self):
        blob = eb.elf_module(ident_overrides={0: ord("X")})
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "bad_elf_magic")
        self.assertEqual(cm.exception.offset, 0)
        self.assertEqual(cm.exception.path, PATH)

    def test_not_elf64_rejected(self):
        blob = eb.elf_module(ident_overrides={4: 1})
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "not_elf64")
        self.assertEqual(cm.exception.offset, 4)

    def test_big_endian_rejected(self):
        blob = eb.elf_module(ident_overrides={5: 2})
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "not_little_endian")

    def test_bad_ident_version_rejected(self):
        blob = eb.elf_module(ident_overrides={6: 0})
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "bad_elf_version")

    def test_et_exec_rejected(self):
        blob = eb.elf_module(header_overrides={1: 2})  # ET_EXEC
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "not_et_rel")

    def test_missing_section_table_rejected(self):
        blob = eb.elf_module(header_overrides={6: 0})  # e_shoff = 0
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "missing_section_table")

    def test_truncated_section_table_rejected(self):
        # Drop the final section header (64 bytes): the table now runs past EOF.
        blob = eb.elf_module(truncate=64)
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "section_table_truncated")

    def test_bad_shstrndx_rejected(self):
        blob = eb.elf_module(header_overrides={13: 99})
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "bad_shstrndx")

    def test_shstrtab_wrong_type_rejected(self):
        # Section 2 is referenced by e_shstrndx; change its type to PROGBITS.
        blob = eb.elf_module(shdr_overrides={2: {1: eb.SHT_PROGBITS}})
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "bad_shstrtab")

    def test_shstrtab_out_of_bounds_rejected(self):
        blob = eb.elf_module(shdr_overrides={2: {5: 0xFFFFFFFF, 4: 0}})
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "shstrtab_truncated")

    def test_section_name_out_of_bounds_rejected(self):
        # .modinfo's sh_name points past the string table.
        blob = eb.elf_module(shdr_overrides={1: {0: 9999}})
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "section_name_out_of_bounds")

    def test_section_data_out_of_bounds_rejected(self):
        blob = eb.elf_module(shdr_overrides={3: {5: 0x7FFFFFFF}})
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "section_out_of_bounds")
        self.assertIsNotNone(cm.exception.offset)

    def test_modinfo_section_missing_rejected(self):
        # Point the .modinfo section's name at ".text" so no section actually
        # carries the .modinfo name (the string table stays intact).
        blob = eb.elf_module(shdr_overrides={1: {0: 21}})
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "modinfo_missing")

    def test_duplicate_modinfo_section_rejected(self):
        # Make .text also carry the .modinfo name.
        blob = eb.elf_module(shdr_overrides={3: {0: 1}})
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "duplicate_modinfo_section")


class ModinfoTests(unittest.TestCase):
    def test_vermagic_mismatch_reports_path(self):
        blob = eb.elf_module(release="7.9.9-wrong")
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "vermagic_mismatch")
        self.assertEqual(cm.exception.path, PATH)
        self.assertIn(RELEASE, cm.exception.detail)

    def test_vermagic_first_word_only(self):
        # Extra SMP/mod_unload suffixes are fine; the first word is compared.
        blob = eb.elf_module(
            modinfo_overrides=eb.modinfo_bytes(
                "m", f"{RELEASE} SMP preempt mod_unload "))
        name, _ = validate(blob)
        self.assertEqual(name, "m")

    def test_missing_name_rejected(self):
        blob = eb.elf_module(modinfo_overrides=eb.modinfo_bytes(
            "ignored", RELEASE, extra=()).replace(b"name=ignored\x00", b""))
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "modinfo_missing_name")

    def test_duplicate_name_rejected(self):
        mi = eb.modinfo_bytes("m", RELEASE) + b"name=other\x00"
        blob = eb.elf_module(modinfo_overrides=mi)
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "duplicate_modinfo_name")

    def test_duplicate_vermagic_rejected(self):
        mi = (eb.modinfo_bytes("m", RELEASE)
              + f"vermagic={RELEASE} x\x00".encode())
        blob = eb.elf_module(modinfo_overrides=mi)
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "duplicate_modinfo_vermagic")

    def test_record_without_equals_rejected(self):
        mi = eb.modinfo_bytes("m", RELEASE) + b"brokenrecord\x00"
        blob = eb.elf_module(modinfo_overrides=mi)
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "modinfo_bad_record")

    def test_unterminated_modinfo_rejected_with_offset(self):
        mi = eb.modinfo_bytes("m", RELEASE)
        blob = eb.elf_module(
            modinfo_overrides=mi[:-1],
            shdr_overrides={1: {5: len(mi) - 1}})
        with self.assertRaises(RejectError) as cm:
            validate(blob)
        self.assertEqual(cm.exception.reason, "modinfo_unterminated")
        self.assertIsNotNone(cm.exception.offset)

    def test_depends_merged_and_deduped(self):
        mi = (eb.modinfo_bytes("m", RELEASE)
              + b"depends=a,b\x00" + b"depends=b,c\x00")
        blob = eb.elf_module(modinfo_overrides=mi)
        _, deps = validate(blob)
        self.assertEqual(deps, ["a", "b", "c"])


class GzipTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="elf-gzip-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _gunzip(self, data, limit=1 << 20, path="m.ko.gz"):
        src = os.path.join(self.tmp, "in.gz")
        dst = os.path.join(self.tmp, "out.bin")
        with open(src, "wb") as f:
            f.write(data)
        with open(src, "rb") as f:
            n = elfmod.gunzip_to_temp(f, dst, limit, path)
        with open(dst, "rb") as f:
            return n, f.read()

    def test_gunzip_roundtrip(self):
        plain = eb.elf_module(name="gzmod", release=RELEASE)
        n, out = self._gunzip(eb.gz(plain))
        self.assertEqual(n, len(plain))
        self.assertEqual(out, plain)

    def test_decompression_bomb_rejected_with_offset(self):
        plain = b"A" * 100_000
        with self.assertRaises(RejectError) as cm:
            self._gunzip(eb.gz(plain), limit=4096)
        self.assertEqual(cm.exception.reason,
                         "module_decompression_limit_exceeded")
        self.assertIsNotNone(cm.exception.offset)
        self.assertEqual(cm.exception.path, "m.ko.gz")

    def test_truncated_gzip_rejected(self):
        data = eb.gz(eb.elf_module())
        with self.assertRaises(RejectError) as cm:
            self._gunzip(data[:-8])
        self.assertIn(cm.exception.reason,
                      ("module_gzip_truncated", "module_gzip_decode_error"))
        self.assertIsNotNone(cm.exception.offset)

    def test_corrupt_gzip_rejected_with_offset(self):
        data = bytearray(eb.gz(eb.elf_module()))
        data[20] ^= 0xFF
        with self.assertRaises(RejectError) as cm:
            self._gunzip(bytes(data))
        self.assertEqual(cm.exception.reason, "module_gzip_decode_error")
        self.assertIsNotNone(cm.exception.offset)

    def test_trailing_gzip_member_rejected(self):
        plain = eb.elf_module()
        data = eb.gz(plain) + eb.gz(plain)
        with self.assertRaises(RejectError) as cm:
            self._gunzip(data)
        self.assertEqual(cm.exception.reason, "module_gzip_trailing_data")

    def test_gz_module_validates_end_to_end(self):
        plain = eb.elf_module(name="gzmod", release=RELEASE)
        _, out = self._gunzip(eb.gz(plain))
        name, deps = elfmod.validate_elf(
            io.BytesIO(out), RELEASE,
            f"lib/modules/{RELEASE}/gzmod.ko.gz")
        self.assertEqual(name, "gzmod")


class ManifestIndexTests(unittest.TestCase):
    def _entry(self, path, blob_id, name, deps=()):
        return {"type": "regular", "path": path, "blob_id": blob_id,
                "carrier": True, "group": None, "nlink": 1}

    def test_hardlink_aliases_validate_once_and_share_record(self):
        calls = []

        def validate_blob(path, blob_id):
            calls.append((path, blob_id))
            return "shared", []

        manifest = [
            self._entry(f"lib/modules/{RELEASE}/a.ko", "B1", "shared"),
            self._entry(f"lib/modules/{RELEASE}/a-alias.ko", "B1",
                        "shared"),
        ]
        index = elfmod.validate_manifest_modules(
            manifest, RELEASE, validate_blob)
        self.assertEqual(len(calls), 1)  # one blob -> one validation
        self.assertEqual(index["shared"]["paths"],
                         [f"lib/modules/{RELEASE}/a.ko",
                          f"lib/modules/{RELEASE}/a-alias.ko"])
        self.assertEqual(index["shared"]["depends"], [])

    def test_two_blobs_same_name_rejected(self):
        def validate_blob(path, blob_id):
            return "dup", []

        manifest = [
            self._entry(f"lib/modules/{RELEASE}/x.ko", "B1", "dup"),
            self._entry(f"lib/modules/{RELEASE}/y.ko", "B2", "dup"),
        ]
        with self.assertRaises(RejectError) as cm:
            elfmod.validate_manifest_modules(
                manifest, RELEASE, validate_blob)
        self.assertEqual(cm.exception.reason, "duplicate_module_name")
        self.assertEqual(cm.exception.path,
                         f"lib/modules/{RELEASE}/y.ko")

    def test_non_module_and_other_release_entries_skipped(self):
        seen = []

        def validate_blob(path, blob_id):
            seen.append(path)
            return "m", []

        manifest = [
            {"type": "directory", "path": "lib/modules"},
            self._entry("etc/hosts", "B0", "x"),
            self._entry(f"lib/modules/{RELEASE}/m.ko", "B1", "m"),
            self._entry("lib/modules/other/n.ko", "B2", "n"),
            self._entry(f"lib/modules/{RELEASE}/notes.txt", "B3", "t"),
        ]
        index = elfmod.validate_manifest_modules(
            manifest, RELEASE, validate_blob)
        self.assertEqual(set(index), {"m"})
        self.assertEqual(seen, [f"lib/modules/{RELEASE}/m.ko"])


class DependencyGraphTests(unittest.TestCase):
    def _index(self, graph):
        return {
            name: {"paths": [f"lib/modules/{RELEASE}/{name}.ko"],
                   "depends": list(deps), "blob_id": f"blob-{name}"}
            for name, deps in graph.items()}

    def test_missing_dependency_rejected_with_path(self):
        index = self._index({"a": ["ghost"]})
        with self.assertRaises(RejectError) as cm:
            elfmod.check_dependency_graph(index)
        self.assertEqual(cm.exception.reason, "module_dependency_missing")
        self.assertIn("a.ko", cm.exception.path)

    def test_self_cycle_rejected(self):
        index = self._index({"a": ["a"]})
        with self.assertRaises(RejectError) as cm:
            elfmod.check_dependency_graph(index)
        self.assertEqual(cm.exception.reason, "module_dependency_cycle")

    def test_multi_node_cycle_rejected(self):
        index = self._index({"a": ["b"], "b": ["c"], "c": ["a"]})
        with self.assertRaises(RejectError) as cm:
            elfmod.check_dependency_graph(index)
        self.assertEqual(cm.exception.reason, "module_dependency_cycle")
        self.assertIn("->", cm.exception.detail)

    def test_diamond_dag_accepted_and_closure_complete(self):
        index = self._index(
            {"top": ["l", "r"], "l": ["base"], "r": ["base"], "base": []})
        elfmod.check_dependency_graph(index)
        kept = elfmod.dependency_closure(index, ["top"])
        self.assertEqual(kept, {"top", "l", "r", "base"})

    def test_closure_dedupes_shared_dependency(self):
        index = self._index({"a": ["c"], "b": ["c"], "c": []})
        kept = elfmod.dependency_closure(index, ["a", "b"])
        self.assertEqual(kept, {"a", "b", "c"})


if __name__ == "__main__":
    unittest.main()

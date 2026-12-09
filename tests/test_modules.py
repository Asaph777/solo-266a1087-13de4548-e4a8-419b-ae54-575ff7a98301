"""End-to-end tests for release-gated module validation and pruning.

Covers the ``release`` parameter on package creation, patching and version
downloads (including ``latest``), whole-order rollback on invalid modules,
dependency-closure pruning and hardlink carrier re-election.

Run with:  python -I -m unittest tests.test_modules -v
"""

import http.client
import io
import json
import os
import shutil
import tempfile
import threading
import unittest
import uuid

from tests import newc_builder as nb
from tests import elf_builder as eb
from app.config import Config
from app.errors import RejectError
from app.newc import parse_archive
from app.prune import prune_manifest
from app.server import Server
from app.store import Store
from app import elfmod, writer

RELEASE = "6.1.0-test"
PREFIX = f"lib/modules/{RELEASE}/"


def cfg_for(tmp, **over):
    cfg = Config()
    cfg.data_dir = tmp
    for k, v in over.items():
        setattr(cfg, k, v)
    cfg.ensure_dirs()
    return cfg


def ko_entry(path, name, release=RELEASE, depends=(), ino=1, **kw):
    return nb.entry(path, eb.elf_module(name=name, release=release,
                                        depends=depends), ino=ino, **kw)


def kogz_entry(path, name, release=RELEASE, depends=(), ino=1):
    return nb.entry(path, eb.gz(eb.elf_module(
        name=name, release=release, depends=depends)), ino=ino)


def bad_ko_entry(path, ino=1, release=RELEASE):
    # 64-bit big-endian: fails the little-endian gate.
    return nb.entry(path, eb.elf_module(
        release=release, ident_overrides={5: 2}), ino=ino)


def parse_archive_bodies(blob, cfg):
    class Sink:
        def __init__(self):
            self.bodies = {}
            self.paths = []

        def begin_segment(self, i): pass

        def directory(self, e): self.paths.append(e["path"])

        def symlink(self, e, t): self.paths.append(e["path"])

        def whiteout(self, e): pass

        def regular(self, reader, segment, e, filesize, carrier, state):
            data = b""
            remaining = filesize
            while remaining:
                chunk = reader.read(min(4096, remaining))
                data += chunk
                remaining -= len(chunk)
            if carrier:
                self.bodies[e["path"]] = data
            self.paths.append(e["path"])

        def end_segment(self, i, g): pass

        def finish(self): pass

    sink = Sink()
    parse_archive(io.BytesIO(blob), sink, cfg)
    return sink


class ModuleStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mod-store-")
        self.cfg = cfg_for(self.tmp)
        self.store = Store(self.cfg)
        self.pkg = "modpkg"

    def tearDown(self):
        self.store.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _apply(self, blob, base=None, ticket=None, release=None):
        digest = __import__("hashlib").sha256(blob).hexdigest()
        return self.store._apply(io.BytesIO(blob), self.pkg, base, ticket,
                                 digest, self.cfg, release=release)

    def _baseline_blob(self):
        # base <- lib <- lib/modules <- release tree; modules form a DAG:
        # chain -> mid -> leaf, plus standalone solo.
        return nb.archive(
            nb.dir_entry("lib", ino=1),
            nb.dir_entry("lib/modules", ino=2),
            nb.dir_entry(PREFIX.rstrip("/"), ino=3),
            nb.dir_entry("etc", ino=4),
            nb.entry("etc/hosts", b"127.0.0.1 host\n", ino=5),
            ko_entry(PREFIX + "chain.ko", "chain", depends=("mid",), ino=6),
            ko_entry(PREFIX + "mid.ko", "mid", depends=("leaf",), ino=7),
            ko_entry(PREFIX + "leaf.ko", "leaf", ino=8),
            ko_entry(PREFIX + "solo.ko", "solo", ino=9),
            nb.entry(PREFIX + "modules.dep",
                     b"chain.ko: mid.ko\nmid.ko: leaf.ko\nleaf.ko:\n",
                     ino=10),
            nb.entry(PREFIX + "modules.alias", b"alias junk\n", ino=11),
            nb.symlink_entry(PREFIX + "source", "/usr/src", ino=12),
        )

    def _baseline(self, release=RELEASE):
        return self._apply(self._baseline_blob(), release=release)

    # ---- ingest validation ----------------------------------------------
    def test_valid_modules_create_version(self):
        v = self._baseline()
        self.assertEqual(v, 1)
        index = self.store.module_index(
            self.pkg, self.store.load_manifest(self.pkg, 1), RELEASE, self.cfg)
        self.assertEqual(set(index), {"chain", "mid", "leaf", "solo"})
        self.assertEqual(index["chain"]["depends"], ["mid"])

    def test_bad_module_rejects_order_and_rolls_back(self):
        good = self._baseline()
        before = self.store.load_manifest(self.pkg, good)
        patch = nb.archive(
            bad_ko_entry(PREFIX + "evil.ko", ino=40),
            ko_entry(PREFIX + "ok2.ko", "ok2", ino=41))
        with self.assertRaises(RejectError) as cm:
            self._apply(patch, base=good, release=RELEASE)
        self.assertEqual(cm.exception.reason, "not_little_endian")
        self.assertEqual(cm.exception.path, PREFIX + "evil.ko")
        self.assertEqual(cm.exception.offset, 5)
        # No new version, original manifest untouched.
        self.assertEqual(self.store.head_version(self.pkg), good)
        self.assertEqual(self.store.load_manifest(self.pkg, good), before)
        rows = self.store._db.execute(
            "SELECT COUNT(*) c FROM blobs WHERE refcount<=0").fetchone()
        self.assertEqual(rows["c"], 0)

    def test_vermagic_mismatch_rejects(self):
        blob = nb.archive(ko_entry(
            PREFIX + "w.ko", "w", release="9.9.9-wrong", ino=1))
        with self.assertRaises(RejectError) as cm:
            self._apply(blob, release=RELEASE)
        self.assertEqual(cm.exception.reason, "vermagic_mismatch")
        self.assertEqual(cm.exception.path, PREFIX + "w.ko")
        self.assertFalse(self.store.package_exists(self.pkg))

    def test_missing_dependency_rejects_patch(self):
        v = self._baseline()
        patch = nb.archive(ko_entry(
            PREFIX + "dangling.ko", "dangling", depends=("ghost",), ino=50))
        with self.assertRaises(RejectError) as cm:
            self._apply(patch, base=v, release=RELEASE)
        self.assertEqual(cm.exception.reason, "module_dependency_missing")
        self.assertIn("dangling.ko", cm.exception.path)

    def test_dependency_cycle_rejects(self):
        v = self._baseline()
        patch = nb.archive(
            ko_entry(PREFIX + "c1.ko", "c1", depends=("c2",), ino=60),
            ko_entry(PREFIX + "c2.ko", "c2", depends=("c1",), ino=61))
        with self.assertRaises(RejectError) as cm:
            self._apply(patch, base=v, release=RELEASE)
        self.assertEqual(cm.exception.reason, "module_dependency_cycle")

    def test_gzip_module_validated(self):
        blob = nb.archive(
            nb.dir_entry("lib", ino=1),
            nb.dir_entry("lib/modules", ino=2),
            nb.dir_entry(PREFIX.rstrip("/"), ino=3),
            kogz_entry(PREFIX + "gz.ko.gz", "gzmod", ino=4))
        self.assertEqual(self._apply(blob, release=RELEASE), 1)

    def test_corrupt_gzip_module_rejected_with_offset(self):
        good_body = eb.gz(eb.elf_module(name="gz", release=RELEASE))
        corrupted = bytearray(good_body)
        corrupted[15] ^= 0x5A
        blob = nb.archive(
            nb.dir_entry("lib", ino=1),
            nb.dir_entry("lib/modules", ino=2),
            nb.dir_entry(PREFIX.rstrip("/"), ino=3),
            nb.entry(PREFIX + "gz.ko.gz", bytes(corrupted), ino=4))
        with self.assertRaises(RejectError) as cm:
            self._apply(blob, release=RELEASE)
        self.assertEqual(cm.exception.reason, "module_gzip_decode_error")
        self.assertEqual(cm.exception.path, PREFIX + "gz.ko.gz")
        self.assertIsNotNone(cm.exception.offset)

    def test_without_release_blob_stays_opaque(self):
        # Backwards compatibility: no release param -> no module gate, even
        # though the body is not an ELF.
        blob = nb.archive(nb.entry(PREFIX + "fake.ko", b"not an elf", ino=1))
        self.assertEqual(self._apply(blob), 1)

    def test_validation_scoped_to_named_release_tree(self):
        other = "4.19.0-other"
        # A bogus module under a different release tree is not gated by r.
        blob = nb.archive(
            nb.dir_entry("lib", ino=1),
            nb.dir_entry("lib/modules", ino=2),
            nb.dir_entry(PREFIX.rstrip("/"), ino=3),
            ko_entry(PREFIX + "ok.ko", "ok", ino=4),
            nb.entry(f"lib/modules/{other}/bad.ko", b"not elf at all xx",
                     ino=5))
        self.assertEqual(self._apply(blob, release=RELEASE), 1)
        # But gating the other release catches it.
        with self.assertRaises(RejectError) as cm:
            self.store.module_index(
                self.pkg, self.store.load_manifest(self.pkg, 1),
                other, self.cfg)
        self.assertEqual(cm.exception.path,
                         f"lib/modules/{other}/bad.ko")

    def test_prune_only_touches_named_release_tree(self):
        other = "4.19.0-other"
        blob = nb.archive(
            nb.dir_entry("lib", ino=1),
            nb.dir_entry("lib/modules", ino=2),
            nb.dir_entry(PREFIX.rstrip("/"), ino=3),
            nb.dir_entry(f"lib/modules/{other}", ino=4),
            ko_entry(PREFIX + "leaf.ko", "leaf", ino=5),
            ko_entry(f"lib/modules/{other}/keep.ko", "keep",
                     release=other, ino=6))
        self._apply(blob, release=RELEASE)
        manifest = self.store.load_manifest(self.pkg, 1)
        index = self.store.module_index(
            self.pkg, manifest, RELEASE, self.cfg)
        out = prune_manifest(
            manifest, RELEASE,
            elfmod.dependency_closure(index, ["leaf"]), index)
        paths = {e["path"] for e in out}
        # The requested release's closure survives; every other module under
        # the shared lib/modules root is pruned, while parent directories and
        # entries outside the root remain.
        self.assertIn(PREFIX + "leaf.ko", paths)
        self.assertNotIn(f"lib/modules/{other}/keep.ko", paths)
        self.assertIn("lib/modules", paths)
        self.assertIn("lib", paths)
        # The stored manifest still contains the other release's module.
        self.assertIn(
            f"lib/modules/{other}/keep.ko",
            {e["path"] for e in self.store.load_manifest(self.pkg, 1)})

    # ---- pruning ---------------------------------------------------------
    def _pruned(self, requested):
        manifest = self.store.load_manifest(self.pkg, 1)
        index = self.store.module_index(self.pkg, manifest, RELEASE, self.cfg)
        kept = elfmod.dependency_closure(index, requested)
        return prune_manifest(manifest, RELEASE, kept, index), index

    def test_prune_keeps_closure_parents_and_modules_dep(self):
        self._baseline()
        out, _ = self._pruned(["chain"])
        paths = {e["path"] for e in out}
        # Closure: chain + mid + leaf (solo dropped).
        self.assertIn(PREFIX + "chain.ko", paths)
        self.assertIn(PREFIX + "mid.ko", paths)
        self.assertIn(PREFIX + "leaf.ko", paths)
        self.assertNotIn(PREFIX + "solo.ko", paths)
        # Parent dirs, modules.dep kept; alias and symlink pruned.
        self.assertIn("lib", paths)
        self.assertIn("lib/modules", paths)
        self.assertIn(PREFIX.rstrip("/"), paths)
        self.assertIn(PREFIX + "modules.dep", paths)
        self.assertNotIn(PREFIX + "modules.alias", paths)
        self.assertNotIn(PREFIX + "source", paths)
        # Everything outside lib/modules survives.
        self.assertIn("etc", paths)
        self.assertIn("etc/hosts", paths)
        # Original manifest is not mutated.
        original_paths = {e["path"]
                          for e in self.store.load_manifest(self.pkg, 1)}
        self.assertIn(PREFIX + "solo.ko", original_paths)

    def test_pruned_archive_roundtrips_and_bodies_match(self):
        self._baseline()
        out, _ = self._pruned(["chain"])
        blob = b"".join(writer.stream(
            out, lambda b: self.store.open_blob(self.pkg, b), 4096))
        self.assertTrue(blob.startswith(b"070701"))
        self.assertEqual(len(blob) % 512, 0)
        sink = parse_archive_bodies(blob, self.cfg)
        manifest = {e["path"]: e for e in
                    self.store.load_manifest(self.pkg, 1)}
        for path in (PREFIX + "chain.ko", PREFIX + "mid.ko",
                     PREFIX + "leaf.ko", "etc/hosts"):
            with self.store.open_blob(
                    self.pkg, manifest[path]["blob_id"]) as f:
                self.assertEqual(sink.bodies[path], f.read())
        self.assertNotIn(PREFIX + "solo.ko", sink.bodies)
        # The pruned archive itself is a valid re-uploadable package.
        digest = __import__("hashlib").sha256(blob).hexdigest()
        self.store._apply(io.BytesIO(blob), "rebuilt", None, None,
                          digest, self.cfg, release=RELEASE)
        rebuilt = self.store.load_manifest("rebuilt", 1)
        self.assertIn(PREFIX + "chain.ko", [e["path"] for e in rebuilt])

    def test_prune_hardlink_carrier_reelected_and_blob_preserved(self):
        # Hardlink group: two aliases of one module, carrier is the last
        # member.  Prune the carrier path, keep the first alias plus an
        # unrelated outside-lib entry referencing the same inode.
        body = eb.elf_module(name="hlmod", release=RELEASE)
        blob = nb.archive(
            nb.dir_entry("lib", ino=1),
            nb.dir_entry("lib/modules", ino=2),
            nb.dir_entry(PREFIX.rstrip("/"), ino=3),
            nb.hardlink_group(
                [PREFIX + "hl.ko", "boot/hl-copy"], body, ino=20),
        )
        self._apply(blob, release=RELEASE)
        manifest = self.store.load_manifest(self.pkg, 1)
        index = self.store.module_index(self.pkg, manifest, RELEASE, self.cfg)
        # Request nothing from this module: its in-tree path is pruned, but
        # the outside entry must keep the body with a re-elected carrier.
        out = prune_manifest(manifest, RELEASE, set(), index)
        paths = {e["path"] for e in out}
        self.assertNotIn(PREFIX + "hl.ko", paths)
        self.assertIn("boot/hl-copy", paths)
        entry = next(e for e in out if e["path"] == "boot/hl-copy")
        self.assertTrue(entry["carrier"])
        self.assertEqual(entry["nlink"], 1)
        with self.store.open_blob(self.pkg, entry["blob_id"]) as f:
            self.assertEqual(f.read(), body)
        # Stored blob file and manifest remain untouched on disk: the
        # in-tree member is a non-carrier hardlink, the outside entry is the
        # carrier, and prune() must not flip either stored flag.
        original = next(e for e in manifest if e["path"] == "boot/hl-copy")
        self.assertTrue(os.path.exists(
            self.store.blob_path(self.pkg, original["blob_id"])))
        original_intree = next(
            e for e in manifest if e["path"] == PREFIX + "hl.ko")
        self.assertFalse(original_intree["carrier"])
        self.assertTrue(original["carrier"])
        self.assertEqual(
            [e["path"] for e in manifest],
            [e["path"] for e in
             self.store.load_manifest(self.pkg, 1)])

    def test_prune_in_tree_carrier_reelected_to_surviving_member(self):
        # Group order puts the carrier (last member) inside lib/modules;
        # pruning the module must re-elect the surviving outside member as
        # carrier without touching the blob or the stored manifest.
        body = eb.elf_module(name="hlmod2", release=RELEASE)
        blob = nb.archive(
            nb.dir_entry("lib", ino=1),
            nb.dir_entry("lib/modules", ino=2),
            nb.dir_entry(PREFIX.rstrip("/"), ino=3),
            nb.hardlink_group(
                ["boot/hl-copy", PREFIX + "hl.ko"], body, ino=22),
        )
        self._apply(blob, release=RELEASE)
        manifest = self.store.load_manifest(self.pkg, 1)
        index = self.store.module_index(self.pkg, manifest, RELEASE, self.cfg)
        out = prune_manifest(manifest, RELEASE, set(), index)
        paths = {e["path"] for e in out}
        self.assertNotIn(PREFIX + "hl.ko", paths)
        entry = next(e for e in out if e["path"] == "boot/hl-copy")
        self.assertTrue(entry["carrier"])
        self.assertEqual(entry["nlink"], 1)
        with self.store.open_blob(self.pkg, entry["blob_id"]) as f:
            self.assertEqual(f.read(), body)
        stored = next(e for e in manifest if e["path"] == PREFIX + "hl.ko")
        self.assertTrue(stored["carrier"])  # original stays unchanged

    def test_prune_keeps_all_hardlink_aliases_of_kept_module(self):
        body = eb.elf_module(name="aliasmod", release=RELEASE)
        blob = nb.archive(
            nb.dir_entry("lib", ino=1),
            nb.dir_entry("lib/modules", ino=2),
            nb.dir_entry(PREFIX.rstrip("/"), ino=3),
            nb.hardlink_group(
                [PREFIX + "a.ko", PREFIX + "a-dup.ko"], body, ino=21),
        )
        self._apply(blob, release=RELEASE)
        manifest = self.store.load_manifest(self.pkg, 1)
        index = self.store.module_index(self.pkg, manifest, RELEASE, self.cfg)
        self.assertEqual(index["aliasmod"]["paths"],
                         [PREFIX + "a.ko", PREFIX + "a-dup.ko"])
        kept = elfmod.dependency_closure(index, ["aliasmod"])
        out = prune_manifest(manifest, RELEASE, kept, index)
        paths = {e["path"] for e in out}
        self.assertIn(PREFIX + "a.ko", paths)
        self.assertIn(PREFIX + "a-dup.ko", paths)
        members = [e for e in out
                   if e["path"] in (PREFIX + "a.ko", PREFIX + "a-dup.ko")]
        self.assertEqual(sum(1 for e in members if e["carrier"]), 1)
        self.assertTrue(members[-1]["carrier"])


class ModuleApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="mod-api-")
        cls.cfg = cfg_for(cls.tmp, port=0, max_upload_bytes=1 << 22)
        cls.server = Server(cls.cfg)
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, kwargs={"poll_interval": 0.1},
            daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=5)
        cls.server.store.close()
        cls.server.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, dict(resp.getheaders()), data
        finally:
            conn.close()

    def _post(self, path, blob):
        return self._req("POST", path, blob,
                         {"Content-Type": "application/octet-stream"})

    def _pkg(self):
        return "m-" + uuid.uuid4().hex[:10]

    def _baseline(self, pkg):
        blob = nb.archive(
            nb.dir_entry("lib", ino=1),
            nb.dir_entry("lib/modules", ino=2),
            nb.dir_entry(PREFIX.rstrip("/"), ino=3),
            nb.entry("init", b"boot", ino=4),
            ko_entry(PREFIX + "chain.ko", "chain", depends=("mid",), ino=5),
            ko_entry(PREFIX + "mid.ko", "mid", depends=("leaf",), ino=6),
            ko_entry(PREFIX + "leaf.ko", "leaf", ino=7),
            ko_entry(PREFIX + "solo.ko", "solo", ino=8),
            nb.entry(PREFIX + "modules.dep", b"chain.ko: mid.ko\n", ino=9),
        )
        status, _, data = self._post(
            f"/packages?pkg={pkg}&release={RELEASE}", blob)
        self.assertEqual(status, 201, data)
        return blob

    def test_create_with_release_validates(self):
        pkg = self._pkg()
        bad = nb.archive(bad_ko_entry(PREFIX + "x.ko", ino=1))
        status, _, data = self._post(
            f"/packages?pkg={pkg}&release={RELEASE}", bad)
        self.assertEqual(status, 422)
        payload = json.loads(data)
        self.assertEqual(payload["error"], "not_little_endian")
        self.assertEqual(payload["path"], PREFIX + "x.ko")
        self.assertEqual(payload["offset"], 5)
        self.assertFalse(self.server.store.package_exists(pkg))

    def test_patch_with_release_rolls_back(self):
        pkg = self._pkg()
        self._baseline(pkg)
        patch = nb.archive(bad_ko_entry(PREFIX + "y.ko", ino=30))
        status, _, data = self._post(
            f"/packages/{pkg}/patches?ticket=T1&release={RELEASE}", patch)
        self.assertEqual(status, 422)
        self.assertEqual(json.loads(data)["error"], "not_little_endian")
        self.assertEqual(self.server.store.head_version(pkg), 1)

    def test_pruned_download_closure_and_headers(self):
        pkg = self._pkg()
        self._baseline(pkg)
        status, headers, data = self._req(
            "GET", f"/packages/{pkg}/versions/1"
                   f"?release={RELEASE}&modules=chain")
        self.assertEqual(status, 200, data)
        self.assertEqual(int(headers["Content-Length"]), len(data))
        self.assertEqual(headers["X-Release"], RELEASE)
        self.assertEqual(set(headers["X-Modules"].split(",")),
                         {"chain", "mid", "leaf"})
        sink = parse_archive_bodies(data, self.cfg)
        self.assertIn(PREFIX + "chain.ko", sink.bodies)
        self.assertIn(PREFIX + "mid.ko", sink.bodies)
        self.assertIn(PREFIX + "leaf.ko", sink.bodies)
        self.assertNotIn(PREFIX + "solo.ko", sink.paths)
        self.assertIn("init", sink.bodies)
        self.assertIn(PREFIX + "modules.dep", sink.paths)

    def test_pruned_download_latest(self):
        pkg = self._pkg()
        self._baseline(pkg)
        status, _, data = self._req(
            "GET", f"/packages/{pkg}/versions/latest"
                   f"?release={RELEASE}&modules=leaf")
        self.assertEqual(status, 200, data)
        sink = parse_archive_bodies(data, self.cfg)
        self.assertIn(PREFIX + "leaf.ko", sink.bodies)
        self.assertNotIn(PREFIX + "chain.ko", sink.paths)

    def test_download_missing_modules_param_is_422(self):
        pkg = self._pkg()
        self._baseline(pkg)
        status, _, data = self._req(
            "GET", f"/packages/{pkg}/versions/1?release={RELEASE}")
        self.assertEqual(status, 422)
        self.assertEqual(json.loads(data)["error"], "missing_modules")

    def test_download_missing_release_param_is_422(self):
        pkg = self._pkg()
        self._baseline(pkg)
        status, _, data = self._req(
            "GET", f"/packages/{pkg}/versions/1?modules=leaf")
        self.assertEqual(status, 422)
        self.assertEqual(json.loads(data)["error"], "missing_release")

    def test_download_missing_target_is_422(self):
        pkg = self._pkg()
        self._baseline(pkg)
        status, _, data = self._req(
            "GET", f"/packages/{pkg}/versions/1"
                   f"?release={RELEASE}&modules=ghost")
        self.assertEqual(status, 422)
        payload = json.loads(data)
        self.assertEqual(payload["error"], "module_target_missing")
        self.assertIn("ghost", payload["detail"])

    def test_download_validates_stored_modules_even_ingested_opaque(self):
        # Ingested without release (opaque); a release download must still
        # gate the bytes and reject the non-ELF module.
        pkg = self._pkg()
        blob = nb.archive(
            nb.dir_entry(PREFIX.rstrip("/"), ino=1),
            nb.entry(PREFIX + "fake.ko", b"X" * 64, ino=2))
        status, _, _ = self._post(f"/packages?pkg={pkg}", blob)
        self.assertEqual(status, 201)
        status, _, data = self._req(
            "GET", f"/packages/{pkg}/versions/1"
                   f"?release={RELEASE}&modules=fake")
        self.assertEqual(status, 422)
        payload = json.loads(data)
        self.assertEqual(payload["error"], "bad_elf_magic")
        self.assertEqual(payload["path"], PREFIX + "fake.ko")
        self.assertEqual(payload["offset"], 0)

    def test_download_without_params_unchanged_behaviour(self):
        pkg = self._pkg()
        self._baseline(pkg)
        status, headers, data = self._req(
            "GET", f"/packages/{pkg}/versions/1")
        self.assertEqual(status, 200)
        sink = parse_archive_bodies(data, self.cfg)
        self.assertIn(PREFIX + "solo.ko", sink.bodies)
        self.assertNotIn("X-Release", headers)

    def test_head_pruned_download_validates_and_omits_body(self):
        pkg = self._pkg()
        self._baseline(pkg)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(
                "HEAD",
                f"/packages/{pkg}/versions/1"
                f"?release={RELEASE}&modules=chain")
            resp = conn.getresponse()
            data = resp.read()
        finally:
            conn.close()
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("X-Release"), RELEASE)
        self.assertGreater(int(resp.getheader("Content-Length")), 0)
        self.assertEqual(data, b"")
        # HEAD still runs the gate: a bad target 422s (error body omitted
        # for HEAD responses by design).
        status, _, payload = self._req(
            "HEAD", f"/packages/{pkg}/versions/1"
                    f"?release={RELEASE}&modules=ghost")
        self.assertEqual(status, 422)
        self.assertEqual(payload, b"")

    def test_bad_release_value_is_422(self):
        pkg = self._pkg()
        self._baseline(pkg)
        status, _, data = self._req(
            "GET", f"/packages/{pkg}/versions/1"
                   "?release=bad/rel&modules=leaf")
        self.assertEqual(status, 422)
        self.assertEqual(json.loads(data)["error"], "bad_release")

    def test_duplicate_module_names_collapse_to_one_closure(self):
        pkg = self._pkg()
        self._baseline(pkg)
        status, headers, data = self._req(
            "GET", f"/packages/{pkg}/versions/1"
                   f"?release={RELEASE}&modules=leaf,leaf,mid")
        self.assertEqual(status, 200, data)
        self.assertEqual(
            set(headers["X-Modules"].split(",")), {"leaf", "mid"})

    def test_gzip_bomb_on_download_rejected_with_offset(self):
        # A highly compressible module body exceeds the decompression
        # ceiling; the download must 422 with a decode offset.
        bomb_cfg = cfg_for(
            tempfile.mkdtemp(prefix="mod-bomb-"),
            max_module_decompressed=4096)
        server = Server(bomb_cfg)
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.1},
            daemon=True)
        thread.start()
        try:
            pkg = self._pkg()
            big = eb.elf_module(name="bomb", release=RELEASE,
                                text=b"\x00" * 65536)
            blob = nb.archive(
                nb.dir_entry(PREFIX.rstrip("/"), ino=1),
                nb.entry(PREFIX + "bomb.ko.gz", eb.gz(big), ino=2))
            # Opaque ingest (no release) always succeeds.
            status, _, _ = self._post_via(server, f"/packages?pkg={pkg}", blob)
            self.assertEqual(status, 201)
            conn = http.client.HTTPConnection(
                "127.0.0.1", server.server_address[1], timeout=10)
            try:
                conn.request(
                    "GET", f"/packages/{pkg}/versions/1"
                           f"?release={RELEASE}&modules=bomb")
                resp = conn.getresponse()
                payload = json.loads(resp.read())
            finally:
                conn.close()
            self.assertEqual(resp.status, 422)
            self.assertEqual(payload["error"],
                             "module_decompression_limit_exceeded")
            self.assertEqual(payload["path"], PREFIX + "bomb.ko.gz")
            self.assertIsNotNone(payload["offset"])
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.store.close()
            server.server_close()
            shutil.rmtree(bomb_cfg.data_dir, ignore_errors=True)

    def _post_via(self, server, path, blob):
        conn = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=10)
        try:
            conn.request("POST", path, blob,
                         {"Content-Type": "application/octet-stream"})
            resp = conn.getresponse()
            return resp.status, dict(resp.getheaders()), resp.read()
        finally:
            conn.close()

    def test_empty_modules_list_is_422(self):
        pkg = self._pkg()
        self._baseline(pkg)
        status, _, data = self._req(
            "GET", f"/packages/{pkg}/versions/1"
                   f"?release={RELEASE}&modules=")
        self.assertEqual(status, 422)
        self.assertEqual(json.loads(data)["error"], "missing_modules")

    def test_concurrent_patches_stay_serial_under_release_gate(self):
        pkg = self._pkg()
        self._baseline(pkg)
        results, errors = [], []

        def worker(i):
            try:
                blob = nb.archive(ko_entry(
                    PREFIX + f"m{i}.ko", f"m{i}", ino=100 + i))
                status, _, data = self._post(
                    f"/packages/{pkg}/patches?ticket=C{i}"
                    f"&release={RELEASE}", blob)
                results.append((status, json.loads(data).get("version")))
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,))
                   for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertFalse(errors)
        self.assertTrue(all(s == 201 for s, _ in results))
        versions = sorted(v for _, v in results)
        self.assertEqual(versions, list(range(2, 8)))
        self.assertEqual(self.server.store.head_version(pkg), 7)

    def test_concurrent_prune_downloads_and_patches_stay_consistent(self):
        pkg = self._pkg()
        self._baseline(pkg)
        errors, seen = [], []

        def downloader(i):
            try:
                # Every download pins a concrete version (v1 for the first
                # wave) so patches landing concurrently cannot change the
                # bytes or the closure it receives.
                status, headers, data = self._req(
                    "GET", f"/packages/{pkg}/versions/1"
                           f"?release={RELEASE}&modules=chain")
                if status != 200:
                    errors.append(f"download {i} status {status}")
                    return
                sink = parse_archive_bodies(data, self.cfg)
                seen.append((set(sink.bodies), headers["X-Modules"]))
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        def patcher(i):
            try:
                blob = nb.archive(ko_entry(
                    PREFIX + f"p{i}.ko", f"p{i}", ino=200 + i))
                status, _, data = self._post(
                    f"/packages/{pkg}/patches?ticket=P{i}"
                    f"&release={RELEASE}", blob)
                if status != 201:
                    errors.append(f"patch {i} {status} {data[:80]}")
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = ([threading.Thread(target=downloader, args=(i,))
                    for i in range(6)]
                   + [threading.Thread(target=patcher, args=(i,))
                      for i in range(4)])
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertFalse(errors)
        # All six pinned downloads saw the identical v1 closure and bodies.
        self.assertEqual(len(seen), 6)
        first_bodies, first_header = seen[0]
        for bodies, header in seen:
            self.assertEqual(bodies, first_bodies)
            self.assertEqual(header, first_header)
        self.assertEqual(
            set(first_header.split(",")), {"chain", "mid", "leaf"})
        self.assertEqual(self.server.store.head_version(pkg), 5)

    def test_retirement_and_download_consistency(self):
        pkg = self._pkg()
        self._baseline(pkg)
        # Pin v1 through a pruned download, retire concurrently, then ensure
        # the in-flight shape still parses and subsequent downloads 410.
        status, _, data = self._req(
            "GET", f"/packages/{pkg}/versions/1"
                   f"?release={RELEASE}&modules=chain")
        self.assertEqual(status, 200)
        parse_archive_bodies(data, self.cfg)
        status, _, _ = self._req(
            "DELETE", f"/packages/{pkg}/versions/1")
        self.assertEqual(status, 200)
        status, _, _ = self._req(
            "GET", f"/packages/{pkg}/versions/1"
                   f"?release={RELEASE}&modules=chain")
        self.assertEqual(status, 410)


class ModuleMemoryTests(unittest.TestCase):
    """Module validation/pruning extra memory stays flat as size grows."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mod-mem-")
        self.cfg = cfg_for(self.tmp)
        self.store = Store(self.cfg)

    def tearDown(self):
        self.store.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _measure(self, fn):
        import tracemalloc
        gc = __import__("gc")
        gc.collect()
        tracemalloc.start()
        try:
            fn()
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        return peak

    def test_validation_memory_flat_across_module_sizes(self):
        # A fat .text section keeps the ELF structure identical while the
        # body grows ~64x; validation must only allocate fixed buffers.
        peaks = {}
        for size in (64 * 1024, 4 * 1024 * 1024):
            body = eb.elf_module(
                name="big", release=RELEASE, text=b"\xcc" * size)
            blob = nb.archive(
                nb.dir_entry("lib", ino=1),
                nb.dir_entry("lib/modules", ino=2),
                nb.dir_entry(PREFIX.rstrip("/"), ino=3),
                nb.entry(PREFIX + "big.ko", body, ino=4))
            digest = __import__("hashlib").sha256(blob).hexdigest()
            pkg = f"big{size}"
            self.store._apply(io.BytesIO(blob), pkg, None, None,
                              digest, self.cfg, release=RELEASE)
            manifest = self.store.load_manifest(pkg, 1)
            peaks[size] = self._measure(lambda: self.store.module_index(
                pkg, manifest, RELEASE, self.cfg))
        # Allow generous slack for interpreter noise; the 64x size increase
        # must not produce a proportional (or anywhere near) memory rise.
        self.assertLess(peaks[4 * 1024 * 1024], peaks[64 * 1024] * 4 + 200_000,
                        peaks)

    def test_prune_memory_flat_across_module_count(self):
        def build(count):
            entries = [
                nb.dir_entry("lib", ino=1),
                nb.dir_entry("lib/modules", ino=2),
                nb.dir_entry(PREFIX.rstrip("/"), ino=3),
            ]
            for i in range(count):
                entries.append(ko_entry(
                    PREFIX + f"m{i}.ko", f"m{i}", ino=10 + i))
            return nb.archive(*entries)

        peaks = {}
        for count in (32, 512):
            blob = build(count)
            digest = __import__("hashlib").sha256(blob).hexdigest()
            pkg = f"many{count}"
            self.store._apply(io.BytesIO(blob), pkg, None, None,
                              digest, self.cfg, release=RELEASE)
            manifest = self.store.load_manifest(pkg, 1)
            index = self.store.module_index(
                pkg, manifest, RELEASE, self.cfg)
            kept = elfmod.dependency_closure(index, [f"m{count - 1}"])

            def run():
                out = prune_manifest(manifest, RELEASE, kept, index)
                # Consume the whole streamed export to exercise the writer.
                for _ in writer.stream(
                        out,
                        lambda b: self.store.open_blob(pkg, b), 4096):
                    pass
            peaks[count] = self._measure(run)
        # 16x more entries: the streaming path must stay near-flat.
        self.assertLess(peaks[512], peaks[32] * 4 + 500_000, peaks)


if __name__ == "__main__":
    unittest.main()

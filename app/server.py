"""HTTP API implemented on top of the threaded stdlib server."""

import hashlib
import json
import os
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from . import writer
from . import elfmod
from .config import Config
from .errors import ApiError, RejectError
from .prune import prune_manifest
from .store import Store, validate_pkg_id, validate_release

_SPOOL_LOCK = threading.Lock()
_SPOOL_SEQ = 0


def _next_spool_name():
    global _SPOOL_SEQ
    with _SPOOL_LOCK:
        _SPOOL_SEQ += 1
        return f"upload-{os.getpid()}-{_SPOOL_SEQ}-{uuid.uuid4().hex}.bin"


class Handler(BaseHTTPRequestHandler):
    server_version = "newc-patchd/1.0"
    protocol_version = "HTTP/1.1"

    # Quiet default logging; structured access line is emitted below.
    def log_message(self, fmt, *args):
        pass

    # ---- helpers ---------------------------------------------------------
    @property
    def store(self) -> Store:
        return self.server.store

    @property
    def cfg(self) -> Config:
        return self.server.cfg

    def _json(self, status, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _error(self, err):
        self._json(err.status, err.to_dict())

    def _reject(self, err):
        self._json(422, err.to_dict())

    def _read_spool(self):
        """Stream the request body into a spool file with a hard size cap."""
        length = self.headers.get("Content-Length")
        if length is None:
            raise ApiError(411, "length_required",
                           "Content-Length header is mandatory")
        try:
            length = int(length)
        except ValueError:
            raise ApiError(400, "bad_content_length")
        if length < 0:
            raise ApiError(400, "bad_content_length")
        if length > self.cfg.max_upload_bytes:
            raise ApiError(413, "payload_too_large",
                           f"limit {self.cfg.max_upload_bytes} bytes")
        name = _next_spool_name()
        path = self.store.spool_path(name)
        self.spool_path = path
        digest = hashlib.sha256()
        remaining = length
        with open(path, "wb") as out:
            while remaining:
                chunk = self.rfile.read(min(self.cfg.io_chunk, remaining))
                if not chunk:
                    raise RejectError("truncated_upload", None,
                                      length - remaining,
                                      "client closed before declared length")
                digest.update(chunk)
                out.write(chunk)
                remaining -= len(chunk)
        return path, digest.hexdigest(), length

    def _open_spool(self, path):
        f = open(path, "rb")
        return f

    # ---- routing ---------------------------------------------------------
    def do_HEAD(self):
        try:
            self._route(send_body=False)
        except ApiError as err:
            self._error(err)
        except RejectError as err:
            self._reject(err)
        except Exception:
            self.server.log_exception()
            self._error(ApiError(500, "internal_error"))

    def do_GET(self):
        try:
            self._route(send_body=True)
        except ApiError as err:
            self._error(err)
        except RejectError as err:
            self._reject(err)
        except Exception:
            self.server.log_exception()
            self._error(ApiError(500, "internal_error"))

    def do_POST(self):
        self._mutating()

    def do_DELETE(self):
        self._mutating()

    def _mutating(self):
        self.spool_path = None
        try:
            self._route(send_body=True)
        except ApiError as err:
            self._error(err)
        except RejectError as err:
            self._reject(err)
        except Exception:
            self.server.log_exception()
            self._error(ApiError(500, "internal_error"))
        finally:
            if self.spool_path and os.path.exists(self.spool_path):
                try:
                    os.unlink(self.spool_path)
                except OSError:
                    pass

    def _route(self, send_body, spool_holder=None):
        parsed = urlparse(self.path)
        parts = [p for p in parsed.path.split("/") if p]
        query = {}
        if parsed.query:
            for kv in parsed.query.split("&"):
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    query[k] = v
        self._query = query

        if parts == ["health"]:
            return self._json(200, {"status": "ok"})
        if parts == ["packages"] and self.command == "GET":
            return self._json(200, {"packages": self.store.list_packages()})

        if parts == ["packages"] and self.command == "POST":
            return self._create_package(query)
        if len(parts) == 2 and parts[0] == "packages" and self.command == "GET":
            return self._package_info(parts[1])
        if len(parts) == 2 and parts[0] == "packages" and self.command == "DELETE":
            self.store.retire(parts[1])
            return self._json(200, {"package": parts[1], "retired": True})
        if (len(parts) == 3 and parts[0] == "packages"
                and parts[2] == "patches" and self.command == "POST"):
            return self._submit_patch(parts[1], query)
        if (len(parts) == 4 and parts[0] == "packages"
                and parts[2] == "versions" and self.command == "DELETE"):
            version = self._parse_version(parts[3])
            self.store.retire(parts[1], version)
            return self._json(200, {"package": parts[1],
                                    "version": version, "retired": True})
        if (len(parts) == 4 and parts[0] == "packages"
                and parts[2] == "versions"
                and self.command in ("GET", "HEAD")):
            return self._download(parts[1], parts[3],
                                  send_body=self.command != "HEAD")
        raise ApiError(404, "unknown_route", parsed.path)

    @staticmethod
    def _parse_version(raw):
        if not raw.isdigit():
            raise ApiError(400, "bad_version", raw)
        value = int(raw)
        if value < 1:
            raise ApiError(400, "bad_version", raw)
        return value

    def _ticket(self, query):
        ticket = query.get("ticket") or self.headers.get("Idempotency-Key")
        if ticket is not None and not ticket.strip():
            raise ApiError(400, "bad_ticket")
        return ticket

    def _base_version(self, query):
        raw = query.get("base_version")
        if raw is None:
            return None
        if not raw.isdigit():
            raise ApiError(400, "bad_base_version", raw)
        return int(raw)

    def _release(self, query):
        """Return the validated release, or None when the param is absent."""
        if "release" not in query:
            return None
        return validate_release(query.get("release"))

    def _modules(self, query):
        """Parse the comma-separated ``modules`` parameter for downloads."""
        if "modules" not in query:
            return None
        raw = query.get("modules") or ""
        names = [part.strip() for part in raw.split(",")]
        names = [name for name in names if name]
        if not names:
            raise RejectError(
                "missing_modules",
                detail="modules must list at least one comma-separated name")
        return names

    # ---- endpoints -------------------------------------------------------
    def _create_package(self, query):
        validate_pkg_id(query.get("pkg", "")) if "pkg" in query else None
        pkg_id = query.get("pkg")
        if not pkg_id:
            raise ApiError(400, "missing_pkg",
                           "use POST /packages?pkg=<id>")
        release = self._release(query)
        spool_path, digest, size = self._read_spool()
        ticket = self._ticket(query)
        with open(spool_path, "rb") as f:
            version, replayed = self.store.create_package(
                pkg_id, f, ticket, digest, self.cfg, release=release)
        self._json(201 if not replayed else 200, {
            "package": pkg_id, "version": version,
            "head": version, "replayed": replayed,
            "body_digest": digest, "received_bytes": size,
        })

    def _submit_patch(self, pkg_id, query):
        validate_pkg_id(pkg_id)
        release = self._release(query)
        spool_path, digest, size = self._read_spool()
        ticket = self._ticket(query)
        if not ticket:
            raise ApiError(400, "missing_ticket",
                           "patches require ?ticket=<id> or Idempotency-Key")
        base = self._base_version(query)
        with open(spool_path, "rb") as f:
            version, replayed = self.store.submit_patch(
                pkg_id, f, ticket, base, digest, self.cfg, release=release)
        self._json(201 if not replayed else 200, {
            "package": pkg_id, "version": version,
            "head": version, "replayed": replayed,
            "body_digest": digest, "received_bytes": size,
        })

    def _package_info(self, pkg_id):
        validate_pkg_id(pkg_id)
        head = self.store.head_version(pkg_id)
        return self._json(200, {
            "package": pkg_id, "head": head,
            "versions": self.store.list_versions(pkg_id),
        })

    def _download(self, pkg_id, raw_version, send_body):
        validate_pkg_id(pkg_id)
        release = self._release(self._query)
        modules = self._modules(self._query)
        if release is not None and modules is None:
            raise RejectError(
                "missing_modules",
                detail="release downloads require a comma-separated modules"
                       " parameter")
        if release is None and modules is not None:
            raise RejectError(
                "missing_release",
                detail="modules requires release=<r> on version downloads")
        if raw_version == "latest":
            version = self.store.head_version(pkg_id)
        else:
            version = self._parse_version(raw_version)

        with self.store.pinned_version(pkg_id, version) as manifest:
            export_manifest = manifest
            extra_headers = {}
            if release is not None:
                # The whole release tree is validated first; invalid modules,
                # missing targets and dependency failures all surface as 422
                # before any response byte is sent.
                index = self.store.module_index(
                    pkg_id, manifest, release, self.cfg)
                missing = [name for name in modules if name not in index]
                if missing:
                    raise RejectError(
                        "module_target_missing",
                        path=f"lib/modules/{release}/",
                        detail=f"requested module(s) not found: "
                               f"{','.join(missing)}")
                kept = elfmod.dependency_closure(index, modules)
                export_manifest = prune_manifest(
                    manifest, release, kept, index)
                extra_headers["X-Release"] = release
                extra_headers["X-Modules"] = ",".join(sorted(kept))

            total = writer.measure(
                export_manifest,
                lambda blob_id: self.store.blob_size(pkg_id, blob_id),
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/x-cpio")
            self.send_header("Content-Length", str(total))
            self.send_header(
                "Content-Disposition",
                f'attachment; filename="{pkg_id}-v{version}.cpio"')
            self.send_header("X-Package", pkg_id)
            self.send_header("X-Version", str(version))
            for key, value in extra_headers.items():
                self.send_header(key, value)
            self.end_headers()
            if not send_body or self.command == "HEAD":
                return
            produced = 0
            for chunk in writer.stream(
                    export_manifest,
                    lambda blob_id: self.store.open_blob(pkg_id, blob_id),
                    self.cfg.io_chunk):
                self.wfile.write(chunk)
                produced += len(chunk)
            assert produced == total, (produced, total)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, cfg: Config):
        super().__init__((cfg.host, cfg.port), Handler)
        self.cfg = cfg
        self.store = Store(cfg)

    def log_exception(self):
        import traceback
        traceback.print_exc()

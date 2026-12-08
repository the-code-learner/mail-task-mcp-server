"""Opt-in native v10 Core File Store HTTP upload.

Mounted only under the verified signed-Access Core WSGI browser gateway.
No multipart parser or in-memory upload buffer: the browser sends the File
object as application/octet-stream and the original WSGI input is read in
bounded chunks. Original v9 app routes are not imported or changed.
"""
from __future__ import annotations

import hashlib
import hmac
from html import escape
import json
import os
import re
import secrets
import stat
from typing import Callable, Mapping
from urllib.parse import quote, unquote_to_bytes

from .file_store import FileStore, FileStoreError
from .plugin_extension_surfaces_v10 import SurfaceDenied
from .plugin_signed_wit_admin_console_v10 import AuthenticatedCoreAdmin
from .plugin_signed_wit_admin_flow_v10 import CoreSignedWitAdminReviewFlow
from .system_settings_v10 import SystemSettingsV10

_PATH = "/admin/v10/files"
_UPLOAD = "/admin/v10/files/upload"
_DOWNLOAD_PREFIX = "/admin/v10/files/download/"
_READ_CHUNK = 1024 * 1024


class CoreFileStoreUploadDenied(SurfaceDenied):
    pass


class _ExactLengthReader:
    """Never read beyond declared HTTP entity size or accept a short stream."""
    def __init__(self, source: object, size: int):
        self._source = source
        self.remaining = size

    def read(self, size: int) -> bytes:
        if type(size) is not int or size < 1 or size > _READ_CHUNK:
            raise CoreFileStoreUploadDenied("unbounded HTTP upload read")
        if self.remaining == 0:
            return b""
        count = min(self.remaining, size)
        chunk = self._source.read(count)
        if type(chunk) is not bytes or len(chunk) == 0 or len(chunk) > count:
            raise CoreFileStoreUploadDenied("truncated HTTP entity body")
        self.remaining -= len(chunk)
        return chunk


class _VerifiedBlobReader:
    """Open verified original inode; stream one bounded chunk per WSGI yield."""
    def __init__(self, handle, length: int):
        self._handle = handle
        self._remaining = length

    def __iter__(self):
        return self

    def __next__(self) -> bytes:
        if self._remaining == 0:
            self.close()
            raise StopIteration
        data = self._handle.read(min(_READ_CHUNK, self._remaining))
        if not data:
            self.close()
            raise FileStoreError("original verified blob ended unexpectedly")
        self._remaining -= len(data)
        return data

    def close(self):
        if not self._handle.closed:
            self._handle.close()


def _response(start_response: Callable, status: str, data: bytes,
              kind: str, *, nonce: str | None = None) -> list[bytes]:
    csp = (
        "default-src 'none'; script-src 'nonce-" + nonce + "'; "
        "style-src 'unsafe-inline'; connect-src 'self'; "
        "form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
        if nonce is not None
        else "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    )
    start_response(status, [
        ("Content-Type", kind),
        ("Content-Length", str(len(data))),
        ("Cache-Control", "no-store, private, max-age=0"),
        ("X-Frame-Options", "DENY"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Content-Security-Policy", csp),
    ])
    return [data]


class CoreFileStoreUploadWSGI:
    """Core admin upload; project and owner are derived from verified identity.

    The configured FileStore must use the exact same durable v10 settings
    object as the settings WebGUI to prevent a false displayed limit.
    """

    def __init__(
        self, *, store: FileStore, settings: SystemSettingsV10,
        admin_flow: CoreSignedWitAdminReviewFlow,
        trusted_identity: Callable[[Mapping], AuthenticatedCoreAdmin],
        revalidate_identity: Callable[[Mapping, AuthenticatedCoreAdmin], None],
        allowed_origin: str, csrf_host_key: bytes,
    ) -> None:
        if (not isinstance(store, FileStore)
                or not isinstance(settings, SystemSettingsV10)
                or store._settings is not settings
                or not isinstance(admin_flow, CoreSignedWitAdminReviewFlow)
                or not callable(trusted_identity)
                or not callable(revalidate_identity)
                or type(allowed_origin) is not str
                or not allowed_origin.startswith("https://")
                or type(csrf_host_key) is not bytes
                or len(csrf_host_key) != 32):
            raise TypeError("paired Core registry, File Store and admin authority required")
        self._store = store
        self._settings = settings
        self._admin = admin_flow
        self._identity = trusted_identity
        self._revalidate = revalidate_identity
        self._origin = allowed_origin
        self._csrf_key = csrf_host_key

    def _csrf(self, identity: AuthenticatedCoreAdmin) -> str:
        # Distinct key AND purpose label from all settings/WIT browser forms.
        source = json.dumps({
            "tenant": identity.caller.tenant_id,
            "actor": identity.caller.principal_id,
            "session": identity.session_id,
            "path": _UPLOAD,
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        return hmac.new(
            self._csrf_key, b"postmaster.v10.file-upload.csrf.v1\0" + source,
            hashlib.sha256,
        ).hexdigest()

    def _page(self, identity: AuthenticatedCoreAdmin,
              start_response: Callable) -> list[bytes]:
        csrf = self._csrf(identity)
        status = self._store.status()
        nonce = secrets.token_urlsafe(20)
        max_file = int(status["max_bytes_per_file"])
        available = int(status["available_bytes"])
        slots = int(status["available_file_slots"])
        private_files = self._store.list_files(
            owner_id=identity.caller.principal_id,
            project_id=identity.caller.tenant_id,
            include_global=False, limit=25,
        )
        links = "".join(
            '<li><a href="' + _DOWNLOAD_PREFIX
            + quote(str(row["id"]), safe="") + '">'
            + escape(str(row["filename"])) + '</a>'
            + ' · ' + str(int(row["size_bytes"])) + ' bytes</li>'
            for row in private_files
        )
        # JSON serialization is safe to embed in an inert constant for a
        # fixed route; all user-derived strings are HTML-escaped separately.
        js = r"""
const form = document.getElementById("upload-form");
const notice = document.getElementById("result");
form.addEventListener("submit", async event => {
  event.preventDefault();
  notice.textContent = "Uploading...";
  const file = document.getElementById("blob").files[0];
  if (!file) { notice.textContent = "Choose a file"; return; }
  const headers = {
    "Content-Type": "application/octet-stream",
    "X-Postmaster-CSRF": form.dataset.csrf,
    "X-Postmaster-Filename": encodeURIComponent(file.name)
  };
  try {
    const response = await fetch("/admin/v10/files/upload", {
      method: "POST", headers, body: file,
      credentials: "same-origin", cache: "no-store", redirect: "error"
    });
    const result = await response.json();
    notice.textContent = response.ok
      ? "Saved " + result.file.filename + " (" + result.file.size_bytes + " bytes; id " + result.file.id + ")"
      : "Upload refused: " + (result.error || "unavailable");
  } catch {
    notice.textContent = "Network or authorization failure";
  }
});
"""
        html = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>Postmaster v10 File Store upload</title>'
            '<style>body{font:15px/1.6 system-ui;max-width:740px;margin:40px auto;'
            'padding:16px;background:#f4f6fb;color:#17233a}'
            'main{padding:24px;border:1px solid #d5deea;background:white;border-radius:12px}'
            'button,input{font:inherit;margin:8px 0;padding:9px}'
            'code{overflow-wrap:anywhere}button{background:#255f9b;color:white;'
            'border:0;border-radius:6px;cursor:pointer}</style>'
            '</head><body><main><h1>File Store — v10 secure upload</h1>'
            '<p><a href="/admin/v10/settings">System settings</a> · '
            'Project group: <strong>' + escape(identity.caller.tenant_id) + '</strong></p>'
            '<p>Per-file configured limit: ' + str(max_file) +
            ' bytes · logical available: ' + str(available) +
            ' bytes · remaining file slots: ' + str(slots) + '</p>'
            '<p>Uploads are saved under your authenticated Core principal '
            'and project group. No untrusted owner or project headers are accepted.</p>'
            '<form id="upload-form" data-csrf="' + csrf + '">'
            '<label for="blob">Select file</label>'
            '<input id="blob" type="file" required>'
            '<button type="submit">Upload original bytes</button></form>'
            '<p id="result" role="status" aria-live="polite"></p>'
            '<h2>Recent private files</h2><ul>' + (links or '<li>No files yet</li>') + '</ul>'
            '<script nonce="' + nonce + '">' + js + '</script>'
            '</main></body></html>'
        ).encode("utf-8")
        return _response(
            start_response, "200 OK", html, "text/html; charset=utf-8",
            nonce=nonce,
        )

    def _upload(self, env: Mapping, identity: AuthenticatedCoreAdmin,
                start_response: Callable) -> list[bytes]:
        if env.get("HTTP_ORIGIN") != self._origin:
            raise CoreFileStoreUploadDenied("cross-origin upload")
        if env.get("CONTENT_TYPE") != "application/octet-stream":
            raise CoreFileStoreUploadDenied("binary upload requires octet-stream")
        if env.get("HTTP_TRANSFER_ENCODING") or env.get("HTTP_CONTENT_ENCODING"):
            raise CoreFileStoreUploadDenied("encoded or chunked entity not accepted")
        fields = {
            k for k in env
            if type(k) is str and (
                k.upper().startswith("HTTP_X_POSTMASTER_")
                or k.upper() == "HTTP_X_CSRF_TOKEN"
            )
        }
        if fields != {"HTTP_X_POSTMASTER_CSRF", "HTTP_X_POSTMASTER_FILENAME"}:
            raise CoreFileStoreUploadDenied("unknown or duplicate upload metadata")
        csrf = env.get("HTTP_X_POSTMASTER_CSRF")
        if type(csrf) is not str or not hmac.compare_digest(csrf, self._csrf(identity)):
            raise CoreFileStoreUploadDenied("upload CSRF proof invalid")
        encoded_name = env.get("HTTP_X_POSTMASTER_FILENAME")
        if type(encoded_name) is not str or not 1 <= len(encoded_name) <= 1024:
            raise CoreFileStoreUploadDenied("encoded upload filename required")
        try:
            filename = unquote_to_bytes(encoded_name).decode("utf-8", "strict")
            if quote(filename, safe="-_.!~*'()") != encoded_name:
                raise ValueError("noncanonical filename encoding")
        except (ValueError, UnicodeError) as exc:
            raise CoreFileStoreUploadDenied("unsafe upload filename") from exc
        size_raw = env.get("CONTENT_LENGTH")
        if (type(size_raw) is not str or not size_raw.isascii()
                or not size_raw.isdecimal() or len(size_raw) > 20):
            raise CoreFileStoreUploadDenied("exact Content-Length required")
        declared = int(size_raw)
        if declared <= 0 or declared > self._store.max_bytes:
            return _response(
                start_response, "413 Content Too Large",
                b'{"ok":false,"error":"configured per-file limit exceeded"}',
                "application/json; charset=utf-8",
            )
        if declared > self._store.max_total_bytes:
            return _response(
                start_response, "413 Content Too Large",
                b'{"ok":false,"error":"configured total limit exceeded"}',
                "application/json; charset=utf-8",
            )
        stream = env.get("wsgi.input")
        if not callable(getattr(stream, "read", None)):
            raise CoreFileStoreUploadDenied("HTTP upload body unavailable")
        reader = _ExactLengthReader(stream, declared)
        # Admission is rechecked at the last possible point, after the bytes
        # are staged but before the original FileStore metadata is committed.
        # This prevents revocation during a slow stream from publishing a file.
        def before_commit():
            # Recheck original JWT freshness, then retain the signed Core
            # administrator SQLite session lease DURING FileStore metadata
            # commit. Revocation and publication are serializable, not merely
            # separated by a vulnerable check-to-write scheduling window.
            self._revalidate(env, identity)
            return self._admin._authenticated(
                identity.caller, identity.session_id,
            )
        try:
            saved = self._store.save_stream(
                owner_id=identity.caller.principal_id,
                project_id=identity.caller.tenant_id,
                filename=filename, stream=reader,
                before_commit=before_commit,
            )
        except (FileStoreError, CoreFileStoreUploadDenied) as exc:
            message = (
                "file store capacity or integrity denied"
                if isinstance(exc, FileStoreError)
                else "truncated or unsafe HTTP upload"
            )
            return _response(
                start_response, "409 Conflict",
                json.dumps({"ok": False, "error": message}).encode(),
                "application/json; charset=utf-8",
            )
        answer = {
            "ok": True,
            "file": {
                key: saved[key] for key in ("id", "filename", "sha256", "size_bytes")
            },
        }
        return _response(
            start_response, "201 Created",
            json.dumps(answer, ensure_ascii=True, separators=(",", ":")).encode(),
            "application/json; charset=utf-8",
        )

    def _download(self, env: Mapping, identity: AuthenticatedCoreAdmin,
                  start_response: Callable):
        name = str(env.get("PATH_INFO", ""))[len(_DOWNLOAD_PREFIX):]
        if (not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", name)
                or env.get("QUERY_STRING") not in (None, "")
                or env.get("HTTP_RANGE") is not None):
            raise CoreFileStoreUploadDenied("unsupported private file download request")
        # No path or project identity is taken from client query/headers.
        # The original signed Core admin principal and group must match
        # BOTH scopes before even opening the blob. Fail with one generic 404.
        try:
            info = self._store.get_info(name)
            if (info["owner_id"] != identity.caller.principal_id
                    or info["project_id"] != identity.caller.tenant_id):
                raise FileStoreError("not accessible")
            info, path = self._store.resolve_blob(name)
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            handle = os.fdopen(fd, "rb")
            try:
                meta = os.fstat(handle.fileno())
                if (not stat.S_ISREG(meta.st_mode)
                        or meta.st_size != int(info["size_bytes"])):
                    raise FileStoreError("stored private file changed")
                digest = hashlib.sha256()
                while chunk := handle.read(_READ_CHUNK):
                    digest.update(chunk)
                if digest.hexdigest() != info["sha256"]:
                    raise FileStoreError("stored private file integrity denied")
                handle.seek(0)
            except BaseException:
                handle.close()
                raise
        except (FileStoreError, OSError):
            return _response(
                start_response,"404 Not Found",b"Not found",
                "text/plain; charset=utf-8",
            )
        # The original verified descriptor is owned by this iterable. The
        # surrounding Core JWT gateway revalidates the session before EVERY
        # chunk. Never buffer the whole file in the gateway.
        start_response("200 OK", [
            ("Content-Type", "application/octet-stream"),
            ("Content-Disposition", "attachment; filename*=UTF-8''"
             + quote(str(info["filename"]), safe="")),
            ("Content-Length", str(int(info["size_bytes"]))),
            ("Cache-Control", "no-store, private, max-age=0"),
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Content-Security-Policy",
             "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"),
        ])
        if env.get("REQUEST_METHOD") == "HEAD":
            handle.close()
            return [b""]
        return _VerifiedBlobReader(handle, int(info["size_bytes"]))

    def __call__(self, env: Mapping, start_response: Callable) -> list[bytes]:
        identity = self._identity(env)
        if not isinstance(identity, AuthenticatedCoreAdmin):
            raise CoreFileStoreUploadDenied("untrusted Core admin principal")
        path = env.get("PATH_INFO")
        method = env.get("REQUEST_METHOD")
        is_download = (
            type(path) is str and path.startswith(_DOWNLOAD_PREFIX)
            and method in ("GET", "HEAD")
        )
        if (path, method) not in {
            (_PATH, "GET"), (_UPLOAD, "POST"),
        } and not is_download:
            raise CoreFileStoreUploadDenied("unsupported method/path")
        # Never hold the Core authority DB writer transaction or publisher
        # trust lock while ingesting tens of MiB over a slow client network.
        # The lease is checked in a SHORT original authority transaction
        # before and again after the upload, immediately before publication.
        with self._admin._authenticated(identity.caller, identity.session_id):
            pass
        if path == _PATH:
            return self._page(identity, start_response)
        if is_download:
            return self._download(env, identity, start_response)
        return self._upload(env, identity, start_response)


__all__ = ["CoreFileStoreUploadWSGI", "CoreFileStoreUploadDenied"]

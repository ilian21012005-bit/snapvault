"""Hardened loopback-only HTTP server, Bearer/session auth, and REST API."""

from __future__ import annotations

import hmac
import json
import secrets
import socket
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Iterator
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qs, urlparse

from snapvault.cas import CasRepository
from snapvault.models import (
    CorruptDataError,
    PathValidationError,
    RepositoryError,
    RetentionPolicy,
    SnapshotNotFoundError,
    SnapVaultError,
    validate_snapshot_id,
)
from snapvault.retention import prune_repo
from snapvault.snapshot import (
    create_snapshot,
    diff_snapshots,
    iter_snapshot_file_chunks,
    list_snapshots,
    load_snapshot,
)
from snapvault.verify import verify_repo
from snapvault.web_utils import (
    allowed_loopback_hosts,
    is_loopback_host,
    parse_bool,
    parse_exclude_patterns,
    parse_non_neg_int,
    sanitize_download_filename,
)

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_MAX_BODY_BYTES = 1024 * 1024
_MAX_SESSIONS = 64
_SESSION_TTL_SECONDS = 12 * 3600.0
_LOGIN_WINDOW_SECONDS = 60.0
_MAX_LOGIN_FAILURES = 20
_MAX_LABEL_LEN = 256
_MAX_SOURCE_LEN = 4096
_COOKIE_NAME = "snapvault_session"

CSP_HEADER = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

_STATIC_FILES: dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}


def _constant_time_equal(a: str, b: str) -> bool:
    """Compare two strings in constant time using UTF-8 encoded bytes."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


class SnapVaultHTTPServer(ThreadingHTTPServer):
    """Loopback-only threaded HTTP server holding repository state and auth tokens."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        repo: CasRepository,
        auth_token: str,
        default_source: Path | None = None,
    ) -> None:
        host = server_address[0]
        if not is_loopback_host(host):
            raise RepositoryError(
                f"Refusing non-loopback bind host {host!r}; SnapVault binds to loopback only"
            )
        if not auth_token:
            raise RepositoryError("Auth token must not be empty")
        if ":" in host:
            self.address_family = socket.AF_INET6
        self.repo = repo
        self.auth_token = auth_token
        self.default_source = default_source.resolve() if default_source else None
        self.sessions: OrderedDict[str, float] = OrderedDict()
        self._login_failures: deque[float] = deque()
        self._login_in_flight = 0
        self.repo_lock = threading.Lock()
        self.session_lock = threading.Lock()
        super().__init__(server_address, SnapVaultRequestHandler)
        bound_host = str(self.server_address[0])
        bound_port = int(self.server_address[1])
        self.allowed_hosts = allowed_loopback_hosts(bound_host, bound_port)
        self.allowed_origins = frozenset(f"http://{h}" for h in self.allowed_hosts)

    def _prune_expired_sessions_locked(self, now: float) -> None:
        expired = [sid for sid, exp in self.sessions.items() if exp <= now]
        for sid in expired:
            self.sessions.pop(sid, None)

    def issue_session(self) -> str:
        """Issue a new random session ID and store it with bounded FIFO eviction and TTL."""
        session_id = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self.session_lock:
            self._prune_expired_sessions_locked(now)
            while len(self.sessions) >= _MAX_SESSIONS:
                self.sessions.popitem(last=False)
            self.sessions[session_id] = now + _SESSION_TTL_SECONDS
        return session_id

    def verify_session(self, candidate: str) -> bool:
        """Verify session ID in constant time."""
        now = time.monotonic()
        with self.session_lock:
            self._prune_expired_sessions_locked(now)
            sessions_copy = list(self.sessions.keys())
        matched = False
        for valid in sessions_copy:
            if _constant_time_equal(candidate, valid):
                matched = True
        return matched

    def revoke_session(self, candidate: str | None) -> None:
        """Remove a session ID if present."""
        if not candidate:
            return
        with self.session_lock:
            for existing in list(self.sessions.keys()):
                if _constant_time_equal(candidate, existing):
                    self.sessions.pop(existing, None)

    def acquire_login_slot(self) -> bool:
        """Atomically check and reserve an in-flight login slot within the sliding window."""
        now = time.monotonic()
        cutoff = now - _LOGIN_WINDOW_SECONDS
        with self.session_lock:
            while self._login_failures and self._login_failures[0] < cutoff:
                self._login_failures.popleft()
            if len(self._login_failures) + self._login_in_flight >= _MAX_LOGIN_FAILURES:
                return False
            self._login_in_flight += 1
            return True

    def release_login_slot(self, *, succeeded: bool) -> None:
        """Release an in-flight login slot and record failure or reset counter on success."""
        now = time.monotonic()
        cutoff = now - _LOGIN_WINDOW_SECONDS
        with self.session_lock:
            self._login_in_flight = max(0, self._login_in_flight - 1)
            if succeeded:
                self._login_failures.clear()
            else:
                while self._login_failures and self._login_failures[0] < cutoff:
                    self._login_failures.popleft()
                self._login_failures.append(now)


class SnapVaultRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler enforcing strict CSP, constant-time auth, and safe JSON APIs."""

    server_version = "SnapVault"
    sys_version = ""

    @property
    def app_server(self) -> SnapVaultHTTPServer:
        return cast(SnapVaultHTTPServer, self.server)

    def setup(self) -> None:
        self.request.settimeout(15.0)
        super().setup()

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_security_headers(self, is_api: bool = False) -> None:
        self.send_header("Content-Security-Policy", CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if is_api:
            self.send_header("Cache-Control", "no-store")

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._send_security_headers(is_api=True)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for key, val in extra_headers:
                self.send_header(key, val)
        self.end_headers()
        self.wfile.write(body)

    def _send_static(self, filename: str, content_type: str) -> None:
        target = (_STATIC_DIR / filename).resolve()
        if not target.is_file() or target.parent != _STATIC_DIR.resolve():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Static asset not found"})
            return
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self._send_security_headers(is_api=False)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_download_stream(
        self,
        chunks: Iterator[bytes],
        *,
        size: int,
        filename: str,
    ) -> None:
        self.send_response(HTTPStatus.OK)
        self._send_security_headers(is_api=True)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(size))
        self.end_headers()
        for chunk in chunks:
            self.wfile.write(chunk)

    def _check_host_header(self) -> bool:
        host_values = self.headers.get_all("Host") or []
        if len(host_values) > 1:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Duplicate Host header"})
            return False
        host_hdr = (host_values[0] if host_values else "").strip().lower()
        if not host_hdr or host_hdr not in self.app_server.allowed_hosts:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid Host header"})
            return False
        return True

    def _check_post_csrf(self) -> bool:
        if not self._check_host_header():
            return False
        origin = (self.headers.get("Origin") or "").strip().lower()
        if origin and origin not in self.app_server.allowed_origins:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Cross-origin POST rejected"})
            return False
        fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if fetch_site and fetch_site not in ("same-origin", "none"):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Cross-site POST rejected"})
            return False
        return True

    def _read_json_body(self) -> dict[str, Any]:
        if self.headers.get("Transfer-Encoding"):
            raise PathValidationError("Transfer-Encoding is not supported")
        cl_values = self.headers.get_all("Content-Length") or []
        if len(cl_values) > 1:
            raise PathValidationError("Duplicate Content-Length header")
        raw_len = cl_values[0] if cl_values else "0"
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise PathValidationError("Invalid Content-Length") from exc
        if length < 0 or length > _MAX_BODY_BYTES:
            raise RepositoryError("Payload too large")
        if length == 0:
            return {}
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise PathValidationError("Content-Type must be application/json")
        try:
            parsed = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PathValidationError("Invalid JSON request body") from exc
        if not isinstance(parsed, dict):
            raise PathValidationError("JSON body must be an object")
        return parsed

    def _extract_cookie_session(self) -> str | None:
        cookie_hdr = self.headers.get("Cookie")
        if not cookie_hdr:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(cookie_hdr)
        except (CookieError, ValueError):
            return None
        morsel = cookie.get(_COOKIE_NAME)
        return morsel.value if morsel else None

    def _is_authenticated(self) -> bool:
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer ") and _constant_time_equal(
            auth_header[7:], self.app_server.auth_token
        ):
            return True
        session_id = self._extract_cookie_session()
        return bool(session_id and self.app_server.verify_session(session_id))

    def _require_auth(self) -> bool:
        if self._is_authenticated():
            return True
        self._send_json(
            HTTPStatus.UNAUTHORIZED,
            {"error": "Authentication required"},
            extra_headers=[("WWW-Authenticate", "Bearer")],
        )
        return False

    def _run_api(self, fn: Callable[[], None]) -> None:
        try:
            fn()
        except SnapshotNotFoundError as exc:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
        except (PathValidationError, RepositoryError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except CorruptDataError as exc:
            self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
        except SnapVaultError as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})

    def do_GET(self) -> None:
        if not self._check_host_header():
            return
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self._send_security_headers(is_api=False)
            self.end_headers()
            return
        if path in _STATIC_FILES:
            filename, ctype = _STATIC_FILES[path]
            self._send_static(filename, ctype)
            return
        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return
        if not path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return
        if self._require_auth():
            self._run_api(lambda: self._handle_api_get(path, parse_qs(parsed.query)))

    def _handle_api_get(self, path: str, query: dict[str, list[str]]) -> None:
        repo = self.app_server.repo
        if path == "/api/stats":
            with self.app_server.repo_lock:
                stats = repo.get_stats().to_dict()
            src = self.app_server.default_source
            stats["default_source"] = str(src) if src else None
            stats["repo_path"] = str(repo.root)
            self._send_json(HTTPStatus.OK, stats)
            return
        if path == "/api/snapshots":
            with self.app_server.repo_lock:
                snaps = list_snapshots(repo)
            items = [
                {
                    "id": s.id,
                    "created_at": s.created_at,
                    "source": s.source,
                    "label": s.label,
                    "file_count": s.file_count,
                    "total_bytes": s.total_bytes,
                    "root_checksum": s.root_checksum,
                    "skipped_symlinks": s.skipped_symlinks,
                }
                for s in snaps
            ]
            self._send_json(HTTPStatus.OK, {"snapshots": items})
            return
        if path.startswith("/api/snapshots/"):
            suffix = path[len("/api/snapshots/") :]
            if suffix.endswith("/file"):
                snap_id = validate_snapshot_id(suffix[: -len("/file")])
                rel_path = (query.get("path") or [""])[0]
                if not rel_path:
                    raise PathValidationError("Query parameter 'path' is required")
                with self.app_server.repo_lock, repo.lock(exclusive=False):
                    entry, chunk_iter = iter_snapshot_file_chunks(repo, snap_id, rel_path)
                    self._send_download_stream(
                        chunk_iter,
                        size=entry.size,
                        filename=sanitize_download_filename(rel_path),
                    )
                return
            snap_id = validate_snapshot_id(suffix)
            with self.app_server.repo_lock:
                manifest = load_snapshot(repo, snap_id, verify_checksum=True)
            self._send_json(HTTPStatus.OK, manifest.to_dict())
            return
        if path == "/api/diff":
            id_a, id_b = (query.get("a") or [""])[0], (query.get("b") or [""])[0]
            if not id_a or not id_b:
                raise PathValidationError("Query parameters 'a' and 'b' are required")
            with self.app_server.repo_lock:
                diff = diff_snapshots(repo, id_a, id_b)
            self._send_json(HTTPStatus.OK, diff.to_dict())
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown API endpoint"})

    def do_POST(self) -> None:
        if not self._check_post_csrf():
            return
        path = urlparse(self.path).path
        if path == "/api/session":
            self._run_api(self._handle_login)
            return
        if path == "/api/logout":
            self.app_server.revoke_session(self._extract_cookie_session())
            clear = f"{_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            self._send_json(HTTPStatus.OK, {"authenticated": False}, [("Set-Cookie", clear)])
            return
        if not path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return
        if self._require_auth():
            self._run_api(lambda: self._handle_api_post(path, self._read_json_body()))

    def _handle_login(self) -> None:
        if not self.app_server.acquire_login_slot():
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"error": "Too many failed login attempts; retry later"},
                [("Retry-After", str(int(_LOGIN_WINDOW_SECONDS)))],
            )
            return
        succeeded = False
        try:
            body = self._read_json_body()
            token = body.get("token")
            if not isinstance(token, str) or not _constant_time_equal(
                token, self.app_server.auth_token
            ):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid access token"})
                return
            succeeded = True
            session_id = self.app_server.issue_session()
            cookie_val = f"{_COOKIE_NAME}={session_id}; HttpOnly; SameSite=Strict; Path=/"
            self._send_json(HTTPStatus.OK, {"authenticated": True}, [("Set-Cookie", cookie_val)])
        finally:
            self.app_server.release_login_slot(succeeded=succeeded)

    def _handle_api_post(self, path: str, body: dict[str, Any]) -> None:
        repo = self.app_server.repo
        if path == "/api/verify":
            with self.app_server.repo_lock:
                report = verify_repo(repo)
            self._send_json(HTTPStatus.OK, report.to_dict())
            return
        if path == "/api/backup":
            raw_source = body.get("source")
            if raw_source is not None:
                if (
                    not isinstance(raw_source, str)
                    or not raw_source.strip()
                    or "\x00" in raw_source
                    or len(raw_source.strip()) > _MAX_SOURCE_LEN
                ):
                    raise PathValidationError(
                        "'source' must be a valid non-empty path string without NUL bytes"
                    )
                source_path = Path(raw_source.strip())
            elif self.app_server.default_source is not None:
                source_path = self.app_server.default_source
            else:
                raise PathValidationError("No source directory provided or configured")
            raw_label = body.get("label")
            if raw_label is not None:
                if not isinstance(raw_label, str) or "\x00" in raw_label:
                    raise PathValidationError("'label' must be a string without NUL bytes")
                trimmed_label = raw_label.strip()
                if len(trimmed_label) > _MAX_LABEL_LEN:
                    raise PathValidationError(
                        f"'label' exceeds maximum of {_MAX_LABEL_LEN} characters"
                    )
                label: str | None = trimmed_label or None
            else:
                label = None
            exclude_patterns = parse_exclude_patterns(body.get("exclude_patterns"))
            with self.app_server.repo_lock:
                manifest = create_snapshot(
                    repo, source_path, label=label, exclude_patterns=exclude_patterns
                )
            self._send_json(
                HTTPStatus.CREATED,
                {
                    "id": manifest.id,
                    "created_at": manifest.created_at,
                    "source": manifest.source,
                    "label": manifest.label,
                    "file_count": manifest.file_count,
                    "total_bytes": manifest.total_bytes,
                    "root_checksum": manifest.root_checksum,
                },
            )
            return
        if path == "/api/prune":
            policy = RetentionPolicy(
                keep_last=parse_non_neg_int(body.get("keep_last", 5), "keep_last"),
                keep_daily=parse_non_neg_int(body.get("keep_daily", 7), "keep_daily"),
                keep_weekly=parse_non_neg_int(body.get("keep_weekly", 4), "keep_weekly"),
                keep_monthly=parse_non_neg_int(body.get("keep_monthly", 6), "keep_monthly"),
            )
            dry_run = parse_bool(body.get("dry_run", True), "dry_run")
            with self.app_server.repo_lock:
                report = prune_repo(repo, policy, dry_run=dry_run)
            self._send_json(HTTPStatus.OK, report.to_dict())
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown API endpoint"})


def create_server(
    repo: CasRepository,
    host: str = "127.0.0.1",
    port: int = 8772,
    auth_token: str | None = None,
    default_source: Path | None = None,
) -> tuple[SnapVaultHTTPServer, str]:
    """Instantiate a loopback-only SnapVault HTTP server and return (server, token)."""
    token = auth_token or secrets.token_urlsafe(32)
    server = SnapVaultHTTPServer(
        (host, port), repo=repo, auth_token=token, default_source=default_source
    )
    return server, token

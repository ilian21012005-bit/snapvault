"""Unit tests for CLI end-to-end flows and hardened loopback Web API/auth/CSP."""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import quote

_SRC = str(Path(__file__).resolve().parents[1] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from snapvault.cas import CasRepository
from snapvault.cli import main as cli_main
from snapvault.models import PathValidationError, RepositoryError
from snapvault.snapshot import create_snapshot
from snapvault.web import CSP_HEADER, create_server
from snapvault.web_utils import (
    format_host_for_url,
    parse_exclude_patterns,
    sanitize_download_filename,
)


def _http_request(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, raw
    finally:
        conn.close()


class TestCliAndWeb(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo_dir = self.root / "vault"
        self.src_dir = self.root / "src"
        self.src_dir.mkdir()
        (self.src_dir / "hello.txt").write_text("hello world", encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_end_to_end(self) -> None:
        code, out, _ = self._run_cli(["init", "--repo", str(self.repo_dir), "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["status"], "initialized")

        code, out, _ = self._run_cli(
            ["backup", "--repo", str(self.repo_dir), "--source", str(self.src_dir), "--json"]
        )
        self.assertEqual(code, 0)
        snap1_id = json.loads(out)["snapshot"]["id"]

        (self.src_dir / "added.txt").write_text("second file", encoding="utf-8")
        code, out, _ = self._run_cli(
            [
                "backup",
                "--repo",
                str(self.repo_dir),
                "--source",
                str(self.src_dir),
                "--label",
                "v2",
                "--json",
            ]
        )
        self.assertEqual(code, 0)
        snap2_id = json.loads(out)["snapshot"]["id"]

        code, out, _ = self._run_cli(["list", "--repo", str(self.repo_dir), "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["snapshots"]), 2)

        code, out, _ = self._run_cli(["show", "--repo", str(self.repo_dir), snap1_id, "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["file_count"], 1)

        code, out, _ = self._run_cli(
            ["diff", "--repo", str(self.repo_dir), snap1_id, snap2_id, "--json"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["added"][0]["path"], "added.txt")

        restore_target = self.root / "cli_restore"
        code, out, _ = self._run_cli(
            [
                "restore",
                "--repo",
                str(self.repo_dir),
                snap2_id,
                "--target",
                str(restore_target),
                "--json",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual((restore_target / "added.txt").read_text(encoding="utf-8"), "second file")

        code, out, _ = self._run_cli(["verify", "--repo", str(self.repo_dir), "--json"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["ok"])

        code, out, _ = self._run_cli(
            [
                "prune",
                "--repo",
                str(self.repo_dir),
                "--keep-last",
                "1",
                "--dry-run",
                "--json",
            ]
        )
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["dry_run"])

    def test_web_loopback_auth_csp_and_endpoints(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        for non_loopback in (".".join(["0", "0", "0", "0"]), "192.0.2.1"):
            with self.assertRaises(RepositoryError):
                create_server(repo, host=non_loopback, port=0, auth_token="secret-test-token")

        server, token = create_server(
            repo,
            host="127.0.0.1",
            port=0,
            auth_token="test-bearer-token-123456",
            default_source=self.src_dir,
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            # 1. Public health + static CSP checks
            status, hdrs, raw = _http_request(port, "GET", "/api/health")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw)["status"], "ok")
            self.assertEqual(hdrs.get("content-security-policy"), CSP_HEADER)
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")

            status, hdrs, raw = _http_request(port, "GET", "/")
            self.assertEqual(status, 200)
            html = raw.decode("utf-8")
            self.assertEqual(hdrs.get("content-security-policy"), CSP_HEADER)
            self.assertNotRegex(html, re.compile(r"<script[^>]*>[^<\s]", re.IGNORECASE))
            self.assertNotIn("onclick=", html.lower())

            status, _, raw = _http_request(port, "GET", "/app.js")
            self.assertEqual(status, 200)
            js = raw.decode("utf-8")
            self.assertNotIn("innerHTML", js)
            self.assertNotIn("outerHTML", js)
            self.assertNotIn("insertAdjacentHTML", js)

            # 2. Unauthenticated protected API -> 401
            status, hdrs, _ = _http_request(port, "GET", "/api/stats")
            self.assertEqual(status, 401)
            self.assertEqual(hdrs.get("www-authenticate"), "Bearer")

            # 3. Bearer auth API flow
            auth_hdrs = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            status, _, raw = _http_request(
                port,
                "POST",
                "/api/backup",
                headers=auth_hdrs,
                body=json.dumps({"label": "api-1"}).encode("utf-8"),
            )
            self.assertEqual(status, 201)
            snap_id = json.loads(raw)["id"]

            status, _, raw = _http_request(port, "GET", "/api/stats", headers=auth_hdrs)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw)["snapshot_count"], 1)

            status, _, raw = _http_request(
                port, "GET", f"/api/snapshots/{snap_id}", headers=auth_hdrs
            )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw)["file_count"], 1)

            status, _, raw = _http_request(
                port, "POST", "/api/verify", headers=auth_hdrs, body=b"{}"
            )
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(raw)["ok"])

            status, _, raw = _http_request(
                port,
                "POST",
                "/api/prune",
                headers=auth_hdrs,
                body=json.dumps({"keep_last": 1, "dry_run": True}).encode("utf-8"),
            )
            self.assertEqual(status, 200)
            self.assertTrue(json.loads(raw)["dry_run"])

            # 4. Cookie session login + logout
            status, hdrs, _ = _http_request(
                port,
                "POST",
                "/api/session",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"token": token}).encode("utf-8"),
            )
            self.assertEqual(status, 200)
            cookie_hdr = hdrs.get("set-cookie", "")
            self.assertIn("HttpOnly", cookie_hdr)
            self.assertIn("SameSite=Strict", cookie_hdr)
            cookie_pair = cookie_hdr.split(";", 1)[0]

            status, _, _ = _http_request(port, "GET", "/api/stats", headers={"Cookie": cookie_pair})
            self.assertEqual(status, 200)

            status, _, _ = _http_request(
                port, "POST", "/api/logout", headers={"Cookie": cookie_pair}, body=b"{}"
            )
            self.assertEqual(status, 200)

            status, _, _ = _http_request(port, "GET", "/api/stats", headers={"Cookie": cookie_pair})
            self.assertEqual(status, 401)

            # 5. Cross-port Origin / Sec-Fetch-Site / non-JSON POST rejected
            status, hdrs, _ = _http_request(
                port,
                "POST",
                "/api/session",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"token": token}).encode("utf-8"),
            )
            fresh_cookie = hdrs.get("set-cookie", "").split(";", 1)[0]
            status, _, _ = _http_request(
                port,
                "POST",
                "/api/prune",
                headers={
                    "Cookie": fresh_cookie,
                    "Origin": f"http://127.0.0.1:{port + 1}",
                    "Content-Type": "application/json",
                },
                body=b'{"dry_run": true}',
            )
            self.assertEqual(status, 403)
            status, _, _ = _http_request(
                port,
                "POST",
                "/api/prune",
                headers={
                    "Cookie": fresh_cookie,
                    "Sec-Fetch-Site": "same-site",
                    "Content-Type": "application/json",
                },
                body=b'{"dry_run": true}',
            )
            self.assertEqual(status, 403)
            status, _, _ = _http_request(
                port,
                "POST",
                "/api/prune",
                headers={"Cookie": fresh_cookie, "Content-Type": "text/plain"},
                body=b'{"dry_run": true}',
            )
            self.assertEqual(status, 400)
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_backup_exclude_and_doctor(self) -> None:
        code, _, _ = self._run_cli(["init", "--repo", str(self.repo_dir), "--json"])
        self.assertEqual(code, 0)

        (self.src_dir / "skip.tmp").write_text("temp", encoding="utf-8")
        (self.src_dir / "ignored_dir").mkdir()
        (self.src_dir / "ignored_dir/secret.txt").write_text("skip dir", encoding="utf-8")

        code, out, _ = self._run_cli(
            [
                "backup",
                "--repo",
                str(self.repo_dir),
                "--source",
                str(self.src_dir),
                "--exclude",
                "*.tmp",
                "--exclude",
                "ignored_dir/",
                "--json",
            ]
        )
        self.assertEqual(code, 0)
        snap = json.loads(out)["snapshot"]
        self.assertEqual([f["path"] for f in snap["files"]], ["hello.txt"])

        code, out, _ = self._run_cli(["doctor", "--repo", str(self.repo_dir), "--json"])
        self.assertEqual(code, 0)
        doc = json.loads(out)
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["snapshot_count"], 1)
        self.assertEqual(doc["orphaned_chunk_count"], 0)

        # Introduce permission drift -> doctor exits 1 (POSIX permission bits)
        if os.name == "posix":
            os.chmod(self.repo_dir / "config.json", 0o644)
            code, out, _ = self._run_cli(["doctor", "--repo", str(self.repo_dir), "--json"])
            self.assertEqual(code, 1)
            self.assertFalse(json.loads(out)["ok"])

    def test_web_single_file_download_and_error_codes(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        nested = self.src_dir / "nested"
        nested.mkdir()
        (nested / "notes.txt").write_bytes(b"line1\nline2\n\x00binary")
        snap = create_snapshot(repo, self.src_dir)

        server, token = create_server(
            repo,
            host="127.0.0.1",
            port=0,
            auth_token="download-token-123456",
            default_source=self.src_dir,
        )
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()

        try:
            # Unauthenticated -> 401
            status, _, _ = _http_request(
                port,
                "GET",
                f"/api/snapshots/{snap.id}/file?path={quote('nested/notes.txt')}",
            )
            self.assertEqual(status, 401)

            auth_hdrs = {"Authorization": f"Bearer {token}"}
            # Valid download -> 200 raw bytes + security headers
            status, hdrs, raw = _http_request(
                port,
                "GET",
                f"/api/snapshots/{snap.id}/file?path={quote('nested/notes.txt')}",
                headers=auth_hdrs,
            )
            self.assertEqual(status, 200)
            self.assertEqual(raw, b"line1\nline2\n\x00binary")
            self.assertEqual(hdrs.get("content-type"), "application/octet-stream")
            self.assertEqual(hdrs.get("content-disposition"), 'attachment; filename="notes.txt"')
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            self.assertEqual(hdrs.get("cache-control"), "no-store")

            # Path traversal / invalid path / empty path -> 400
            for evil in ("../etc/passwd", "/etc/passwd", "a\\b.txt", ""):
                status, _, _ = _http_request(
                    port,
                    "GET",
                    f"/api/snapshots/{snap.id}/file?path={quote(evil)}",
                    headers=auth_hdrs,
                )
                self.assertEqual(status, 400, f"Expected 400 for {evil!r}")

            # Missing file or snapshot -> 404
            status, _, _ = _http_request(
                port,
                "GET",
                f"/api/snapshots/{snap.id}/file?path={quote('nested/absent.txt')}",
                headers=auth_hdrs,
            )
            self.assertEqual(status, 404)
            status, _, _ = _http_request(
                port,
                "GET",
                f"/api/snapshots/no-such-snap/file?path={quote('nested/notes.txt')}",
                headers=auth_hdrs,
            )
            self.assertEqual(status, 404)

            # Corrupt chunk on disk -> 409
            notes_entry = next(f for f in snap.files if f.path == "nested/notes.txt")
            cpath = repo.chunk_path(notes_entry.chunks[0].sha256)
            corrupt = bytearray(cpath.read_bytes())
            corrupt[-1] ^= 0xFF
            cpath.write_bytes(bytes(corrupt))
            status, _, _ = _http_request(
                port,
                "GET",
                f"/api/snapshots/{snap.id}/file?path={quote('nested/notes.txt')}",
                headers=auth_hdrs,
            )
            self.assertEqual(status, 409)
        finally:
            server.shutdown()
            server.server_close()

    def test_download_filename_sanitization_and_crlf_guard(self) -> None:
        self.assertEqual(
            sanitize_download_filename('dir/evil"\r\nX-Inject: 1;foo.txt'),
            "evilX-Inject: 1foo.txt",
        )
        self.assertEqual(sanitize_download_filename("nested/résumé.pdf"), "rsum.pdf")
        self.assertEqual(sanitize_download_filename(".."), "download.bin")

        repo = CasRepository.init(self.repo_dir)
        (self.src_dir / 'bad"name;test.txt').write_text("safe content", encoding="utf-8")
        snap = create_snapshot(repo, self.src_dir)

        server, token = create_server(
            repo, host="127.0.0.1", port=0, auth_token="sanitize-token-123"
        )
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            status, hdrs, raw = _http_request(
                port,
                "GET",
                f"/api/snapshots/{snap.id}/file?path={quote('bad"name;test.txt')}",
                headers={"Authorization": f"Bearer {token}"},
            )
            self.assertEqual(status, 200)
            self.assertEqual(raw, b"safe content")
            disp = hdrs.get("content-disposition", "")
            self.assertEqual(disp, 'attachment; filename="badnametest.txt"')
            self.assertNotIn("\r", disp)
            self.assertNotIn("\n", disp)
        finally:
            server.shutdown()
            server.server_close()

    def test_web_backup_exclude_patterns_and_validation(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        (self.src_dir / "drop.tmp").write_text("ignore", encoding="utf-8")
        server, token = create_server(
            repo,
            host="127.0.0.1",
            port=0,
            auth_token="exclude-token-12345",
            default_source=self.src_dir,
        )
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        hdrs = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        try:
            status, _, raw = _http_request(
                port,
                "POST",
                "/api/backup",
                headers=hdrs,
                body=json.dumps({"exclude_patterns": [" *.tmp "]}).encode("utf-8"),
            )
            self.assertEqual(status, 201)
            self.assertEqual(json.loads(raw)["file_count"], 1)

            invalid_payloads = [
                {"exclude_patterns": "*.tmp"},
                {"exclude_patterns": [123]},
                {"exclude_patterns": ["   "]},
                {"exclude_patterns": ["x" * 201]},
                {"exclude_patterns": [f"p{i}" for i in range(101)]},
            ]
            for payload in invalid_payloads:
                status, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/backup",
                    headers=hdrs,
                    body=json.dumps(payload).encode("utf-8"),
                )
                self.assertEqual(status, 400, f"Expected 400 for {payload!r}")
        finally:
            server.shutdown()
            server.server_close()

    def test_web_static_ui_v02_controls(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        server, _ = create_server(repo, host="127.0.0.1", port=0, auth_token="ui-token-12345")
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            status, _, raw_html = _http_request(port, "GET", "/")
            self.assertEqual(status, 200)
            html = raw_html.decode("utf-8")
            self.assertIn('id="backup-exclude"', html)
            self.assertIn('id="explorer-count-badge"', html)
            self.assertIn('<th class="num">Action</th>', html)

            status, _, raw_js = _http_request(port, "GET", "/app.js")
            self.assertEqual(status, 200)
            js = raw_js.decode("utf-8")
            self.assertNotIn("innerHTML", js)
            self.assertIn("downloadSnapshotFile", js)
            self.assertIn("handleGlobalKeydown", js)
            self.assertIn("prune-preview-btn", js)
            self.assertIn("URL.revokeObjectURL", js)
        finally:
            server.shutdown()
            server.server_close()

    def test_web_non_ascii_auth_and_nul_exclude_patterns(self) -> None:
        with self.assertRaises(PathValidationError):
            parse_exclude_patterns(["bad\x00.tmp"])

        repo = CasRepository.init(self.repo_dir)
        server, token = create_server(
            repo,
            host="127.0.0.1",
            port=0,
            auth_token="ascii-token-12345",
            default_source=self.src_dir,
        )
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            # Non-ASCII Bearer token -> clean 401 (no TypeError crash)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.putrequest("GET", "/api/stats")
                conn.putheader("Authorization", "Bearer café-token".encode("latin-1"))
                conn.endheaders()
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 401)
            finally:
                conn.close()

            # Non-ASCII JSON login token -> clean 401 (no TypeError crash)
            status, _, _ = _http_request(
                port,
                "POST",
                "/api/session",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"token": "héllo🔒"}).encode("utf-8"),
            )
            self.assertEqual(status, 401)

            # NUL byte in exclude_patterns -> 400
            status, _, _ = _http_request(
                port,
                "POST",
                "/api/backup",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
                body=json.dumps({"exclude_patterns": ["foo\x00bar"]}).encode("utf-8"),
            )
            self.assertEqual(status, 400)
        finally:
            server.shutdown()
            server.server_close()

    def test_web_streaming_download_content_length_and_ipv6_csrf(self) -> None:
        self.assertEqual(format_host_for_url("::1"), "[::1]")
        self.assertEqual(format_host_for_url("[::1]"), "[::1]")
        self.assertEqual(format_host_for_url("127.0.0.1"), "127.0.0.1")

        repo = CasRepository.init(self.repo_dir)
        big_payload = os.urandom(900_000)
        (self.src_dir / "stream.bin").write_bytes(big_payload)
        snap = create_snapshot(repo, self.src_dir)

        server, token = create_server(
            repo,
            host="::1",
            port=0,
            auth_token="ipv6-token-12345",
            default_source=self.src_dir,
        )
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            # Valid IPv6 streaming download with exact Content-Length
            conn = http.client.HTTPConnection("::1", port, timeout=5)
            try:
                conn.request(
                    "GET",
                    f"/api/snapshots/{snap.id}/file?path=stream.bin",
                    headers={"Authorization": f"Bearer {token}"},
                )
                resp = conn.getresponse()
                body = resp.read()
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.getheader("Content-Length"), str(len(big_payload)))
                self.assertEqual(body, big_payload)

                # Same-origin IPv6 POST allowed
                conn.request(
                    "POST",
                    "/api/verify",
                    body=b"{}",
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/json",
                        "Origin": f"http://[::1]:{port}",
                    },
                )
                resp2 = conn.getresponse()
                resp2.read()
                self.assertEqual(resp2.status, 200)

                # Cross-port IPv6 POST Origin rejected with 403
                conn.request(
                    "POST",
                    "/api/verify",
                    body=b"{}",
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/json",
                        "Origin": f"http://[::1]:{port + 1}",
                    },
                )
                resp3 = conn.getresponse()
                resp3.read()
                self.assertEqual(resp3.status, 403)
            finally:
                conn.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_doctor_handles_damaged_symlink_and_missing_repo(self) -> None:
        # Missing repo path -> clean error exit 1
        code, _, err = self._run_cli(["doctor", "--repo", str(self.root / "absent"), "--json"])
        self.assertEqual(code, 1)
        self.assertIn("does not exist", err)

        CasRepository.init(self.repo_dir)
        # Symlinked --repo flagged by doctor CLI
        sym_repo = self.root / "vault_link"
        sym_repo.symlink_to(self.repo_dir)
        code, out, _ = self._run_cli(["doctor", "--repo", str(sym_repo), "--json"])
        self.assertEqual(code, 1)
        self.assertTrue(
            any("root directory must not be a symlink" in i for i in json.loads(out)["issues"])
        )

        # Damaged repo (missing config.json) still produces DoctorReport JSON
        (self.repo_dir / "config.json").unlink()
        code, out, _ = self._run_cli(["doctor", "--repo", str(self.repo_dir), "--json"])
        self.assertEqual(code, 1)
        doc = json.loads(out)
        self.assertFalse(doc["ok"])
        self.assertTrue(any("config.json" in i for i in doc["issues"]))

    def test_web_dns_rebinding_host_guard_strict_prune_rate_limit_and_headers(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        server, token = create_server(
            repo,
            host="127.0.0.1",
            port=0,
            auth_token="hardened-token-12345",
            default_source=self.src_dir,
        )
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        auth_hdrs = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        try:
            # 1. Defense-in-depth headers present
            status, hdrs, _ = _http_request(port, "GET", "/api/health")
            self.assertEqual(status, 200)
            self.assertEqual(hdrs.get("cross-origin-resource-policy"), "same-origin")
            self.assertIn("camera=()", hdrs.get("permissions-policy", ""))

            # 2. DNS rebinding: attacker Host + matching attacker Origin rejected on GET & POST
            for evil_host in (f"evil.example:{port}", f"127.0.0.1:{port + 1}"):
                status, _, _ = _http_request(
                    port,
                    "GET",
                    "/api/stats",
                    headers={"Authorization": f"Bearer {token}", "Host": evil_host},
                )
                self.assertEqual(status, 403, f"GET should reject Host {evil_host!r}")

                status, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/verify",
                    headers={
                        **auth_hdrs,
                        "Host": evil_host,
                        "Origin": f"http://{evil_host}",
                    },
                    body=b"{}",
                )
                self.assertEqual(status, 403, f"POST should reject Host/Origin {evil_host!r}")

            # 3. Strict boolean validation on POST /api/prune dry_run
            for bad_dry_run in ("false", 0, 1, None):
                status, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/prune",
                    headers=auth_hdrs,
                    body=json.dumps({"dry_run": bad_dry_run}).encode("utf-8"),
                )
                self.assertEqual(status, 400, f"Expected 400 for dry_run={bad_dry_run!r}")

            # 4. Transfer-Encoding rejected on JSON POST
            status, _, _ = _http_request(
                port,
                "POST",
                "/api/verify",
                headers={**auth_hdrs, "Transfer-Encoding": "chunked"},
                body=b"{}",
            )
            self.assertEqual(status, 400)

            # 5. NUL byte / oversized label rejected on POST /api/backup
            for bad_label in ("bad\x00label", "x" * 257, 123):
                status, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/backup",
                    headers=auth_hdrs,
                    body=json.dumps({"label": bad_label}).encode("utf-8"),
                )
                self.assertEqual(status, 400, f"Expected 400 for label={bad_label!r}")

            # 6. Session FIFO eviction preserves newest sessions instead of clearing all
            first_sid = server.issue_session()
            newest_sid = first_sid
            for _ in range(64):
                newest_sid = server.issue_session()
            self.assertFalse(server.verify_session(first_sid))
            self.assertTrue(server.verify_session(newest_sid))

            # 7. Sliding-window rate limit on /api/session
            for _ in range(20):
                status, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/session",
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({"token": "wrong-token"}).encode("utf-8"),
                )
                self.assertEqual(status, 401)
            status, hdrs, _ = _http_request(
                port,
                "POST",
                "/api/session",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"token": token}).encode("utf-8"),
            )
            self.assertEqual(status, 429)
            self.assertIn("retry-after", hdrs)
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_version_and_invalid_serve_port(self) -> None:
        CasRepository.init(self.repo_dir)
        out, err = io.StringIO(), io.StringIO()
        with (
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
            self.assertRaises(SystemExit) as cm,
        ):
            cli_main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn("0.3.0", out.getvalue())

        code, _, err_txt = self._run_cli(["serve", "--repo", str(self.repo_dir), "--port", "70000"])
        self.assertEqual(code, 1)
        self.assertIn("Port must be between", err_txt)

    def test_web_duplicate_headers_and_concurrent_atomic_login_rate_limit(self) -> None:
        import socket
        from concurrent.futures import ThreadPoolExecutor

        repo = CasRepository.init(self.repo_dir)
        server, _token = create_server(
            repo,
            host="127.0.0.1",
            port=0,
            auth_token="concurrent-limit-token-12345",
            default_source=self.src_dir,
        )
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            # 1. Duplicate Host header -> 400 Bad Request
            raw_dup_host = (
                f"GET /api/health HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Host: evil.example:{port}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(raw_dup_host)
                resp_bytes = sock.recv(4096)
            self.assertIn(b"400 ", resp_bytes.splitlines()[0])

            # 2. Duplicate Content-Length header -> 400 Bad Request
            raw_dup_cl = (
                f"POST /api/session HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: 2\r\n"
                f"Content-Length: 2\r\n"
                f"Connection: close\r\n\r\n"
                "{}"
            ).encode("ascii")
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(raw_dup_cl)
                resp_bytes = sock.recv(4096)
            self.assertIn(b"400 ", resp_bytes.splitlines()[0])

            # 3. Concurrent burst of 30 invalid login attempts cannot bypass _MAX_LOGIN_FAILURES
            server.release_login_slot(succeeded=True)

            def _attempt(_idx: int) -> int:
                status, _, _ = _http_request(
                    port,
                    "POST",
                    "/api/session",
                    headers={"Content-Type": "application/json"},
                    body=json.dumps({"token": "wrong-concurrent-token"}).encode("utf-8"),
                )
                return status

            with ThreadPoolExecutor(max_workers=12) as pool:
                statuses = list(pool.map(_attempt, range(30)))

            self.assertEqual(statuses.count(401), 20)
            self.assertEqual(statuses.count(429), 10)
            self.assertEqual(server._login_in_flight, 0)
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_restore_file_round_trip_errors_and_multi_chunk(self) -> None:
        import hashlib
        import stat

        code, _, _ = self._run_cli(["init", "--repo", str(self.repo_dir), "--json"])
        self.assertEqual(code, 0)

        payload = bytearray()
        for idx in range(40_000):
            payload.extend(hashlib.sha256(b"cli-cdc-" + idx.to_bytes(4, "big")).digest())
        big_bytes = bytes(payload)  # 1.28 MiB -> guaranteed multi-chunk CDC
        nested = self.src_dir / "nested"
        nested.mkdir()
        (nested / "archive.bin").write_bytes(big_bytes)

        code, out, _ = self._run_cli(
            ["backup", "--repo", str(self.repo_dir), "--source", str(self.src_dir), "--json"]
        )
        self.assertEqual(code, 0)
        snap = json.loads(out)["snapshot"]
        snap_id = snap["id"]
        entry = next(f for f in snap["files"] if f["path"] == "nested/archive.bin")
        self.assertGreaterEqual(len(entry["chunks"]), 2)

        # Round-trip restore-file with --json into a new nested dir
        out_file = self.root / "recovered" / "sub" / "archive.bin"
        code, out, _ = self._run_cli(
            [
                "restore-file",
                "--repo",
                str(self.repo_dir),
                snap_id,
                "nested/archive.bin",
                "--output",
                str(out_file),
                "--json",
            ]
        )
        self.assertEqual(code, 0)
        meta = json.loads(out)
        self.assertEqual(meta["snapshot_id"], snap_id)
        self.assertEqual(meta["path"], "nested/archive.bin")
        self.assertEqual(meta["size"], len(big_bytes))
        self.assertEqual(meta["sha256"], hashlib.sha256(big_bytes).hexdigest())
        self.assertEqual(out_file.read_bytes(), big_bytes)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o600)

        # Refuses overwrite without --overwrite, succeeds with --overwrite (plain text output)
        code, _, err = self._run_cli(
            [
                "restore-file",
                "--repo",
                str(self.repo_dir),
                snap_id,
                "nested/archive.bin",
                "--output",
                str(out_file),
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("--overwrite", err)

        code, out, _ = self._run_cli(
            [
                "restore-file",
                "--repo",
                str(self.repo_dir),
                snap_id,
                "nested/archive.bin",
                "--output",
                str(out_file),
                "--overwrite",
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("nested/archive.bin", out)

        # Reject path traversal in rel_path and --output
        for bad_rel in ("../etc/passwd", "/etc/passwd", "nested\\archive.bin"):
            code, _, _ = self._run_cli(
                [
                    "restore-file",
                    "--repo",
                    str(self.repo_dir),
                    snap_id,
                    bad_rel,
                    "--output",
                    str(self.root / "bad_out.bin"),
                    "--json",
                ]
            )
            self.assertEqual(code, 1)
            self.assertFalse((self.root / "bad_out.bin").exists())

        code, _, _ = self._run_cli(
            [
                "restore-file",
                "--repo",
                str(self.repo_dir),
                snap_id,
                "hello.txt",
                "--output",
                str(self.root / "sub" / ".." / "escape.txt"),
                "--json",
            ]
        )
        self.assertEqual(code, 1)

        # Reject symlink --output and symlink parent directory
        outside_file = self.root / "outside.txt"
        outside_file.write_text("do-not-touch", encoding="utf-8")
        sym_out = self.root / "sym_out.txt"
        sym_out.symlink_to(outside_file)
        code, _, _ = self._run_cli(
            [
                "restore-file",
                "--repo",
                str(self.repo_dir),
                snap_id,
                "hello.txt",
                "--output",
                str(sym_out),
                "--overwrite",
            ]
        )
        self.assertEqual(code, 1)
        self.assertEqual(outside_file.read_text(encoding="utf-8"), "do-not-touch")

        outside_dir = self.root / "outside_dir"
        outside_dir.mkdir()
        sym_parent = self.root / "sym_parent"
        sym_parent.symlink_to(outside_dir)
        code, _, _ = self._run_cli(
            [
                "restore-file",
                "--repo",
                str(self.repo_dir),
                snap_id,
                "hello.txt",
                "--output",
                str(sym_parent / "hello.txt"),
            ]
        )
        self.assertEqual(code, 1)
        self.assertFalse((outside_dir / "hello.txt").exists())

        # Corrupt chunk on disk -> exit 1 and no output written
        repo = CasRepository.open(self.repo_dir)
        cpath = repo.chunk_path(entry["chunks"][-1]["sha256"])
        corrupt = bytearray(cpath.read_bytes())
        corrupt[-1] ^= 0xFF
        cpath.write_bytes(bytes(corrupt))
        corrupt_out = self.root / "corrupt_target" / "archive.bin"
        code, _, err = self._run_cli(
            [
                "restore-file",
                "--repo",
                str(self.repo_dir),
                snap_id,
                "nested/archive.bin",
                "--output",
                str(corrupt_out),
            ]
        )
        self.assertEqual(code, 1)
        self.assertFalse(corrupt_out.exists())
        self.assertFalse(corrupt_out.parent.exists())
        self.assertIn("Error:", err)

    def test_web_malformed_cookie_returns_401(self) -> None:
        from unittest.mock import patch

        repo = CasRepository.init(self.repo_dir)
        server, _token = create_server(
            repo,
            host="127.0.0.1",
            port=0,
            auth_token="cookie-test-token-12345",
            default_source=self.src_dir,
        )
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            # Invalid cookie syntax returns clean 401
            status, _, _ = _http_request(
                port,
                "GET",
                "/api/stats",
                headers={"Cookie": "snapvault_session=[bad;"},
            )
            self.assertEqual(status, 401)

            # CookieError raised inside SimpleCookie.load returns clean 401
            from http.cookies import CookieError

            with patch("snapvault.web.SimpleCookie.load", side_effect=CookieError("bad cookie")):
                status, _, _ = _http_request(
                    port,
                    "GET",
                    "/api/stats",
                    headers={"Cookie": "snapvault_session=abc"},
                )
            self.assertEqual(status, 401)
        finally:
            server.shutdown()
            server.server_close()

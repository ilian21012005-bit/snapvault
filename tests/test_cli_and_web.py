"""Unit tests for CLI end-to-end flows and hardened loopback Web API/auth/CSP."""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path

_SRC = str(Path(__file__).resolve().parents[1] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from snapvault.cas import CasRepository
from snapvault.cli import main as cli_main
from snapvault.models import RepositoryError
from snapvault.web import CSP_HEADER, create_server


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

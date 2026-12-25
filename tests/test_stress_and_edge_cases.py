"""Stress, concurrency, corruption recovery, Gear CDC shift-dedup, and full diff tests."""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

_SRC = str(Path(__file__).resolve().parents[1] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from snapvault import manifest as manifest_mod
from snapvault import snapshot as snapshot_mod
from snapvault.cas import AVG_CHUNK_SIZE, CasRepository, iter_chunks_from_stream
from snapvault.cli import main as cli_main
from snapvault.models import CorruptDataError, PathValidationError, SnapshotNotFoundError
from snapvault.snapshot import (
    create_snapshot,
    diff_snapshots,
    list_snapshots,
    load_snapshot,
    restore_snapshot,
)
from snapvault.verify import run_doctor, verify_repo
from snapvault.web import create_server


def _http_get(
    port: int,
    path: str,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request("GET", path, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, raw
    finally:
        conn.close()


def _fixed_chunk_shas(data: bytes, chunk_size: int = AVG_CHUNK_SIZE) -> set[str]:
    return {
        hashlib.sha256(data[offset : offset + chunk_size]).hexdigest()
        for offset in range(0, len(data), chunk_size)
    }


def _gear_chunk_shas(data: bytes) -> set[str]:
    return {
        hashlib.sha256(chunk).hexdigest() for chunk in iter_chunks_from_stream(io.BytesIO(data))
    }


class TestStressAndEdgeCases(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo_dir = self.root / "vault"
        self.src_dir = self.root / "src"
        self.src_dir.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_manifest_module_reexports_backward_compatible(self) -> None:
        for name in (
            "compute_root_checksum",
            "_manifest_body",
            "_parse_manifest_dict",
            "_require_non_neg_int",
            "serialize_manifest",
        ):
            self.assertIs(getattr(snapshot_mod, name), getattr(manifest_mod, name))

    def test_multithreaded_concurrent_readers_and_writer_locking(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        (self.src_dir / "seed.bin").write_bytes(hashlib.shake_128(b"seed").digest(200_000))
        baseline = create_snapshot(repo, self.src_dir, label="baseline")

        errors: list[BaseException] = []
        created_ids: list[str] = []
        ids_lock = threading.Lock()
        writer_done = threading.Event()

        def writer_worker() -> None:
            try:
                for idx in range(6):
                    writer_src = self.root / f"writer_src_{idx}"
                    writer_src.mkdir(exist_ok=True)
                    payload = hashlib.shake_128(f"writer-{idx}".encode()).digest(150_000)
                    (writer_src / "shared.bin").write_bytes(
                        (self.src_dir / "seed.bin").read_bytes()
                    )
                    (writer_src / f"gen_{idx}.bin").write_bytes(payload)
                    snap = create_snapshot(repo, writer_src, label=f"w-{idx}")
                    with ids_lock:
                        created_ids.append(snap.id)
            except BaseException as exc:  # pragma: no cover - surfaced by assertion
                errors.append(exc)
            finally:
                writer_done.set()

        def reader_worker(worker_idx: int) -> None:
            try:
                iterations = 0
                while not writer_done.is_set() or iterations < 4:
                    iterations += 1
                    snaps = list_snapshots(repo)
                    self.assertGreaterEqual(len(snaps), 1)
                    loaded = load_snapshot(repo, baseline.id)
                    self.assertEqual(loaded.id, baseline.id)
                    with ids_lock:
                        target_id = created_ids[-1] if created_ids else baseline.id
                    diff = diff_snapshots(repo, baseline.id, target_id)
                    self.assertEqual(diff.snapshot_a, baseline.id)
                    self.assertIsNotNone(diff.chunk_stats)
                    if iterations == 1:
                        restore_dir = self.root / f"restore_r{worker_idx}"
                        res = restore_snapshot(repo, baseline.id, restore_dir)
                        self.assertEqual(res["files_restored"], 1)
                        self.assertEqual(
                            (restore_dir / "seed.bin").read_bytes(),
                            (self.src_dir / "seed.bin").read_bytes(),
                        )
            except BaseException as exc:  # pragma: no cover - surfaced by assertion
                errors.append(exc)

        with ThreadPoolExecutor(max_workers=5) as pool:
            futures = [pool.submit(writer_worker)]
            futures.extend(pool.submit(reader_worker, idx) for idx in range(4))
            for fut in futures:
                fut.result(timeout=30)

        self.assertEqual(errors, [])
        self.assertEqual(len(created_ids), 6)
        self.assertEqual(len(list_snapshots(repo)), 7)
        self.assertTrue(verify_repo(repo).ok)
        self.assertTrue(run_doctor(repo).ok)

    def test_doctor_reports_leftover_tmp_files_from_interrupted_writes(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        (self.src_dir / "data.txt").write_text("atomic write safety", encoding="utf-8")
        snap = create_snapshot(repo, self.src_dir)
        shard_dir = repo.chunk_path(snap.files[0].chunks[0].sha256).parent

        leftovers = [
            repo.root / ".tmp-config-aborted",
            repo.snapshots_dir / ".tmp-manifest-aborted",
            shard_dir / ".tmp-chunk-aborted",
        ]
        for tmp_file in leftovers:
            tmp_file.write_bytes(b"partial")
            if os.name == "posix":
                os.chmod(tmp_file, 0o600)

        report = run_doctor(repo)
        self.assertFalse(report.ok)
        self.assertEqual(report.temp_file_count, 3)
        self.assertEqual(report.to_dict()["temp_file_count"], 3)
        for tmp_file in leftovers:
            rel = str(tmp_file.relative_to(repo.root))
            self.assertTrue(
                any(rel in issue and "temporary file" in issue for issue in report.issues),
                f"Expected doctor issue for {rel}, got {report.issues}",
            )

        for tmp_file in leftovers:
            tmp_file.unlink()
        clean_report = run_doctor(repo)
        self.assertTrue(clean_report.ok)
        self.assertEqual(clean_report.temp_file_count, 0)

    def test_doctor_detects_partially_corrupt_manifest_and_altered_chunk(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        (self.src_dir / "alpha.txt").write_text("alpha payload", encoding="utf-8")
        (self.src_dir / "beta.bin").write_bytes(b"B" * 2048)
        snap = create_snapshot(repo, self.src_dir)

        manifest_path = repo.snapshots_dir / f"{snap.id}.json"
        original_manifest = manifest_path.read_text(encoding="utf-8")
        chunk_path = repo.chunk_path(snap.files[0].chunks[0].sha256)
        original_chunk = chunk_path.read_bytes()

        # 1. Truncated JSON manifest
        manifest_path.write_text(original_manifest[: len(original_manifest) // 2], encoding="utf-8")
        if os.name == "posix":
            os.chmod(manifest_path, 0o600)
        rep_trunc = run_doctor(repo)
        self.assertFalse(rep_trunc.ok)
        self.assertTrue(any(snap.id in issue for issue in rep_trunc.issues))

        # 2. Invalid UTF-8 bytes in manifest must raise CorruptDataError (not UnicodeDecodeError)
        manifest_path.write_bytes(b"\xff\xfe\x00invalid-utf8")
        if os.name == "posix":
            os.chmod(manifest_path, 0o600)
        with self.assertRaises(CorruptDataError):
            load_snapshot(repo, snap.id)
        rep_utf8 = run_doctor(repo)
        self.assertFalse(rep_utf8.ok)
        self.assertTrue(any(snap.id in issue for issue in rep_utf8.issues))

        # 3. Altered chunk bytes + valid manifest restored
        manifest_path.write_text(original_manifest, encoding="utf-8")
        if os.name == "posix":
            os.chmod(manifest_path, 0o600)
        tampered = bytearray(original_chunk)
        tampered[-1] ^= 0xFF
        chunk_path.write_bytes(bytes(tampered))
        if os.name == "posix":
            os.chmod(chunk_path, 0o600)
        rep_chunk = run_doctor(repo)
        self.assertFalse(rep_chunk.ok)
        self.assertEqual(rep_chunk.corrupt_chunk_count, 1)
        self.assertEqual(rep_chunk.to_dict()["corrupt_chunk_count"], 1)
        self.assertTrue(
            any("zlib" in i.lower() or "bitrot" in i.lower() for i in rep_chunk.issues),
            f"Expected corruption message, got {rep_chunk.issues}",
        )

    def test_gear_cdc_outperforms_fixed_chunking_on_prepended_bytes(self) -> None:
        base_data = hashlib.shake_128(b"snapvault-cdc-shift-proof").digest(2 * 1024 * 1024)
        shifted_data = b"INSERTED-HEADER-137-BYTES-" + b"X" * 111 + base_data

        gear_base = _gear_chunk_shas(base_data)
        gear_shifted = _gear_chunk_shas(shifted_data)
        gear_reuse_pct = (len(gear_base & gear_shifted) / len(gear_shifted)) * 100.0

        fixed_base = _fixed_chunk_shas(base_data, AVG_CHUNK_SIZE)
        fixed_shifted = _fixed_chunk_shas(shifted_data, AVG_CHUNK_SIZE)
        fixed_reuse_pct = (len(fixed_base & fixed_shifted) / len(fixed_shifted)) * 100.0

        self.assertGreaterEqual(len(gear_base), 8)
        self.assertGreater(gear_reuse_pct, 75.0, f"Gear CDC reuse too low: {gear_reuse_pct:.1f}%")
        self.assertEqual(
            fixed_reuse_pct,
            0.0,
            f"Expected fixed chunking to break on prepend, got {fixed_reuse_pct:.1f}%",
        )
        self.assertGreater(gear_reuse_pct - fixed_reuse_pct, 75.0)

    def test_diff_full_python_cli_and_http_contracts(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        unchanged_bytes = hashlib.shake_128(b"unchanged").digest(300_000)
        removed_bytes = b"R" * 4096
        mod_v1 = b"M" * 1000
        mod_v2 = b"M" * 2500
        added_bytes = hashlib.shake_128(b"added").digest(200_000)

        (self.src_dir / "keep.bin").write_bytes(unchanged_bytes)
        (self.src_dir / "gone.txt").write_bytes(removed_bytes)
        (self.src_dir / "edit.txt").write_bytes(mod_v1)
        s1 = create_snapshot(repo, self.src_dir, label="s1")

        (self.src_dir / "gone.txt").unlink()
        (self.src_dir / "edit.txt").write_bytes(mod_v2)
        (self.src_dir / "new.bin").write_bytes(added_bytes)
        s2 = create_snapshot(repo, self.src_dir, label="s2")

        # 1. Python API: added, removed, modified (with delta), unchanged, chunk_stats
        diff = diff_snapshots(repo, s1.id, s2.id)
        self.assertEqual(diff.snapshot_a, s1.id)
        self.assertEqual(diff.snapshot_b, s2.id)
        self.assertEqual([i.path for i in diff.added], ["new.bin"])
        self.assertEqual(diff.added[0].size_delta, len(added_bytes))
        self.assertEqual([i.path for i in diff.removed], ["gone.txt"])
        self.assertEqual(diff.removed[0].size_delta, -len(removed_bytes))
        self.assertEqual([i.path for i in diff.modified], ["edit.txt"])
        self.assertEqual(diff.modified[0].old_size, len(mod_v1))
        self.assertEqual(diff.modified[0].new_size, len(mod_v2))
        self.assertEqual(diff.modified[0].size_delta, len(mod_v2) - len(mod_v1))
        self.assertEqual(diff.unchanged, ("keep.bin",))
        self.assertEqual(diff.unchanged_count, 1)
        self.assertEqual(diff.added_bytes, len(added_bytes))
        self.assertEqual(diff.removed_bytes, len(removed_bytes))
        self.assertEqual(diff.size_delta, s2.total_bytes - s1.total_bytes)

        self.assertIsNotNone(diff.chunk_stats)
        assert diff.chunk_stats is not None
        self.assertGreater(diff.chunk_stats.reused_chunks, 0)
        self.assertGreater(diff.chunk_stats.unique_a_chunks, 0)
        self.assertGreater(diff.chunk_stats.unique_b_chunks, 0)
        self.assertGreater(diff.chunk_stats.reuse_pct, 0.0)
        self.assertLess(diff.chunk_stats.reuse_pct, 100.0)

        # Identical snapshot diff -> 0 changes, 100% chunk reuse
        same = diff_snapshots(repo, s1.id, s1.id)
        self.assertEqual(same.added, ())
        self.assertEqual(same.modified, ())
        self.assertEqual(same.removed, ())
        self.assertEqual(same.unchanged_count, 3)
        self.assertEqual(same.size_delta, 0)
        assert same.chunk_stats is not None
        self.assertEqual(same.chunk_stats.reuse_pct, 100.0)

        with self.assertRaises(SnapshotNotFoundError):
            diff_snapshots(repo, s1.id, "missing-snapshot-id")
        with self.assertRaises(PathValidationError):
            diff_snapshots(repo, "../escape", s2.id)

        # 2. CLI text + JSON output
        code, text_out, _ = self._run_cli(["diff", "--repo", str(self.repo_dir), s1.id, s2.id])
        self.assertEqual(code, 0)
        self.assertIn("+1 ~1 -1", text_out)
        self.assertIn("Chunks: reused", text_out)
        self.assertIn("[added] new.bin", text_out)
        self.assertIn("[modified] edit.txt", text_out)
        self.assertIn("[removed] gone.txt", text_out)

        code, json_out, _ = self._run_cli(
            ["diff", "--repo", str(self.repo_dir), s1.id, s2.id, "--json"]
        )
        self.assertEqual(code, 0)
        parsed = json.loads(json_out)
        self.assertEqual(parsed["unchanged"], ["keep.bin"])
        self.assertEqual(parsed["modified"][0]["size_delta"], len(mod_v2) - len(mod_v1))
        self.assertIn("chunk_stats", parsed)

        # 3. HTTP API: 200 (?from=&to= and ?a=&b=), 400, 401, 404
        server, token = create_server(repo, host="127.0.0.1", port=0, auth_token="diff-tok-123")
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        auth = {"Authorization": f"Bearer {token}"}
        try:
            # 401 unauthenticated
            st, _, _ = _http_get(port, f"/api/diff?from={s1.id}&to={s2.id}")
            self.assertEqual(st, 401)
            # 401 wrong token
            st, _, _ = _http_get(
                port,
                f"/api/diff?from={s1.id}&to={s2.id}",
                headers={"Authorization": "Bearer wrong-token"},
            )
            self.assertEqual(st, 401)
            # 200 canonical ?from=&to=
            st, _, raw = _http_get(port, f"/api/diff?from={s1.id}&to={s2.id}", headers=auth)
            self.assertEqual(st, 200)
            payload = json.loads(raw)
            self.assertEqual(payload["snapshot_a"], s1.id)
            self.assertEqual(payload["snapshot_b"], s2.id)
            self.assertEqual(payload["modified"][0]["size_delta"], 1500)
            self.assertIn("chunk_stats", payload)
            # 200 backward-compatible ?a=&b=
            st, _, raw_legacy = _http_get(port, f"/api/diff?a={s1.id}&b={s2.id}", headers=auth)
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw_legacy), payload)
            # 400 missing params
            st, _, _ = _http_get(port, "/api/diff", headers=auth)
            self.assertEqual(st, 400)
            st, _, _ = _http_get(port, f"/api/diff?from={s1.id}", headers=auth)
            self.assertEqual(st, 400)
            # 400 traversal / invalid IDs
            st, _, _ = _http_get(port, f"/api/diff?from=../etc/passwd&to={s2.id}", headers=auth)
            self.assertEqual(st, 400)
            # 400 duplicate & conflicting params
            st, _, _ = _http_get(
                port, f"/api/diff?from={s1.id}&from={s2.id}&to={s2.id}", headers=auth
            )
            self.assertEqual(st, 400)
            st, _, _ = _http_get(port, f"/api/diff?from={s1.id}&a={s2.id}&to={s2.id}", headers=auth)
            self.assertEqual(st, 400)
            # 404 unknown snapshot
            st, _, _ = _http_get(port, f"/api/diff?from={s1.id}&to=does-not-exist", headers=auth)
            self.assertEqual(st, 404)
        finally:
            server.shutdown()
            server.server_close()

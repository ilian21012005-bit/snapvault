"""Unit tests for anti-bitrot verification, GFS retention, and chunk garbage collection."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

_SRC = str(Path(__file__).resolve().parents[1] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from snapvault.cas import CasRepository
from snapvault.models import CorruptDataError, RetentionPolicy, SnapshotManifest
from snapvault.retention import prune_repo, select_gfs_retention
from snapvault.snapshot import compute_root_checksum, create_snapshot, restore_snapshot
from snapvault.verify import verify_repo


def _fake_manifest(snap_id: str, created_at: str) -> SnapshotManifest:
    return SnapshotManifest(
        id=snap_id,
        created_at=created_at,
        source="/tmp/src",
        label=None,
        file_count=0,
        total_bytes=0,
        files=(),
        root_checksum="0" * 64,
    )


class TestVerifyAndRetention(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo_dir = self.root / "vault"
        self.src_dir = self.root / "src"
        self.src_dir.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_verify_detects_bitrot_missing_chunk_and_tampered_manifest(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        (self.src_dir / "doc.txt").write_text("important immutable payload", encoding="utf-8")
        snap = create_snapshot(repo, self.src_dir)

        healthy = verify_repo(repo)
        self.assertTrue(healthy.ok)
        self.assertEqual(healthy.chunks_checked, 1)
        self.assertEqual(healthy.snapshots_checked, 1)

        # Flip 1 byte in stored zlib chunk to simulate bitrot
        chunk_sha = snap.files[0].chunks[0].sha256
        chunk_file = repo.chunk_path(chunk_sha)
        original_bytes = bytearray(chunk_file.read_bytes())
        corrupted = bytearray(original_bytes)
        corrupted[-1] ^= 0xFF
        chunk_file.write_bytes(bytes(corrupted))

        report_corrupt = verify_repo(repo)
        self.assertFalse(report_corrupt.ok)
        self.assertEqual(report_corrupt.chunks_corrupt, 1)
        self.assertEqual(report_corrupt.snapshots_corrupt, 1)

        with self.assertRaises(CorruptDataError):
            restore_snapshot(repo, snap.id, self.root / "restore_fail")

        # Restore valid chunk, then test missing chunk detection
        chunk_file.write_bytes(bytes(original_bytes))
        chunk_file.unlink()
        report_missing = verify_repo(repo)
        self.assertFalse(report_missing.ok)
        self.assertGreaterEqual(report_missing.chunks_missing, 1)

        # Restore chunk and tamper snapshot manifest root_checksum
        chunk_file.write_bytes(bytes(original_bytes))
        m_path = repo.snapshots_dir / f"{snap.id}.json"
        m_json = json.loads(m_path.read_text(encoding="utf-8"))
        m_json["label"] = "tampered"
        m_path.write_text(json.dumps(m_json), encoding="utf-8")

        report_manifest = verify_repo(repo)
        self.assertFalse(report_manifest.ok)
        self.assertEqual(report_manifest.snapshots_corrupt, 1)

    def test_gfs_retention_policy_buckets(self) -> None:
        snaps = [
            _fake_manifest("s-nov-10b", "2026-11-10T18:00:00Z"),
            _fake_manifest("s-nov-10a", "2026-11-10T08:00:00Z"),
            _fake_manifest("s-nov-09", "2026-11-09T12:00:00Z"),
            _fake_manifest("s-nov-02", "2026-11-02T12:00:00Z"),
            _fake_manifest("s-oct-20", "2026-10-20T12:00:00Z"),
            _fake_manifest("s-sep-15", "2026-09-15T12:00:00Z"),
        ]
        policy = RetentionPolicy(keep_last=1, keep_daily=2, keep_weekly=3, keep_monthly=3)
        kept, deleted = select_gfs_retention(snaps, policy)

        # Nov 10b (last+daily+weekly+monthly), Nov 09 (daily2), Nov 02 (week),
        # Oct 20 (week3+month2), Sep 15 (month3) -> only s-nov-10a is redundant!
        self.assertEqual(deleted, ["s-nov-10a"])
        self.assertEqual(len(kept), 5)

    def test_prune_dry_run_and_chunk_gc(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        (self.src_dir / "shared.bin").write_bytes(b"SHARED" * 100)
        (self.src_dir / "ephemeral.bin").write_bytes(b"OLD_ONLY" * 100)
        s1 = create_snapshot(repo, self.src_dir, label="old")

        (self.src_dir / "ephemeral.bin").unlink()
        (self.src_dir / "new.bin").write_bytes(b"NEW_ONLY" * 100)
        s2 = create_snapshot(repo, self.src_dir, label="new")

        # Force s1 timestamp into an older month so GFS policy with keep_last=1 deletes s1
        s1_path = repo.snapshots_dir / f"{s1.id}.json"
        s1_dict = json.loads(s1_path.read_text(encoding="utf-8"))
        s1_dict["created_at"] = "2026-01-01T00:00:00.000000Z"
        body = dict(s1_dict)
        body.pop("root_checksum", None)
        s1_dict["root_checksum"] = compute_root_checksum(body)
        s1_path.write_text(json.dumps(s1_dict), encoding="utf-8")

        policy = RetentionPolicy(keep_last=1, keep_daily=1, keep_weekly=1, keep_monthly=1)
        preview = prune_repo(repo, policy, dry_run=True)
        self.assertTrue(preview.dry_run)
        self.assertEqual(preview.kept_ids, (s2.id,))
        self.assertEqual(preview.deleted_ids, (s1.id,))
        self.assertEqual(preview.chunks_removed, 1)
        self.assertTrue(s1_path.exists())

        executed = prune_repo(repo, policy, dry_run=False)
        self.assertFalse(executed.dry_run)
        self.assertEqual(executed.deleted_ids, (s1.id,))
        self.assertEqual(executed.chunks_removed, 1)
        self.assertGreater(executed.bytes_reclaimed, 0)
        self.assertFalse(s1_path.exists())
        self.assertTrue(verify_repo(repo).ok)

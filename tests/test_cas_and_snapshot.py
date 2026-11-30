"""Unit tests for CAS chunking, deduplication, snapshots, diff, and restore safety."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

_SRC = str(Path(__file__).resolve().parents[1] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from snapvault.cas import MAX_CHUNK_SIZE, MIN_CHUNK_SIZE, CasRepository, iter_chunks_from_stream
from snapvault.models import CorruptDataError, PathValidationError, RestoreConflictError
from snapvault.snapshot import (
    compute_root_checksum,
    create_snapshot,
    diff_snapshots,
    list_snapshots,
    load_snapshot,
    restore_snapshot,
)


def _pseudo_random_bytes(seed: bytes, size: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < size:
        digest = hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        out.extend(digest)
        counter += 1
    return bytes(out[:size])


class TestCasAndSnapshot(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo_dir = self.root / "vault"
        self.src_dir = self.root / "source"
        self.src_dir.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_init_permissions_and_cdc_bounds(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        self.assertEqual(stat.S_IMODE(repo.root.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(repo.config_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(repo.db_path.stat().st_mode), 0o600)

        payload = _pseudo_random_bytes(b"seed-cdc", 1024 * 1024 + 17)
        chunks = list(iter_chunks_from_stream(io.BytesIO(payload)))
        self.assertGreaterEqual(len(chunks), 2)
        for chunk in chunks[:-1]:
            self.assertGreaterEqual(len(chunk), MIN_CHUNK_SIZE)
            self.assertLessEqual(len(chunk), MAX_CHUNK_SIZE)
        self.assertEqual(b"".join(chunks), payload)

        # CDC alignment after inserting a 128-byte prefix
        shifted = b"X" * 128 + payload
        shifted_chunks = list(iter_chunks_from_stream(io.BytesIO(shifted)))
        orig_set = {hashlib.sha256(c).hexdigest() for c in chunks}
        shifted_set = {hashlib.sha256(c).hexdigest() for c in shifted_chunks}
        self.assertGreater(len(orig_set & shifted_set), 0)

    def test_dedup_ratio_and_safe_walk(self) -> None:
        # Place repo inside source_dir to verify repo dir is skipped cleanly
        nested_repo_dir = self.src_dir / ".snapvault-nested"
        repo = CasRepository.init(nested_repo_dir)

        outside_secret = self.root / "outside.txt"
        outside_secret.write_text("TOP SECRET OUTSIDE", encoding="utf-8")
        (self.src_dir / "escape_link.txt").symlink_to(outside_secret)

        big_block = _pseudo_random_bytes(b"dedup-block", 300_000)
        (self.src_dir / "a.bin").write_bytes(big_block)
        (self.src_dir / "b.bin").write_bytes(big_block)
        (self.src_dir / "empty.txt").write_bytes(b"")

        snap1 = create_snapshot(repo, self.src_dir, label="first")
        self.assertEqual(snap1.skipped_symlinks, 1)
        self.assertEqual(snap1.file_count, 3)
        paths1 = {f.path for f in snap1.files}
        self.assertEqual(paths1, {"a.bin", "b.bin", "empty.txt"})

        snap2 = create_snapshot(repo, self.src_dir, label="second")
        stats = repo.get_stats()
        self.assertEqual(stats.snapshot_count, 2)
        self.assertGreater(stats.dedup_ratio, 2.5)
        self.assertGreater(stats.space_savings_pct, 50.0)
        self.assertEqual(len(list_snapshots(repo)), 2)
        self.assertEqual(load_snapshot(repo, snap2.id).root_checksum, snap2.root_checksum)

    def test_diff_and_atomic_restore(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        sub = self.src_dir / "nested"
        sub.mkdir()
        (sub / "keep.txt").write_text("keep", encoding="utf-8")
        (sub / "modify.txt").write_text("v1", encoding="utf-8")
        (sub / "remove.txt").write_text("bye", encoding="utf-8")
        os.chmod(sub / "keep.txt", 0o700)

        s1 = create_snapshot(repo, self.src_dir, label="s1")

        (sub / "modify.txt").write_text("v2-updated", encoding="utf-8")
        (sub / "remove.txt").unlink()
        (sub / "add.txt").write_text("hello", encoding="utf-8")

        s2 = create_snapshot(repo, self.src_dir, label="s2")
        diff = diff_snapshots(repo, s1.id, s2.id)
        self.assertEqual([i.path for i in diff.added], ["nested/add.txt"])
        self.assertEqual([i.path for i in diff.modified], ["nested/modify.txt"])
        self.assertEqual([i.path for i in diff.removed], ["nested/remove.txt"])
        self.assertEqual(diff.unchanged_count, 1)

        restore_dir = self.root / "restored"
        summary = restore_snapshot(repo, s1.id, restore_dir)
        self.assertEqual(summary["files_restored"], 3)
        self.assertEqual((restore_dir / "nested/modify.txt").read_text(encoding="utf-8"), "v1")
        self.assertEqual(stat.S_IMODE((restore_dir / "nested/keep.txt").stat().st_mode), 0o700)

        with self.assertRaises(RestoreConflictError):
            restore_snapshot(repo, s1.id, restore_dir, overwrite=False)
        restore_snapshot(repo, s2.id, restore_dir, overwrite=True)
        self.assertEqual(
            (restore_dir / "nested/modify.txt").read_text(encoding="utf-8"), "v2-updated"
        )

    def test_restore_rejects_path_traversal_and_symlink_escape(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        (self.src_dir / "ok.txt").write_text("safe", encoding="utf-8")
        snap = create_snapshot(repo, self.src_dir)

        manifest_path = repo.snapshots_dir / f"{snap.id}.json"
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))

        for evil_path in ("../escape.txt", "/tmp/abs.txt", "sub/../../escape.txt", "C:\\evil.txt"):
            tampered = dict(raw)
            tampered_file = dict(raw["files"][0], path=evil_path)
            tampered["files"] = [tampered_file]
            body = dict(tampered)
            body.pop("root_checksum", None)
            tampered["root_checksum"] = compute_root_checksum(body)
            manifest_path.write_text(json.dumps(tampered), encoding="utf-8")

            target = self.root / "restore_evil"
            with self.assertRaises((PathValidationError, CorruptDataError)):
                restore_snapshot(repo, snap.id, target)
            self.assertFalse((self.root / "escape.txt").exists())

        # Restore valid manifest but place an escaping symlink inside restore target
        manifest_path.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
        (self.src_dir / "dir").mkdir()
        (self.src_dir / "dir/file.txt").write_text("data", encoding="utf-8")
        snap_nested = create_snapshot(repo, self.src_dir)

        target_sym = self.root / "restore_sym"
        target_sym.mkdir()
        outside_dir = self.root / "outside_target"
        outside_dir.mkdir()
        (target_sym / "dir").symlink_to(outside_dir)

        with self.assertRaises(PathValidationError):
            restore_snapshot(repo, snap_nested.id, target_sym)
        self.assertFalse((outside_dir / "file.txt").exists())

    def test_corrupt_and_duplicate_manifest_rejected(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        (self.src_dir / "a.txt").write_text("alpha", encoding="utf-8")
        snap = create_snapshot(repo, self.src_dir, label="clean")

        manifest_path = repo.snapshots_dir / f"{snap.id}.json"
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        # Duplicate entry path in manifest (with recomputed checksum) must raise CorruptDataError
        dup_entry = dict(raw["files"][0])
        raw["files"].append(dup_entry)
        raw["file_count"] = len(raw["files"])
        body = {k: v for k, v in raw.items() if k != "root_checksum"}
        raw["root_checksum"] = compute_root_checksum(body)
        manifest_path.write_text(json.dumps(raw), encoding="utf-8")
        with self.assertRaises(CorruptDataError):
            load_snapshot(repo, snap.id)

        # Invalid JSON in snapshot directory must make list_snapshots raise CorruptDataError
        manifest_path.write_text("{not-json", encoding="utf-8")
        with self.assertRaises(CorruptDataError):
            list_snapshots(repo)

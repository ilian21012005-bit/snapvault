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
from snapvault.ignore import _glob_to_regex
from snapvault.models import (
    CorruptDataError,
    PathValidationError,
    RepositoryError,
    RestoreConflictError,
    SnapshotNotFoundError,
)
from snapvault.snapshot import (
    _is_ignored,
    _load_ignore_patterns,
    compute_root_checksum,
    create_snapshot,
    diff_snapshots,
    iter_snapshot_file_chunks,
    list_snapshots,
    load_snapshot,
    read_snapshot_file_bytes,
    restore_snapshot,
    restore_snapshot_file,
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
        if os.name == "posix":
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
        if os.name == "posix":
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

    def test_ignore_pattern_matching_rules(self) -> None:
        (self.src_dir / ".snapvaultignore").write_text(
            "\n# comment line\n\n*.tmp\n__pycache__/\ndist/**\nfoo/*.log\n",
            encoding="utf-8",
        )
        patterns = _load_ignore_patterns(self.src_dir, extra_patterns=[" *.bak ", ""])
        self.assertEqual(patterns, ["*.tmp", "__pycache__/", "dist/**", "foo/*.log", "*.bak"])

        self.assertTrue(_is_ignored("note.tmp", False, patterns))
        self.assertTrue(_is_ignored("sub/note.tmp", False, patterns))
        self.assertTrue(_is_ignored("sub/old.bak", False, patterns))
        self.assertTrue(_is_ignored("__pycache__", True, patterns))
        self.assertTrue(_is_ignored("pkg/__pycache__/mod.pyc", False, patterns))
        self.assertFalse(_is_ignored("__pycache__", False, patterns))
        self.assertTrue(_is_ignored("dist/bundle.js", False, patterns))
        self.assertTrue(_is_ignored("dist/assets/logo.png", False, patterns))
        self.assertTrue(_is_ignored("foo/app.log", False, patterns))
        self.assertFalse(_is_ignored("foo/nested/app.log", False, patterns))
        self.assertFalse(_is_ignored("src/main.py", False, patterns))

    def test_snapshot_respects_snapvaultignore_and_excludes(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        (self.src_dir / ".snapvaultignore").write_text(
            "# ignore build & temps\n*.tmp\n__pycache__/\ndist/**\nfoo/*.log\n",
            encoding="utf-8",
        )
        (self.src_dir / "keep.txt").write_text("keep me", encoding="utf-8")
        (self.src_dir / "skip.tmp").write_text("temp", encoding="utf-8")
        (self.src_dir / "extra.bak").write_text("backup", encoding="utf-8")
        (self.src_dir / "__pycache__").mkdir()
        (self.src_dir / "__pycache__/mod.cpython-312.pyc").write_bytes(b"\x00\x01")
        (self.src_dir / "dist").mkdir()
        (self.src_dir / "dist/app.js").write_text("console.log(1);", encoding="utf-8")
        (self.src_dir / "foo").mkdir()
        (self.src_dir / "foo/app.log").write_text("log", encoding="utf-8")
        (self.src_dir / "foo/sub").mkdir()
        (self.src_dir / "foo/sub/nested.log").write_text("kept nested log", encoding="utf-8")

        snap = create_snapshot(repo, self.src_dir, exclude_patterns=["*.bak"])
        paths = {f.path for f in snap.files}
        self.assertEqual(paths, {".snapvaultignore", "foo/sub/nested.log", "keep.txt"})

    def test_snapvaultignore_symlink_guard(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        outside_ignore = self.root / "outside_ignore"
        outside_ignore.write_text("*.txt\n", encoding="utf-8")
        (self.src_dir / ".snapvaultignore").symlink_to(outside_ignore)
        (self.src_dir / "keep.txt").write_text("must not be ignored", encoding="utf-8")

        self.assertEqual(_load_ignore_patterns(self.src_dir), [])
        snap = create_snapshot(repo, self.src_dir)
        self.assertEqual([f.path for f in snap.files], ["keep.txt"])

    def test_read_snapshot_file_bytes_and_errors(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        payload = _pseudo_random_bytes(b"single-file", 250_000)
        (self.src_dir / "docs").mkdir()
        (self.src_dir / "docs/blob.bin").write_bytes(payload)
        snap = create_snapshot(repo, self.src_dir)

        fetched = read_snapshot_file_bytes(repo, snap.id, "docs/blob.bin")
        self.assertEqual(fetched, payload)

        with self.assertRaises(SnapshotNotFoundError):
            read_snapshot_file_bytes(repo, snap.id, "docs/missing.bin")
        with self.assertRaises(SnapshotNotFoundError):
            read_snapshot_file_bytes(repo, "missing-snap-id", "docs/blob.bin")
        for bad_path in ("../secret.txt", "/etc/passwd", "docs\\blob.bin", ""):
            with self.assertRaises(PathValidationError):
                read_snapshot_file_bytes(repo, snap.id, bad_path)

        # Corrupt one chunk and ensure CorruptDataError is raised
        chunk_sha = snap.files[0].chunks[0].sha256
        chunk_file = repo.chunk_path(chunk_sha)
        raw_chunk = bytearray(chunk_file.read_bytes())
        raw_chunk[-1] ^= 0xFF
        chunk_file.write_bytes(bytes(raw_chunk))
        with self.assertRaises(CorruptDataError):
            read_snapshot_file_bytes(repo, snap.id, "docs/blob.bin")

    def test_ignore_malformed_char_classes_redos_bom_size_and_negation(self) -> None:
        # Malformed character classes must never raise re.error
        for pat in ("[]", "[!]", "[", "[z-a]", "[\\]", "[[a]", "[^]"):
            compiled = _glob_to_regex(pat)
            self.assertIsNotNone(compiled)
            self.assertFalse(_is_ignored("normal.txt", False, [pat]))

        self.assertTrue(_is_ignored("a/b/c.tmp", False, ["**/**/**/*.tmp"]))
        self.assertTrue(_is_ignored("x.txt", False, ["*" * 40]))
        with self.assertRaises(PathValidationError):
            _glob_to_regex("*a" * 20)
        # Pathological wildcard chain in is_ignored completes rapidly via linear NFA
        self.assertFalse(_is_ignored("a" * 80 + "!", False, ["*a" * 25]))

        # Ordered '!' negation & directory-prune avoidance in create_snapshot
        repo = CasRepository.init(self.repo_dir)
        # Write .snapvaultignore with UTF-8 BOM
        (self.src_dir / ".snapvaultignore").write_bytes(
            b"\xef\xbb\xbf*.log\n!important.log\nimportant.log\n!keep.log\nbuild/\n!build/keep.txt\n"
        )
        (self.src_dir / "drop.log").write_text("drop", encoding="utf-8")
        (self.src_dir / "important.log").write_text("re-ignored", encoding="utf-8")
        (self.src_dir / "keep.log").write_text("kept", encoding="utf-8")
        (self.src_dir / "build").mkdir()
        (self.src_dir / "build/keep.txt").write_text("kept in build", encoding="utf-8")
        (self.src_dir / "build/drop.txt").write_text("dropped in build", encoding="utf-8")

        snap = create_snapshot(repo, self.src_dir)
        paths = {f.path for f in snap.files}
        self.assertEqual(paths, {".snapvaultignore", "build/keep.txt", "keep.log"})

        # Oversized .snapvaultignore (> 1 MiB) rejected cleanly
        (self.src_dir / ".snapvaultignore").write_bytes(b"a\n" * (600 * 1024))
        with self.assertRaises(RepositoryError):
            _load_ignore_patterns(self.src_dir)

    def test_iter_snapshot_file_chunks_verifies_before_streaming(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        payload = _pseudo_random_bytes(b"stream-multi", 1024 * 1024)
        (self.src_dir / "large.bin").write_bytes(payload)
        snap = create_snapshot(repo, self.src_dir)

        entry, chunk_iter = iter_snapshot_file_chunks(repo, snap.id, "large.bin")
        self.assertEqual(entry.size, len(payload))
        self.assertEqual(b"".join(chunk_iter), payload)

        # Corrupt second chunk (or first) -> raises CorruptDataError immediately in Pass 1
        cpath = repo.chunk_path(entry.chunks[-1].sha256)
        corrupted = bytearray(cpath.read_bytes())
        corrupted[-1] ^= 0xFF
        cpath.write_bytes(bytes(corrupted))
        with self.assertRaises(CorruptDataError):
            iter_snapshot_file_chunks(repo, snap.id, "large.bin")

    def test_zlib_bomb_and_trailing_garbage_rejected(self) -> None:
        import zlib

        repo = CasRepository.init(self.repo_dir)
        # 2 MiB of zeros compresses to ~2 KiB -> exceeds MAX_CHUNK_SIZE (512 KiB)
        bomb_raw = b"\x00" * (2 * 1024 * 1024)
        bomb_sha = hashlib.sha256(bomb_raw).hexdigest()
        bomb_path = repo.chunk_path(bomb_sha)
        bomb_path.parent.mkdir(parents=True, exist_ok=True)
        bomb_path.write_bytes(zlib.compress(bomb_raw, level=9))

        with self.assertRaises(CorruptDataError):
            repo.read_chunk(bomb_sha)

        # put_chunk rejects raw chunk > MAX_CHUNK_SIZE
        with self.assertRaises(RepositoryError):
            repo.put_chunk(b"A" * (MAX_CHUNK_SIZE + 1))

        # Trailing garbage appended to a valid zlib stream is rejected
        good_raw = b"clean payload"
        good_sha, _, _ = repo.put_chunk(good_raw)
        good_path = repo.chunk_path(good_sha)
        good_path.write_bytes(good_path.read_bytes() + b"TRAILING")
        with self.assertRaises(CorruptDataError):
            repo.read_chunk(good_sha)

    def test_non_canonical_paths_manifest_invariants_and_rename_rejected(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        (self.src_dir / "a.txt").write_text("alpha", encoding="utf-8")
        snap = create_snapshot(repo, self.src_dir)
        mpath = repo.snapshots_dir / f"{snap.id}.json"
        base_raw = json.loads(mpath.read_text(encoding="utf-8"))

        def _write_resigned(payload: dict[str, object], target: Path = mpath) -> None:
            body = {k: v for k, v in payload.items() if k != "root_checksum"}
            payload["root_checksum"] = compute_root_checksum(body)
            target.write_text(json.dumps(payload), encoding="utf-8")

        # 1. Non-canonical relative paths (double slash, dot segment, trailing slash)
        for bad_rel in ("dir//a.txt", "dir/./a.txt", "dir/a.txt/", "./a.txt"):
            bad = json.loads(json.dumps(base_raw))
            bad["files"][0]["path"] = bad_rel
            _write_resigned(bad)
            with self.assertRaises((PathValidationError, CorruptDataError)):
                load_snapshot(repo, snap.id)

        # 2. Mismatched file_count / total_bytes / non-contiguous chunk offset
        bad_count = json.loads(json.dumps(base_raw))
        bad_count["file_count"] = 2
        _write_resigned(bad_count)
        with self.assertRaises(CorruptDataError):
            load_snapshot(repo, snap.id)

        bad_total = json.loads(json.dumps(base_raw))
        bad_total["total_bytes"] = 999
        _write_resigned(bad_total)
        with self.assertRaises(CorruptDataError):
            load_snapshot(repo, snap.id)

        bad_offset = json.loads(json.dumps(base_raw))
        bad_offset["files"][0]["chunks"][0]["offset"] = 1
        _write_resigned(bad_offset)
        with self.assertRaises(CorruptDataError):
            load_snapshot(repo, snap.id)

        # 3. File/directory path conflict ("sub" and "sub/child.txt")
        conflict = json.loads(json.dumps(base_raw))
        entry_a = dict(conflict["files"][0], path="sub")
        entry_b = dict(conflict["files"][0], path="sub/child.txt")
        conflict["files"] = [entry_a, entry_b]
        conflict["file_count"] = 2
        conflict["total_bytes"] = entry_a["size"] + entry_b["size"]
        _write_resigned(conflict)
        with self.assertRaises(CorruptDataError):
            load_snapshot(repo, snap.id)

        # 4. Renamed manifest file (filename stem != manifest.id) rejected
        _write_resigned(json.loads(json.dumps(base_raw)))
        renamed_path = repo.snapshots_dir / "forged-name.json"
        renamed_path.write_text(mpath.read_text(encoding="utf-8"), encoding="utf-8")
        with self.assertRaises(CorruptDataError):
            load_snapshot(repo, "forged-name")
        with self.assertRaises(CorruptDataError):
            list_snapshots(repo)
        renamed_path.unlink()

    def test_restore_rejects_dir_overwrite_and_file_parent_conflict(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        (self.src_dir / "dir").mkdir()
        (self.src_dir / "dir/file.txt").write_text("payload", encoding="utf-8")
        (self.src_dir / "leaf.txt").write_text("leaf", encoding="utf-8")
        snap = create_snapshot(repo, self.src_dir)

        # Existing directory at file destination must fail even with overwrite=True
        target_dir_conflict = self.root / "target_dir_conflict"
        (target_dir_conflict / "leaf.txt").mkdir(parents=True)
        with self.assertRaises(RestoreConflictError):
            restore_snapshot(repo, snap.id, target_dir_conflict, overwrite=True)
        self.assertFalse((target_dir_conflict / "dir" / "file.txt").exists())

        # Existing regular file blocking parent directory creation fails before writing anything
        target_file_parent = self.root / "target_file_parent"
        target_file_parent.mkdir()
        (target_file_parent / "dir").write_text("blocking file", encoding="utf-8")
        with self.assertRaises(RestoreConflictError):
            restore_snapshot(repo, snap.id, target_file_parent, overwrite=True)
        self.assertFalse((target_file_parent / "leaf.txt").exists())

    def test_reentrant_lock_upgrade(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        with repo.lock(exclusive=False):
            self.assertFalse(repo._flock_exclusive)
            with repo.lock(exclusive=True):
                self.assertTrue(repo._flock_exclusive)
            self.assertTrue(repo._flock_exclusive)
        self.assertIsNone(repo._flock_fd)

    def test_restore_snapshot_file_round_trip_and_multi_chunk_cdc(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        payload = _pseudo_random_bytes(b"restore-file-cdc", 1024 * 1024 + 512)
        sub = self.src_dir / "docs"
        sub.mkdir()
        (sub / "data.bin").write_bytes(payload)
        snap = create_snapshot(repo, self.src_dir)
        entry = next(f for f in snap.files if f.path == "docs/data.bin")
        self.assertGreaterEqual(len(entry.chunks), 2)

        dest = self.root / "out" / "nested" / "data.bin"
        meta = restore_snapshot_file(repo, snap.id, "docs/data.bin", dest)
        self.assertEqual(meta["snapshot_id"], snap.id)
        self.assertEqual(meta["path"], "docs/data.bin")
        self.assertEqual(meta["size"], len(payload))
        self.assertEqual(meta["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(dest.read_bytes(), payload)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)

        # Existing file refused unless overwrite=True
        with self.assertRaises(RestoreConflictError):
            restore_snapshot_file(repo, snap.id, "docs/data.bin", dest, overwrite=False)
        restore_snapshot_file(repo, snap.id, "docs/data.bin", dest, overwrite=True)
        self.assertEqual(dest.read_bytes(), payload)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)

        # Missing file / snapshot
        with self.assertRaises(SnapshotNotFoundError):
            restore_snapshot_file(repo, snap.id, "docs/missing.bin", self.root / "m.bin")
        with self.assertRaises(SnapshotNotFoundError):
            restore_snapshot_file(repo, "missing-snap-id", "docs/data.bin", self.root / "m.bin")

        # Existing directory at output and regular file blocking parent
        existing_dir = self.root / "existing_dir"
        existing_dir.mkdir()
        with self.assertRaises(RestoreConflictError):
            restore_snapshot_file(repo, snap.id, "docs/data.bin", existing_dir, overwrite=True)

        blocker = self.root / "blocker"
        blocker.write_text("file", encoding="utf-8")
        with self.assertRaises(RestoreConflictError):
            restore_snapshot_file(repo, snap.id, "docs/data.bin", blocker / "child.bin")

    def test_restore_snapshot_file_rejects_traversal_symlinks_and_corrupt_chunk(self) -> None:
        repo = CasRepository.init(self.repo_dir)
        payload = _pseudo_random_bytes(b"restore-file-sec", 1024 * 1024 + 33)
        (self.src_dir / "docs").mkdir()
        (self.src_dir / "docs/blob.bin").write_bytes(payload)
        snap = create_snapshot(repo, self.src_dir)
        entry = next(f for f in snap.files if f.path == "docs/blob.bin")
        self.assertGreaterEqual(len(entry.chunks), 2)

        # Bad relative paths inside snapshot
        for bad_rel in ("../secret.txt", "/etc/passwd", "docs\\blob.bin", "docs//blob.bin", ""):
            with self.assertRaises(PathValidationError):
                restore_snapshot_file(repo, snap.id, bad_rel, self.root / "safe.bin")

        # Traversal or degenerate output paths
        for bad_out in (
            self.root / ".." / "escape.bin",
            self.root / "a" / ".." / "escape.bin",
            Path("."),
            Path(""),
        ):
            with self.assertRaises(PathValidationError):
                restore_snapshot_file(repo, snap.id, "docs/blob.bin", bad_out)

        # Symlink target (existing & dangling)
        outside_file = self.root / "outside.bin"
        outside_file.write_bytes(b"untouched")
        sym_existing = self.root / "sym_existing.bin"
        sym_existing.symlink_to(outside_file)
        with self.assertRaises(PathValidationError):
            restore_snapshot_file(repo, snap.id, "docs/blob.bin", sym_existing, overwrite=True)
        self.assertEqual(outside_file.read_bytes(), b"untouched")

        sym_dangling = self.root / "sym_dangling.bin"
        sym_dangling.symlink_to(self.root / "does_not_exist.bin")
        with self.assertRaises(PathValidationError):
            restore_snapshot_file(repo, snap.id, "docs/blob.bin", sym_dangling, overwrite=True)

        # Symlink ancestor directory (direct and nested under non-existent child)
        outside_dir = self.root / "outside_dir"
        outside_dir.mkdir()
        sym_dir = self.root / "sym_dir"
        sym_dir.symlink_to(outside_dir)
        with self.assertRaises(PathValidationError):
            restore_snapshot_file(repo, snap.id, "docs/blob.bin", sym_dir / "blob.bin")
        with self.assertRaises(PathValidationError):
            restore_snapshot_file(repo, snap.id, "docs/blob.bin", sym_dir / "sub" / "blob.bin")
        self.assertEqual(list(outside_dir.iterdir()), [])

        # Corrupt final chunk of multi-chunk file -> CorruptDataError, nothing written
        cpath = repo.chunk_path(entry.chunks[-1].sha256)
        raw = bytearray(cpath.read_bytes())
        raw[-1] ^= 0xFF
        cpath.write_bytes(bytes(raw))
        corrupt_out = self.root / "no_create" / "blob.bin"
        with self.assertRaises(CorruptDataError):
            restore_snapshot_file(repo, snap.id, "docs/blob.bin", corrupt_out)
        self.assertFalse(corrupt_out.exists())
        self.assertFalse(corrupt_out.parent.exists())

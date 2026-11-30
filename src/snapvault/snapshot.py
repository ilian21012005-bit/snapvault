"""Immutable snapshot creation, inspection, diffing, and safe atomic restore."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from snapvault.cas import CasRepository
from snapvault.ignore import is_ignored as _is_ignored
from snapvault.ignore import load_ignore_patterns as _load_ignore_patterns
from snapvault.ignore import should_prune_dir as _should_prune_dir
from snapvault.models import (
    ChunkRef,
    CorruptDataError,
    DiffItem,
    DiffResult,
    FileEntry,
    PathValidationError,
    RepositoryError,
    RestoreConflictError,
    SnapshotManifest,
    SnapshotNotFoundError,
    atomic_write_json,
    canonical_json_bytes,
    is_within_root,
    make_snapshot_id,
    utc_now_iso,
    validate_relative_path,
    validate_sha256_hex,
    validate_snapshot_id,
)


def compute_root_checksum(payload_without_checksum: dict[str, Any]) -> str:
    """Compute canonical SHA-256 root checksum for a snapshot manifest payload."""
    return hashlib.sha256(canonical_json_bytes(payload_without_checksum)).hexdigest()


def _manifest_body(manifest: SnapshotManifest) -> dict[str, Any]:
    data = manifest.to_dict()
    data.pop("root_checksum", None)
    return data


def _parse_manifest_dict(raw: dict[str, Any], verify_checksum: bool = True) -> SnapshotManifest:
    """Parse and optionally verify root_checksum of a snapshot manifest dictionary."""
    try:
        snap_id = validate_snapshot_id(str(raw["id"]))
        created_at = str(raw["created_at"])
        source = str(raw["source"])
        label = None if raw.get("label") is None else str(raw["label"])
        file_count = int(raw["file_count"])
        total_bytes = int(raw["total_bytes"])
        skipped_symlinks = int(raw.get("skipped_symlinks", 0))
        root_checksum = validate_sha256_hex(str(raw["root_checksum"]))
        raw_files = raw["files"]
        if not isinstance(raw_files, list):
            raise CorruptDataError("Manifest 'files' must be a list")

        entries: list[FileEntry] = []
        seen_paths: set[str] = set()
        for item in raw_files:
            rel_path = str(item["path"])
            validate_relative_path(rel_path)
            if rel_path in seen_paths:
                raise CorruptDataError(f"Duplicate path in manifest: {rel_path}")
            seen_paths.add(rel_path)
            chunks = tuple(
                ChunkRef(
                    sha256=validate_sha256_hex(str(c["sha256"])),
                    offset=int(c["offset"]),
                    length=int(c["length"]),
                )
                for c in item["chunks"]
            )
            entries.append(
                FileEntry(
                    path=rel_path,
                    size=int(item["size"]),
                    mode=int(item["mode"]),
                    mtime_ns=int(item["mtime_ns"]),
                    sha256=validate_sha256_hex(str(item["sha256"])),
                    chunks=chunks,
                )
            )
    except (KeyError, TypeError, ValueError) as exc:
        raise CorruptDataError(f"Malformed snapshot manifest: {exc}") from exc

    manifest = SnapshotManifest(
        id=snap_id,
        created_at=created_at,
        source=source,
        label=label,
        file_count=file_count,
        total_bytes=total_bytes,
        files=tuple(entries),
        root_checksum=root_checksum,
        skipped_symlinks=skipped_symlinks,
    )

    if verify_checksum:
        expected = compute_root_checksum(_manifest_body(manifest))
        if expected != manifest.root_checksum:
            raise CorruptDataError(
                f"Manifest checksum mismatch for {snap_id}: expected {expected}, "
                f"got {manifest.root_checksum}"
            )

    return manifest


def _is_repo_subdir(path: Path, repo_root: Path) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        return False
    return resolved == repo_root or is_within_root(resolved, repo_root)


def create_snapshot(
    repo: CasRepository,
    source_dir: Path,
    label: str | None = None,
    *,
    exclude_patterns: Sequence[str] = (),
) -> SnapshotManifest:
    """Create an immutable snapshot of source_dir inside repo."""
    if not source_dir.exists() or not source_dir.is_dir():
        raise RepositoryError(f"Source directory does not exist: {source_dir}")

    source_root = source_dir.resolve(strict=True)
    with repo.lock(exclusive=True):
        return _create_snapshot_locked(
            repo,
            source_root,
            label=label,
            exclude_patterns=exclude_patterns,
        )


def _create_snapshot_locked(
    repo: CasRepository,
    source_root: Path,
    *,
    label: str | None = None,
    exclude_patterns: Sequence[str] = (),
) -> SnapshotManifest:
    patterns = _load_ignore_patterns(source_root, exclude_patterns)
    entries: list[FileEntry] = []
    skipped_symlinks = 0
    total_bytes = 0

    for current_dir, dirnames, filenames in os.walk(source_root, topdown=True, followlinks=False):
        current_path = Path(current_dir)

        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            dpath = current_path / dname
            if _is_repo_subdir(dpath, repo.root):
                continue
            if dpath.is_symlink():
                target = Path(os.path.realpath(dpath))
                if not is_within_root(target, source_root):
                    skipped_symlinks += 1
                continue
            rel_dir = dpath.relative_to(source_root).as_posix()
            if _should_prune_dir(rel_dir, patterns):
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = current_path / fname
            if _is_repo_subdir(fpath, repo.root):
                continue

            rel_posix = fpath.relative_to(source_root).as_posix()
            if _is_ignored(rel_posix, False, patterns):
                continue

            if fpath.is_symlink():
                target = Path(os.path.realpath(fpath))
                if not is_within_root(target, source_root):
                    skipped_symlinks += 1
                    continue
                if not target.is_file():
                    continue
                read_path = target
            else:
                if not fpath.is_file():
                    continue
                read_path = fpath

            validate_relative_path(rel_posix)
            stat_info = read_path.stat()
            file_sha, size, chunks = repo.ingest_file(read_path)
            total_bytes += size
            entries.append(
                FileEntry(
                    path=rel_posix,
                    size=size,
                    mode=stat_info.st_mode & 0o777,
                    mtime_ns=stat_info.st_mtime_ns,
                    sha256=file_sha,
                    chunks=chunks,
                )
            )

    entries.sort(key=lambda item: item.path)
    snap_id = make_snapshot_id()
    created_at = utc_now_iso()

    draft = SnapshotManifest(
        id=snap_id,
        created_at=created_at,
        source=str(source_root),
        label=label,
        file_count=len(entries),
        total_bytes=total_bytes,
        files=tuple(entries),
        root_checksum="",
        skipped_symlinks=skipped_symlinks,
    )
    root_checksum = compute_root_checksum(_manifest_body(draft))
    manifest = SnapshotManifest(
        id=draft.id,
        created_at=draft.created_at,
        source=draft.source,
        label=draft.label,
        file_count=draft.file_count,
        total_bytes=draft.total_bytes,
        files=draft.files,
        root_checksum=root_checksum,
        skipped_symlinks=draft.skipped_symlinks,
    )

    manifest_path = repo.snapshots_dir / f"{snap_id}.json"
    atomic_write_json(manifest_path, manifest.to_dict(), mode=0o600)
    repo.record_snapshot(
        snapshot_id=manifest.id,
        created_at=manifest.created_at,
        source=manifest.source,
        label=manifest.label,
        file_count=manifest.file_count,
        total_bytes=manifest.total_bytes,
        root_checksum=manifest.root_checksum,
    )
    return manifest


def load_snapshot(
    repo: CasRepository,
    snapshot_id: str,
    verify_checksum: bool = True,
) -> SnapshotManifest:
    """Load a snapshot manifest by ID and verify its integrity."""
    sid = validate_snapshot_id(snapshot_id)
    path = repo.snapshots_dir / f"{sid}.json"
    if not path.is_file():
        raise SnapshotNotFoundError(f"Snapshot not found: {sid}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CorruptDataError(f"Failed to read snapshot {sid}: {exc}") from exc
    if not isinstance(raw, dict):
        raise CorruptDataError(f"Snapshot {sid} JSON root must be an object")
    return _parse_manifest_dict(raw, verify_checksum=verify_checksum)


def list_snapshots(repo: CasRepository) -> list[SnapshotManifest]:
    """Return all snapshots sorted newest-first."""
    with repo.lock(exclusive=False):
        if not repo.snapshots_dir.is_dir():
            return []
        manifests: list[SnapshotManifest] = []
        for path in sorted(repo.snapshots_dir.glob("*.json")):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise CorruptDataError(
                    f"Failed to read snapshot manifest {path.name}: {exc}"
                ) from exc
            if not isinstance(raw, dict):
                raise CorruptDataError(f"Snapshot manifest {path.name} JSON root must be an object")
            manifests.append(_parse_manifest_dict(raw, verify_checksum=True))
        manifests.sort(key=lambda m: (m.created_at, m.id), reverse=True)
        return manifests


def diff_snapshots(repo: CasRepository, id_a: str, id_b: str) -> DiffResult:
    """Compare snapshot A (base) against snapshot B (target)."""
    snap_a = load_snapshot(repo, id_a)
    snap_b = load_snapshot(repo, id_b)
    map_a = {f.path: f for f in snap_a.files}
    map_b = {f.path: f for f in snap_b.files}

    added: list[DiffItem] = []
    modified: list[DiffItem] = []
    removed: list[DiffItem] = []
    unchanged = 0

    for path in sorted(set(map_a) | set(map_b)):
        fa = map_a.get(path)
        fb = map_b.get(path)
        if fa is None and fb is not None:
            added.append(
                DiffItem(
                    path=path,
                    status="added",
                    old_size=None,
                    new_size=fb.size,
                    old_sha256=None,
                    new_sha256=fb.sha256,
                )
            )
        elif fb is None and fa is not None:
            removed.append(
                DiffItem(
                    path=path,
                    status="removed",
                    old_size=fa.size,
                    new_size=None,
                    old_sha256=fa.sha256,
                    new_sha256=None,
                )
            )
        elif fa is not None and fb is not None:
            if fa.sha256 != fb.sha256 or fa.size != fb.size or fa.mode != fb.mode:
                modified.append(
                    DiffItem(
                        path=path,
                        status="modified",
                        old_size=fa.size,
                        new_size=fb.size,
                        old_sha256=fa.sha256,
                        new_sha256=fb.sha256,
                    )
                )
            else:
                unchanged += 1

    return DiffResult(
        snapshot_a=snap_a.id,
        snapshot_b=snap_b.id,
        added=tuple(added),
        modified=tuple(modified),
        removed=tuple(removed),
        unchanged_count=unchanged,
    )


def _validate_restore_destination(target_root: Path, rel_path: str, overwrite: bool) -> Path:
    posix = validate_relative_path(rel_path)
    cursor = target_root
    for part in posix.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise PathValidationError(f"Refusing to traverse symlink during restore: {cursor}")

    dest = (target_root / posix).resolve(strict=False)
    if not is_within_root(dest, target_root) or dest == target_root:
        raise PathValidationError(f"Restore destination escapes target root: {rel_path!r}")

    if dest.exists() and not overwrite:
        raise RestoreConflictError(f"Destination exists (use --overwrite): {dest}")
    return dest


def restore_snapshot(
    repo: CasRepository,
    snapshot_id: str,
    target_dir: Path,
    overwrite: bool = False,
) -> dict[str, int]:
    """Safely and atomically restore a snapshot into target_dir."""
    manifest = load_snapshot(repo, snapshot_id, verify_checksum=True)
    target_dir.mkdir(parents=True, exist_ok=True)
    target_root = target_dir.resolve(strict=True)

    destinations: list[tuple[FileEntry, Path]] = []
    for entry in manifest.files:
        dest = _validate_restore_destination(target_root, entry.path, overwrite=overwrite)
        destinations.append((entry, dest))

    restored_files = 0
    restored_bytes = 0

    for entry, dest in destinations:
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise RepositoryError(
                f"Cannot prepare destination directory {dest.parent}: {exc}"
            ) from exc
        file_hash = hashlib.sha256()
        written = 0

        try:
            fd, tmp_name = tempfile.mkstemp(prefix=".restore-", dir=str(dest.parent))
        except OSError as exc:
            raise RepositoryError(f"Cannot create staging file in {dest.parent}: {exc}") from exc
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                for chunk_bytes in _iter_verified_entry_chunks(repo, entry):
                    handle.write(chunk_bytes)
                    file_hash.update(chunk_bytes)
                    written += len(chunk_bytes)
                handle.flush()
                os.fsync(handle.fileno())

            if written != entry.size or file_hash.hexdigest() != entry.sha256:
                raise CorruptDataError(
                    f"Restored file checksum/size mismatch for {entry.path}: "
                    f"expected {entry.sha256} ({entry.size}B)"
                )

            os.chmod(tmp_path, entry.mode & 0o777)
            os.replace(tmp_path, dest)
        except OSError as exc:
            tmp_path.unlink(missing_ok=True)
            raise RepositoryError(f"Failed restoring {entry.path}: {exc}") from exc
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

        restored_files += 1
        restored_bytes += written

    return {"files_restored": restored_files, "bytes_restored": restored_bytes}


def _iter_verified_entry_chunks(repo: CasRepository, entry: FileEntry) -> Iterator[bytes]:
    """Yield and verify each chunk of a FileEntry against its expected length and SHA-256."""
    for chunk_ref in entry.chunks:
        chunk_bytes = repo.read_chunk(chunk_ref.sha256)
        if len(chunk_bytes) != chunk_ref.length:
            raise CorruptDataError(
                f"Chunk length mismatch for {chunk_ref.sha256}: "
                f"expected {chunk_ref.length}, got {len(chunk_bytes)}"
            )
        yield chunk_bytes


def _resolve_snapshot_file_entry(
    repo: CasRepository,
    snapshot_id: str,
    rel_path: str,
) -> FileEntry:
    validate_relative_path(rel_path)
    manifest = load_snapshot(repo, snapshot_id, verify_checksum=True)
    entry = next((item for item in manifest.files if item.path == rel_path), None)
    if entry is None:
        raise SnapshotNotFoundError(f"File not found in snapshot {manifest.id}: {rel_path}")
    return entry


def verify_snapshot_file_entry(repo: CasRepository, entry: FileEntry) -> None:
    """Verify every chunk and assembled SHA-256/size in O(MAX_CHUNK_SIZE) memory."""
    total_size = 0
    file_hash = hashlib.sha256()
    for chunk_bytes in _iter_verified_entry_chunks(repo, entry):
        total_size += len(chunk_bytes)
        file_hash.update(chunk_bytes)

    if total_size != entry.size or file_hash.hexdigest() != entry.sha256:
        raise CorruptDataError(
            f"File checksum/size mismatch for {entry.path}: expected {entry.sha256} ({entry.size}B)"
        )


def iter_snapshot_file_chunks(
    repo: CasRepository,
    snapshot_id: str,
    rel_path: str,
) -> tuple[FileEntry, Iterator[bytes]]:
    """Verify a snapshot file in O(MAX_CHUNK_SIZE) memory and return (entry, chunk_iterator)."""
    with repo.lock(exclusive=False):
        entry = _resolve_snapshot_file_entry(repo, snapshot_id, rel_path)
        verify_snapshot_file_entry(repo, entry)

    def _stream() -> Iterator[bytes]:
        with repo.lock(exclusive=False):
            yield from _iter_verified_entry_chunks(repo, entry)

    return entry, _stream()


def read_snapshot_file_bytes(
    repo: CasRepository,
    snapshot_id: str,
    rel_path: str,
) -> bytes:
    """Read and integrity-verify a single file's bytes from a snapshot."""
    with repo.lock(exclusive=False):
        entry = _resolve_snapshot_file_entry(repo, snapshot_id, rel_path)
        buf = bytearray()
        file_hash = hashlib.sha256()
        for chunk_bytes in _iter_verified_entry_chunks(repo, entry):
            buf.extend(chunk_bytes)
            file_hash.update(chunk_bytes)

        if len(buf) != entry.size or file_hash.hexdigest() != entry.sha256:
            raise CorruptDataError(
                f"File checksum/size mismatch for {entry.path}: "
                f"expected {entry.sha256} ({entry.size}B)"
            )
        return bytes(buf)

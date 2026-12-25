"""Immutable snapshot creation, inspection, diffing, and safe atomic restore."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from snapvault.cas import MAX_CHUNK_SIZE, CasRepository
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


def _require_non_neg_int(raw: object, name: str) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise CorruptDataError(f"Manifest field {name!r} must be a non-negative integer")
    return raw


def _parse_manifest_dict(raw: dict[str, Any], verify_checksum: bool = True) -> SnapshotManifest:
    """Parse and optionally verify root_checksum and invariants of a snapshot manifest dict."""
    try:
        snap_id = validate_snapshot_id(str(raw["id"]))
        created_at = str(raw["created_at"])
        source = str(raw["source"])
        label = None if raw.get("label") is None else str(raw["label"])
        file_count = _require_non_neg_int(raw["file_count"], "file_count")
        total_bytes = _require_non_neg_int(raw["total_bytes"], "total_bytes")
        skipped_symlinks = _require_non_neg_int(raw.get("skipped_symlinks", 0), "skipped_symlinks")
        root_checksum = validate_sha256_hex(str(raw["root_checksum"]))
        raw_files = raw["files"]
        if not isinstance(raw_files, list):
            raise CorruptDataError("Manifest 'files' must be a list")

        entries: list[FileEntry] = []
        seen_paths: set[str] = set()
        seen_dir_prefixes: set[str] = set()
        computed_total_bytes = 0
        for item in raw_files:
            if not isinstance(item, dict):
                raise CorruptDataError("Manifest file entry must be an object")
            rel_path = str(item["path"])
            posix = validate_relative_path(rel_path)
            if rel_path in seen_paths:
                raise CorruptDataError(f"Duplicate path in manifest: {rel_path}")
            seen_paths.add(rel_path)
            parts = posix.parts
            for idx in range(1, len(parts)):
                seen_dir_prefixes.add("/".join(parts[:idx]))

            raw_chunks = item["chunks"]
            if not isinstance(raw_chunks, list):
                raise CorruptDataError(f"Manifest chunks for {rel_path} must be a list")

            file_size = _require_non_neg_int(item["size"], "size")
            file_mode = _require_non_neg_int(item["mode"], "mode")
            mtime_ns = _require_non_neg_int(item["mtime_ns"], "mtime_ns")

            chunk_list: list[ChunkRef] = []
            running_offset = 0
            for c in raw_chunks:
                if not isinstance(c, dict):
                    raise CorruptDataError(f"Manifest chunk entry for {rel_path} must be an object")
                c_offset = _require_non_neg_int(c["offset"], "chunk.offset")
                c_length = _require_non_neg_int(c["length"], "chunk.length")
                if c_offset != running_offset:
                    raise CorruptDataError(
                        f"Non-contiguous chunk offset in {rel_path}: "
                        f"expected {running_offset}, got {c_offset}"
                    )
                if c_length > MAX_CHUNK_SIZE:
                    raise CorruptDataError(
                        f"Chunk length {c_length} exceeds MAX_CHUNK_SIZE in {rel_path}"
                    )
                chunk_list.append(
                    ChunkRef(
                        sha256=validate_sha256_hex(str(c["sha256"])),
                        offset=c_offset,
                        length=c_length,
                    )
                )
                running_offset += c_length

            if running_offset != file_size:
                raise CorruptDataError(
                    f"Chunk length sum ({running_offset}) != file size ({file_size}) for {rel_path}"
                )

            computed_total_bytes += file_size
            entries.append(
                FileEntry(
                    path=rel_path,
                    size=file_size,
                    mode=file_mode,
                    mtime_ns=mtime_ns,
                    sha256=validate_sha256_hex(str(item["sha256"])),
                    chunks=tuple(chunk_list),
                )
            )
    except (KeyError, TypeError, ValueError) as exc:
        raise CorruptDataError(f"Malformed snapshot manifest: {exc}") from exc

    if seen_paths & seen_dir_prefixes:
        conflict = sorted(seen_paths & seen_dir_prefixes)[0]
        raise CorruptDataError(f"File/directory path conflict in manifest: {conflict}")
    if file_count != len(entries):
        raise CorruptDataError(
            f"Manifest file_count mismatch: header={file_count}, entries={len(entries)}"
        )
    if total_bytes != computed_total_bytes:
        raise CorruptDataError(
            f"Manifest total_bytes mismatch: header={total_bytes}, sum={computed_total_bytes}"
        )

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
    """Load a snapshot manifest by ID and verify its integrity and filename binding."""
    sid = validate_snapshot_id(snapshot_id)
    path = repo.snapshots_dir / f"{sid}.json"
    if path.is_symlink():
        raise CorruptDataError(f"Refusing to load symlinked snapshot manifest: {sid}")
    if not path.is_file():
        raise SnapshotNotFoundError(f"Snapshot not found: {sid}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CorruptDataError(f"Failed to read snapshot {sid}: {exc}") from exc
    if not isinstance(raw, dict):
        raise CorruptDataError(f"Snapshot {sid} JSON root must be an object")
    manifest = _parse_manifest_dict(raw, verify_checksum=verify_checksum)
    if manifest.id != sid:
        raise CorruptDataError(
            f"Snapshot filename/id mismatch: file {sid}.json contains id {manifest.id!r}"
        )
    return manifest


def list_snapshots(repo: CasRepository) -> list[SnapshotManifest]:
    """Return all snapshots sorted newest-first."""
    with repo.lock(exclusive=False):
        if not repo.snapshots_dir.is_dir():
            return []
        manifests: list[SnapshotManifest] = []
        for path in sorted(repo.snapshots_dir.glob("*.json")):
            if path.is_symlink():
                raise CorruptDataError(f"Refusing to read symlinked snapshot manifest: {path.name}")
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise CorruptDataError(
                    f"Failed to read snapshot manifest {path.name}: {exc}"
                ) from exc
            if not isinstance(raw, dict):
                raise CorruptDataError(f"Snapshot manifest {path.name} JSON root must be an object")
            manifest = _parse_manifest_dict(raw, verify_checksum=True)
            if manifest.id != path.stem:
                raise CorruptDataError(
                    f"Snapshot filename/id mismatch: {path.name} contains id {manifest.id!r}"
                )
            manifests.append(manifest)
        manifests.sort(key=lambda m: (m.created_at, m.id), reverse=True)
        return manifests


def diff_snapshots(repo: CasRepository, id_a: str, id_b: str) -> DiffResult:
    """Compare snapshot A (base) against snapshot B (target)."""
    with repo.lock(exclusive=False):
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
    parts = posix.parts
    for idx, part in enumerate(parts):
        cursor = cursor / part
        if cursor.is_symlink():
            raise PathValidationError(f"Refusing to traverse symlink during restore: {cursor}")
        if idx < len(parts) - 1 and cursor.exists() and not cursor.is_dir():
            raise RestoreConflictError(
                f"Cannot create directory where regular file exists: {cursor}"
            )

    dest = (target_root / posix).resolve(strict=False)
    if not is_within_root(dest, target_root) or dest == target_root:
        raise PathValidationError(f"Restore destination escapes target root: {rel_path!r}")

    if dest.exists():
        if dest.is_dir():
            raise RestoreConflictError(f"Cannot overwrite directory with file: {dest}")
        if not overwrite:
            raise RestoreConflictError(f"Destination exists (use --overwrite): {dest}")
    return dest


def restore_snapshot(
    repo: CasRepository,
    snapshot_id: str,
    target_dir: Path,
    overwrite: bool = False,
) -> dict[str, int]:
    """Safely and atomically restore a snapshot into target_dir."""
    with repo.lock(exclusive=False):
        return _restore_snapshot_locked(repo, snapshot_id, target_dir, overwrite=overwrite)


def _restore_snapshot_locked(
    repo: CasRepository,
    snapshot_id: str,
    target_dir: Path,
    overwrite: bool = False,
) -> dict[str, int]:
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

            if dest.is_symlink():
                raise PathValidationError(f"Refusing to overwrite symlink during restore: {dest}")
            if os.name == "posix":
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


def _validate_single_file_output(output_path: Path, overwrite: bool) -> Path:
    """Validate single-file restore output path against traversal, symlinks, and conflicts."""
    raw_output = str(output_path)
    if not raw_output or "\x00" in raw_output:
        raise PathValidationError(f"Invalid output path: {output_path!r}")
    if ".." in output_path.parts:
        raise PathValidationError(f"Parent traversal ('..') rejected in output path: {output_path}")
    if not output_path.name or output_path.name in (".", ".."):
        raise PathValidationError(f"Output path must refer to a file: {output_path}")
    if output_path.is_symlink():
        raise PathValidationError(f"Refusing to write to symlink output path: {output_path}")

    parent = output_path.parent
    cursor = parent
    while True:
        if cursor.is_symlink():
            raise PathValidationError(
                f"Refusing to restore through symlink parent directory: {cursor}"
            )
        if cursor.exists() and not cursor.is_dir():
            raise RestoreConflictError(
                f"Cannot create parent directory where non-directory exists: {cursor}"
            )
        next_cursor = cursor.parent
        if next_cursor == cursor:
            break
        cursor = next_cursor

    dest = parent.resolve(strict=False) / output_path.name
    if dest.is_symlink():
        raise PathValidationError(f"Refusing to write to symlink output path: {dest}")
    if dest.exists():
        if dest.is_dir():
            raise RestoreConflictError(f"Cannot overwrite directory with file: {dest}")
        if not overwrite:
            raise RestoreConflictError(f"Destination exists (use --overwrite): {dest}")
    return dest


def restore_snapshot_file(
    repo: CasRepository,
    snapshot_id: str,
    rel_path: str,
    output_path: Path,
    *,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Safely verify and atomically restore a single file from a snapshot to output_path."""
    validate_relative_path(rel_path)
    sid = validate_snapshot_id(snapshot_id)
    dest = _validate_single_file_output(output_path, overwrite=overwrite)

    with repo.lock(exclusive=False):
        entry, chunk_iter = iter_snapshot_file_chunks(repo, sid, rel_path)
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise RepositoryError(
                f"Cannot prepare destination directory {dest.parent}: {exc}"
            ) from exc

        if dest.parent.is_symlink():
            raise PathValidationError(
                f"Refusing to restore through symlink parent directory: {dest.parent}"
            )

        file_hash = hashlib.sha256()
        written = 0
        try:
            fd, tmp_name = tempfile.mkstemp(prefix=".restore-file-", dir=str(dest.parent))
        except OSError as exc:
            raise RepositoryError(f"Cannot create staging file in {dest.parent}: {exc}") from exc

        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as handle:
                for chunk_bytes in chunk_iter:
                    handle.write(chunk_bytes)
                    file_hash.update(chunk_bytes)
                    written += len(chunk_bytes)
                handle.flush()
                os.fsync(handle.fileno())

            digest = file_hash.hexdigest()
            if written != entry.size or digest != entry.sha256:
                raise CorruptDataError(
                    f"Restored file checksum/size mismatch for {entry.path}: "
                    f"expected {entry.sha256} ({entry.size}B)"
                )

            if dest.is_symlink() or dest.parent.is_symlink():
                raise PathValidationError(f"Refusing to overwrite symlink destination: {dest}")
            if dest.exists() and dest.is_dir():
                raise RestoreConflictError(f"Cannot overwrite directory with file: {dest}")
            if os.name == "posix":
                os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, dest)
        except OSError as exc:
            tmp_path.unlink(missing_ok=True)
            raise RepositoryError(f"Failed restoring {entry.path}: {exc}") from exc
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

    return {
        "snapshot_id": sid,
        "path": entry.path,
        "output": str(dest),
        "size": written,
        "sha256": digest,
    }

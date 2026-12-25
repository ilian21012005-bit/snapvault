"""Safe, integrity-verified atomic snapshot and single-file restore operations."""

from __future__ import annotations

import hashlib
import os
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from snapvault.cas import CasRepository
from snapvault.manifest import read_manifest_file
from snapvault.models import (
    CorruptDataError,
    FileEntry,
    PathValidationError,
    RepositoryError,
    RestoreConflictError,
    SnapshotManifest,
    SnapshotNotFoundError,
    is_within_root,
    validate_relative_path,
    validate_snapshot_id,
)


def _load_verified_snapshot(repo: CasRepository, snapshot_id: str) -> SnapshotManifest:
    sid = validate_snapshot_id(snapshot_id)
    return read_manifest_file(
        repo.snapshots_dir / f"{sid}.json",
        expected_id=sid,
        verify_checksum=True,
        missing_raises_not_found=True,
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
    manifest = _load_verified_snapshot(repo, snapshot_id)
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
    manifest = _load_verified_snapshot(repo, snapshot_id)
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

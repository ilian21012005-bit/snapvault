"""Shared data models, validation utilities, and atomic file helpers."""

from __future__ import annotations

import json
import os
import re
import secrets
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

SNAPSHOT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class SnapVaultError(Exception):
    """Base exception for SnapVault errors."""


class RepositoryError(SnapVaultError):
    """Raised when a repository is missing, uninitialized, or invalid."""


class CorruptDataError(SnapVaultError):
    """Raised when anti-bitrot checksum verification fails."""


class PathValidationError(SnapVaultError):
    """Raised when a path violates containment or traversal rules."""


class SnapshotNotFoundError(SnapVaultError):
    """Raised when a requested snapshot ID does not exist."""


class RestoreConflictError(SnapVaultError):
    """Raised when restore refuses to overwrite an existing destination file."""


@dataclass(frozen=True, slots=True)
class ChunkRef:
    """Reference to a content-addressed chunk within a file."""

    sha256: str
    offset: int
    length: int


@dataclass(frozen=True, slots=True)
class FileEntry:
    """Immutable metadata and chunk list for a backed-up file."""

    path: str
    size: int
    mode: int
    mtime_ns: int
    sha256: str
    chunks: tuple[ChunkRef, ...]


@dataclass(frozen=True, slots=True)
class SnapshotManifest:
    """Immutable snapshot manifest with canonical root checksum."""

    id: str
    created_at: str
    source: str
    label: str | None
    file_count: int
    total_bytes: int
    files: tuple[FileEntry, ...]
    root_checksum: str
    skipped_symlinks: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize manifest to a JSON-compatible dictionary."""
        return {
            "id": self.id,
            "created_at": self.created_at,
            "source": self.source,
            "label": self.label,
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
            "skipped_symlinks": self.skipped_symlinks,
            "files": [
                {
                    "path": f.path,
                    "size": f.size,
                    "mode": f.mode,
                    "mtime_ns": f.mtime_ns,
                    "sha256": f.sha256,
                    "chunks": [asdict(c) for c in f.chunks],
                }
                for f in self.files
            ],
            "root_checksum": self.root_checksum,
        }


@dataclass(frozen=True, slots=True)
class RepoStats:
    """Deduplication and storage efficiency metrics."""

    snapshot_count: int
    chunk_count: int
    logical_bytes: int
    unique_raw_bytes: int
    stored_bytes: int
    dedup_ratio: float
    space_savings_pct: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize stats to JSON-compatible dictionary."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class DiffChunkStats:
    """Chunk deduplication and reuse statistics between two snapshots."""

    chunks_a: int
    chunks_b: int
    reused_chunks: int
    unique_a_chunks: int
    unique_b_chunks: int
    total_unique_chunks: int
    reused_bytes: int
    unique_a_bytes: int
    unique_b_bytes: int
    reuse_pct: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize chunk stats to JSON-compatible dictionary."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class DiffItem:
    """Single file change between two snapshots."""

    path: str
    status: str
    old_size: int | None
    new_size: int | None
    old_sha256: str | None
    new_sha256: str | None
    size_delta: int = 0


@dataclass(frozen=True, slots=True)
class DiffResult:
    """Comparison result between snapshot A and snapshot B."""

    snapshot_a: str
    snapshot_b: str
    added: tuple[DiffItem, ...]
    modified: tuple[DiffItem, ...]
    removed: tuple[DiffItem, ...]
    unchanged_count: int
    unchanged: tuple[str, ...] = ()
    added_bytes: int = 0
    removed_bytes: int = 0
    size_delta: int = 0
    chunk_stats: DiffChunkStats | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize diff result to JSON-compatible dictionary."""
        payload: dict[str, Any] = {
            "snapshot_a": self.snapshot_a,
            "snapshot_b": self.snapshot_b,
            "added": [asdict(item) for item in self.added],
            "modified": [asdict(item) for item in self.modified],
            "removed": [asdict(item) for item in self.removed],
            "unchanged": list(self.unchanged),
            "unchanged_count": self.unchanged_count,
            "added_bytes": self.added_bytes,
            "removed_bytes": self.removed_bytes,
            "size_delta": self.size_delta,
        }
        if self.chunk_stats is not None:
            payload["chunk_stats"] = self.chunk_stats.to_dict()
        return payload


@dataclass(frozen=True, slots=True)
class VerifyReport:
    """Result of a repository-wide anti-bitrot integrity scrub."""

    ok: bool
    chunks_checked: int
    chunks_corrupt: int
    chunks_missing: int
    snapshots_checked: int
    snapshots_corrupt: int
    errors: tuple[str, ...]
    duration_ms: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize verify report to JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "chunks_checked": self.chunks_checked,
            "chunks_corrupt": self.chunks_corrupt,
            "chunks_missing": self.chunks_missing,
            "snapshots_checked": self.snapshots_checked,
            "snapshots_corrupt": self.snapshots_corrupt,
            "errors": list(self.errors),
            "duration_ms": self.duration_ms,
        }


@dataclass(frozen=True, slots=True)
class RetentionPolicy:
    """Grandfather-Father-Son (GFS) snapshot retention parameters."""

    keep_last: int = 5
    keep_daily: int = 7
    keep_weekly: int = 4
    keep_monthly: int = 6

    def validate(self) -> None:
        """Ensure all retention counts are non-negative."""
        for name, val in (
            ("keep_last", self.keep_last),
            ("keep_daily", self.keep_daily),
            ("keep_weekly", self.keep_weekly),
            ("keep_monthly", self.keep_monthly),
        ):
            if val < 0:
                raise RepositoryError(f"{name} must be >= 0, got {val}")


@dataclass(frozen=True, slots=True)
class PruneReport:
    """Result of GFS retention planning or garbage collection."""

    dry_run: bool
    kept_ids: tuple[str, ...]
    deleted_ids: tuple[str, ...]
    chunks_removed: int
    bytes_reclaimed: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize prune report to JSON-compatible dictionary."""
        return {
            "dry_run": self.dry_run,
            "kept_ids": list(self.kept_ids),
            "deleted_ids": list(self.deleted_ids),
            "chunks_removed": self.chunks_removed,
            "bytes_reclaimed": self.bytes_reclaimed,
        }


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def make_snapshot_id() -> str:
    """Generate a chronologically sortable, collision-resistant snapshot ID."""
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    suffix = secrets.token_hex(3)
    return f"{ts}-{suffix}"


def validate_snapshot_id(snapshot_id: str) -> str:
    """Validate snapshot identifier to prevent path traversal."""
    if not SNAPSHOT_ID_RE.fullmatch(snapshot_id) or ".." in snapshot_id:
        raise PathValidationError(f"Invalid snapshot ID: {snapshot_id!r}")
    return snapshot_id


def validate_sha256_hex(digest: str) -> str:
    """Validate a lowercase 64-character SHA-256 hex digest."""
    if not SHA256_HEX_RE.fullmatch(digest):
        raise CorruptDataError(f"Invalid SHA-256 digest: {digest!r}")
    return digest


def validate_relative_path(rel_path: str) -> PurePosixPath:
    """Strictly validate a canonical relative POSIX path against traversal attacks."""
    if not rel_path or "\x00" in rel_path or "\\" in rel_path:
        raise PathValidationError(f"Invalid relative path: {rel_path!r}")
    if (
        rel_path.startswith("/")
        or rel_path.endswith("/")
        or (len(rel_path) >= 2 and rel_path[1] == ":")
    ):
        raise PathValidationError(
            f"Absolute, trailing-slash, or drive-prefixed path rejected: {rel_path!r}"
        )
    raw_segments = rel_path.split("/")
    for seg in raw_segments:
        if seg in ("", ".", ".."):
            raise PathValidationError(
                f"Unsafe or non-canonical path segment {seg!r} in {rel_path!r}"
            )
    posix = PurePosixPath(rel_path)
    parts = posix.parts
    if not parts or posix.as_posix() != rel_path:
        raise PathValidationError(f"Non-canonical relative path rejected: {rel_path!r}")
    for part in parts:
        if part in ("", ".", ".."):
            raise PathValidationError(f"Unsafe path segment {part!r} in {rel_path!r}")
    return posix


def is_within_root(candidate: Path, root: Path) -> bool:
    """Return True if candidate resolves within root (or equals root)."""
    try:
        candidate.relative_to(root)
    except ValueError:
        return False
    return True


def ensure_dir(path: Path, mode: int = 0o700) -> None:
    """Create directory if missing and apply restrictive permissions."""
    if path.is_symlink():
        raise PathValidationError(f"Refusing to use symlink as directory: {path}")
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(path, mode)


def canonical_json_bytes(payload: object) -> bytes:
    """Encode payload deterministically as UTF-8 JSON bytes."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def atomic_write_bytes(dest: Path, data: bytes, mode: int = 0o600) -> None:
    """Atomically write bytes to dest using tempfile + fsync + chmod + os.replace."""
    if dest.is_symlink():
        raise PathValidationError(f"Refusing to overwrite symlink destination: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix":
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, dest)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_json(dest: Path, payload: object, mode: int = 0o600) -> None:
    """Atomically write pretty-printed JSON with restrictive permissions."""
    encoded = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )
    atomic_write_bytes(dest, encoded, mode=mode)

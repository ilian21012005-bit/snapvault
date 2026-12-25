"""Snapshot manifest serialization, parsing, checksum verification, and safe disk I/O."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from snapvault.cas import MAX_CHUNK_SIZE
from snapvault.models import (
    ChunkRef,
    CorruptDataError,
    FileEntry,
    SnapshotManifest,
    SnapshotNotFoundError,
    atomic_write_json,
    canonical_json_bytes,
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


def serialize_manifest(manifest: SnapshotManifest) -> dict[str, Any]:
    """Serialize a snapshot manifest into its canonical JSON-compatible dictionary."""
    return manifest.to_dict()


def finalize_manifest(
    *,
    snapshot_id: str,
    created_at: str,
    source: str,
    label: str | None,
    files: Sequence[FileEntry],
    skipped_symlinks: int = 0,
) -> SnapshotManifest:
    """Build an immutable SnapshotManifest with a freshly computed canonical root_checksum."""
    entries = tuple(sorted(files, key=lambda item: item.path))
    total_bytes = sum(entry.size for entry in entries)
    draft = SnapshotManifest(
        id=snapshot_id,
        created_at=created_at,
        source=source,
        label=label,
        file_count=len(entries),
        total_bytes=total_bytes,
        files=entries,
        root_checksum="",
        skipped_symlinks=skipped_symlinks,
    )
    root_checksum = compute_root_checksum(_manifest_body(draft))
    return SnapshotManifest(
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


def write_manifest(path: Path, manifest: SnapshotManifest, *, mode: int = 0o600) -> None:
    """Atomically write a snapshot manifest JSON file with restrictive permissions."""
    atomic_write_json(path, serialize_manifest(manifest), mode=mode)


def _parse_chunk_refs(raw_chunks: object, rel_path: str, file_size: int) -> tuple[ChunkRef, ...]:
    if not isinstance(raw_chunks, list):
        raise CorruptDataError(f"Manifest chunks for {rel_path} must be a list")

    chunk_list: list[ChunkRef] = []
    running_offset = 0
    for chunk in raw_chunks:
        if not isinstance(chunk, dict):
            raise CorruptDataError(f"Manifest chunk entry for {rel_path} must be an object")
        c_offset = _require_non_neg_int(chunk["offset"], "chunk.offset")
        c_length = _require_non_neg_int(chunk["length"], "chunk.length")
        if c_offset != running_offset:
            raise CorruptDataError(
                f"Non-contiguous chunk offset in {rel_path}: "
                f"expected {running_offset}, got {c_offset}"
            )
        if c_length > MAX_CHUNK_SIZE:
            raise CorruptDataError(f"Chunk length {c_length} exceeds MAX_CHUNK_SIZE in {rel_path}")
        chunk_list.append(
            ChunkRef(
                sha256=validate_sha256_hex(str(chunk["sha256"])),
                offset=c_offset,
                length=c_length,
            )
        )
        running_offset += c_length

    if running_offset != file_size:
        raise CorruptDataError(
            f"Chunk length sum ({running_offset}) != file size ({file_size}) for {rel_path}"
        )
    return tuple(chunk_list)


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

            file_size = _require_non_neg_int(item["size"], "size")
            file_mode = _require_non_neg_int(item["mode"], "mode")
            mtime_ns = _require_non_neg_int(item["mtime_ns"], "mtime_ns")
            chunks = _parse_chunk_refs(item["chunks"], rel_path, file_size)

            computed_total_bytes += file_size
            entries.append(
                FileEntry(
                    path=rel_path,
                    size=file_size,
                    mode=file_mode,
                    mtime_ns=mtime_ns,
                    sha256=validate_sha256_hex(str(item["sha256"])),
                    chunks=chunks,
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


def read_manifest_file(
    path: Path,
    *,
    expected_id: str | None = None,
    verify_checksum: bool = True,
    missing_raises_not_found: bool = False,
) -> SnapshotManifest:
    """Safely load, parse, and verify a snapshot manifest JSON file from disk."""
    label = expected_id if expected_id is not None else path.name
    if path.is_symlink():
        raise CorruptDataError(f"Refusing to load symlinked snapshot manifest: {label}")
    if not path.is_file():
        if missing_raises_not_found:
            raise SnapshotNotFoundError(f"Snapshot not found: {label}")
        raise CorruptDataError(f"Snapshot manifest is missing: {label}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CorruptDataError(f"Failed to read snapshot manifest {label}: {exc}") from exc
    if not isinstance(raw, dict):
        raise CorruptDataError(f"Snapshot manifest {label} JSON root must be an object")
    manifest = _parse_manifest_dict(raw, verify_checksum=verify_checksum)
    if expected_id is not None and manifest.id != expected_id:
        raise CorruptDataError(
            f"Snapshot filename/id mismatch: file {path.name} contains id {manifest.id!r}"
        )
    return manifest

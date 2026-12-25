"""Immutable snapshot creation, inspection, diffing, and safe atomic restore."""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

from snapvault.cas import CasRepository
from snapvault.ignore import is_ignored as _is_ignored
from snapvault.ignore import load_ignore_patterns as _load_ignore_patterns
from snapvault.ignore import should_prune_dir as _should_prune_dir
from snapvault.manifest import (
    _manifest_body as _manifest_body,
)
from snapvault.manifest import (
    _parse_manifest_dict as _parse_manifest_dict,
)
from snapvault.manifest import (
    _require_non_neg_int as _require_non_neg_int,
)
from snapvault.manifest import (
    compute_root_checksum as compute_root_checksum,
)
from snapvault.manifest import (
    finalize_manifest,
    read_manifest_file,
    write_manifest,
)
from snapvault.manifest import (
    serialize_manifest as serialize_manifest,
)
from snapvault.models import (
    DiffChunkStats,
    DiffItem,
    DiffResult,
    FileEntry,
    RepositoryError,
    SnapshotManifest,
    is_within_root,
    make_snapshot_id,
    utc_now_iso,
    validate_relative_path,
    validate_snapshot_id,
)
from snapvault.restore import (
    _iter_verified_entry_chunks as _iter_verified_entry_chunks,
)
from snapvault.restore import (
    _resolve_snapshot_file_entry as _resolve_snapshot_file_entry,
)
from snapvault.restore import (
    _restore_snapshot_locked as _restore_snapshot_locked,
)
from snapvault.restore import (
    _validate_restore_destination as _validate_restore_destination,
)
from snapvault.restore import (
    _validate_single_file_output as _validate_single_file_output,
)
from snapvault.restore import (
    iter_snapshot_file_chunks as iter_snapshot_file_chunks,
)
from snapvault.restore import (
    read_snapshot_file_bytes as read_snapshot_file_bytes,
)
from snapvault.restore import (
    restore_snapshot as restore_snapshot,
)
from snapvault.restore import (
    restore_snapshot_file as restore_snapshot_file,
)
from snapvault.restore import (
    verify_snapshot_file_entry as verify_snapshot_file_entry,
)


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

    manifest = finalize_manifest(
        snapshot_id=make_snapshot_id(),
        created_at=utc_now_iso(),
        source=str(source_root),
        label=label,
        files=entries,
        skipped_symlinks=skipped_symlinks,
    )
    write_manifest(repo.snapshots_dir / f"{manifest.id}.json", manifest, mode=0o600)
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
    return read_manifest_file(
        path,
        expected_id=sid,
        verify_checksum=verify_checksum,
        missing_raises_not_found=True,
    )


def list_snapshots(repo: CasRepository) -> list[SnapshotManifest]:
    """Return all snapshots sorted newest-first."""
    with repo.lock(exclusive=False):
        if not repo.snapshots_dir.is_dir():
            return []
        manifests = [
            read_manifest_file(path, expected_id=path.stem, verify_checksum=True)
            for path in sorted(repo.snapshots_dir.glob("*.json"))
        ]
        manifests.sort(key=lambda m: (m.created_at, m.id), reverse=True)
        return manifests


def _collect_unique_chunks(manifest: SnapshotManifest) -> dict[str, int]:
    """Return {sha256: raw_length} for every unique chunk referenced by manifest."""
    chunks: dict[str, int] = {}
    for entry in manifest.files:
        for ref in entry.chunks:
            chunks.setdefault(ref.sha256, ref.length)
    return chunks


def _compute_chunk_diff_stats(
    snap_a: SnapshotManifest,
    snap_b: SnapshotManifest,
) -> DiffChunkStats:
    chunks_a = _collect_unique_chunks(snap_a)
    chunks_b = _collect_unique_chunks(snap_b)
    set_a = set(chunks_a)
    set_b = set(chunks_b)
    reused = set_a & set_b
    only_a = set_a - set_b
    only_b = set_b - set_a

    reused_bytes = sum(chunks_b[sha] for sha in reused)
    unique_a_bytes = sum(chunks_a[sha] for sha in only_a)
    unique_b_bytes = sum(chunks_b[sha] for sha in only_b)
    total_b_bytes = sum(chunks_b.values())
    reuse_pct = round((reused_bytes / total_b_bytes) * 100.0, 1) if total_b_bytes > 0 else 0.0

    return DiffChunkStats(
        chunks_a=len(set_a),
        chunks_b=len(set_b),
        reused_chunks=len(reused),
        unique_a_chunks=len(only_a),
        unique_b_chunks=len(only_b),
        total_unique_chunks=len(set_a | set_b),
        reused_bytes=reused_bytes,
        unique_a_bytes=unique_a_bytes,
        unique_b_bytes=unique_b_bytes,
        reuse_pct=reuse_pct,
    )


def diff_snapshots(repo: CasRepository, id_a: str, id_b: str) -> DiffResult:
    """Compare snapshot A (base) against snapshot B (target) with size and chunk metrics."""
    with repo.lock(exclusive=False):
        snap_a = load_snapshot(repo, id_a)
        snap_b = load_snapshot(repo, id_b)
    map_a = {f.path: f for f in snap_a.files}
    map_b = {f.path: f for f in snap_b.files}

    added: list[DiffItem] = []
    modified: list[DiffItem] = []
    removed: list[DiffItem] = []
    unchanged: list[str] = []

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
                    size_delta=fb.size,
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
                    size_delta=-fa.size,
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
                        size_delta=fb.size - fa.size,
                    )
                )
            else:
                unchanged.append(path)

    return DiffResult(
        snapshot_a=snap_a.id,
        snapshot_b=snap_b.id,
        added=tuple(added),
        modified=tuple(modified),
        removed=tuple(removed),
        unchanged_count=len(unchanged),
        unchanged=tuple(unchanged),
        added_bytes=sum(item.new_size or 0 for item in added),
        removed_bytes=sum(item.old_size or 0 for item in removed),
        size_delta=snap_b.total_bytes - snap_a.total_bytes,
        chunk_stats=_compute_chunk_diff_stats(snap_a, snap_b),
    )

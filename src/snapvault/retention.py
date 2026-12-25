"""Grandfather-Father-Son (GFS) snapshot retention policy and chunk garbage collection."""

from __future__ import annotations

from datetime import UTC, datetime

from snapvault.cas import CasRepository
from snapvault.models import (
    SHA256_HEX_RE,
    CorruptDataError,
    PruneReport,
    RetentionPolicy,
    SnapshotManifest,
)
from snapvault.snapshot import list_snapshots


def _parse_created_at(created_at: str) -> datetime:
    normalized = created_at.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise CorruptDataError(f"Invalid snapshot created_at timestamp: {created_at!r}") from exc
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def select_gfs_retention(
    snapshots: list[SnapshotManifest],
    policy: RetentionPolicy,
) -> tuple[list[str], list[str]]:
    """Apply GFS retention rules and return (kept_ids, deleted_ids) newest-first."""
    policy.validate()
    ordered = sorted(snapshots, key=lambda m: (m.created_at, m.id), reverse=True)
    kept: set[str] = set()

    for snap in ordered[: policy.keep_last]:
        kept.add(snap.id)

    daily_buckets: set[str] = set()
    weekly_buckets: set[str] = set()
    monthly_buckets: set[str] = set()

    for snap in ordered:
        dt = _parse_created_at(snap.created_at)

        day_key = dt.strftime("%Y-%m-%d")
        if len(daily_buckets) < policy.keep_daily and day_key not in daily_buckets:
            daily_buckets.add(day_key)
            kept.add(snap.id)

        iso = dt.isocalendar()
        week_key = f"{iso.year}-W{iso.week:02d}"
        if len(weekly_buckets) < policy.keep_weekly and week_key not in weekly_buckets:
            weekly_buckets.add(week_key)
            kept.add(snap.id)

        month_key = dt.strftime("%Y-%m")
        if len(monthly_buckets) < policy.keep_monthly and month_key not in monthly_buckets:
            monthly_buckets.add(month_key)
            kept.add(snap.id)

    kept_ids = [s.id for s in ordered if s.id in kept]
    deleted_ids = [s.id for s in ordered if s.id not in kept]
    return kept_ids, deleted_ids


def prune_repo(
    repo: CasRepository,
    policy: RetentionPolicy,
    dry_run: bool = True,
) -> PruneReport:
    """Prune expired snapshots according to policy and garbage-collect unreferenced chunks."""
    with repo.lock(exclusive=not dry_run):
        return _prune_repo_locked(repo, policy, dry_run=dry_run)


def _prune_repo_locked(
    repo: CasRepository,
    policy: RetentionPolicy,
    dry_run: bool = True,
) -> PruneReport:
    snapshots = list_snapshots(repo)
    kept_ids, deleted_ids = select_gfs_retention(snapshots, policy)
    kept_set = set(kept_ids)

    referenced_chunks: set[str] = set()
    for snap in snapshots:
        if snap.id in kept_set:
            for entry in snap.files:
                for chunk in entry.chunks:
                    referenced_chunks.add(chunk.sha256)

    all_disk_chunks: set[str] = set()
    if repo.chunks_dir.is_dir():
        for prefix_dir in repo.chunks_dir.iterdir():
            if prefix_dir.is_symlink() or not prefix_dir.is_dir():
                continue
            for chunk_file in prefix_dir.glob("*.zlib"):
                if chunk_file.is_symlink():
                    continue
                stem = chunk_file.stem
                if SHA256_HEX_RE.fullmatch(stem) and prefix_dir.name == stem[:2]:
                    all_disk_chunks.add(stem)

    all_db_chunks = {sha for sha, _, _ in repo.all_chunk_records()}
    unreferenced = sorted((all_disk_chunks | all_db_chunks) - referenced_chunks)

    if dry_run:
        reclaimed = 0
        for sha in unreferenced:
            path = repo.chunk_path(sha)
            if path.is_file():
                reclaimed += path.stat().st_size
        return PruneReport(
            dry_run=True,
            kept_ids=tuple(kept_ids),
            deleted_ids=tuple(deleted_ids),
            chunks_removed=len(unreferenced),
            bytes_reclaimed=reclaimed,
        )

    for sid in deleted_ids:
        manifest_path = repo.snapshots_dir / f"{sid}.json"
        manifest_path.unlink(missing_ok=True)
    repo.remove_snapshot_records(deleted_ids)

    chunks_removed, bytes_reclaimed = repo.delete_chunks(unreferenced)
    return PruneReport(
        dry_run=False,
        kept_ids=tuple(kept_ids),
        deleted_ids=tuple(deleted_ids),
        chunks_removed=chunks_removed,
        bytes_reclaimed=bytes_reclaimed,
    )

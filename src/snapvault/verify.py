"""Anti-bitrot repository verification (chunks + snapshot manifests)."""

from __future__ import annotations

import time

from snapvault.cas import CasRepository
from snapvault.models import CorruptDataError, SnapVaultError, VerifyReport
from snapvault.snapshot import load_snapshot


def verify_repo(repo: CasRepository) -> VerifyReport:
    """Scrub all CAS chunks and snapshot manifests for bitrot or missing references."""
    with repo.lock(exclusive=False):
        return _verify_repo_locked(repo)


def _verify_repo_locked(repo: CasRepository) -> VerifyReport:
    started = time.monotonic()
    errors: list[str] = []

    disk_chunks: set[str] = set()
    if repo.chunks_dir.is_dir():
        for prefix_dir in sorted(repo.chunks_dir.iterdir()):
            if not prefix_dir.is_dir():
                continue
            for chunk_file in sorted(prefix_dir.glob("*.zlib")):
                disk_chunks.add(chunk_file.stem)

    db_chunks = {sha for sha, _, _ in repo.all_chunk_records()}
    all_chunk_shas = sorted(disk_chunks | db_chunks)

    chunks_checked = 0
    chunks_corrupt = 0
    chunks_missing = 0
    verified_chunks: set[str] = set()

    for sha in all_chunk_shas:
        chunks_checked += 1
        if sha not in disk_chunks:
            chunks_missing += 1
            errors.append(f"Missing chunk on disk: {sha}")
            continue
        try:
            repo.read_chunk(sha)
            verified_chunks.add(sha)
        except SnapVaultError as exc:
            chunks_corrupt += 1
            errors.append(str(exc))

    snapshots_checked = 0
    snapshots_corrupt = 0

    if repo.snapshots_dir.is_dir():
        for manifest_file in sorted(repo.snapshots_dir.glob("*.json")):
            snapshots_checked += 1
            snap_id = manifest_file.stem
            try:
                manifest = load_snapshot(repo, snap_id, verify_checksum=True)
            except SnapVaultError as exc:
                snapshots_corrupt += 1
                errors.append(f"Snapshot {snap_id}: {exc}")
                continue

            snap_broken = False
            for entry in manifest.files:
                for chunk_ref in entry.chunks:
                    if chunk_ref.sha256 not in verified_chunks:
                        snap_broken = True
                        if chunk_ref.sha256 not in all_chunk_shas:
                            chunks_missing += 1
                            errors.append(
                                f"Snapshot {snap_id} ({entry.path}): "
                                f"missing chunk {chunk_ref.sha256}"
                            )
                        else:
                            errors.append(
                                f"Snapshot {snap_id} ({entry.path}): "
                                f"unhealthy chunk {chunk_ref.sha256}"
                            )
            if snap_broken:
                snapshots_corrupt += 1

    elapsed_ms = int((time.monotonic() - started) * 1000)
    ok = chunks_corrupt == 0 and chunks_missing == 0 and snapshots_corrupt == 0 and len(errors) == 0
    return VerifyReport(
        ok=ok,
        chunks_checked=chunks_checked,
        chunks_corrupt=chunks_corrupt,
        chunks_missing=chunks_missing,
        snapshots_checked=snapshots_checked,
        snapshots_corrupt=snapshots_corrupt,
        errors=tuple(errors),
        duration_ms=elapsed_ms,
    )


def assert_repo_healthy(repo: CasRepository) -> VerifyReport:
    """Verify repository and raise CorruptDataError if any issue is found."""
    report = verify_repo(repo)
    if not report.ok:
        raise CorruptDataError("; ".join(report.errors))
    return report

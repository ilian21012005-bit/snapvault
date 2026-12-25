"""Anti-bitrot repository verification (chunks + snapshot manifests) and health doctor."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from snapvault.cas import FORMAT_VERSION, CasRepository
from snapvault.models import SHA256_HEX_RE, CorruptDataError, SnapVaultError, VerifyReport
from snapvault.snapshot import load_snapshot


@dataclass(frozen=True, slots=True)
class DoctorReport:
    """Repository structural, permission, SQLite, and orphan health report."""

    ok: bool
    snapshot_count: int
    orphaned_chunk_count: int
    format_version: int | None
    sqlite_integrity: str
    issues: tuple[str, ...]
    missing_chunk_count: int = 0
    unindexed_disk_chunks: int = 0
    dangling_db_chunks: int = 0
    corrupt_chunk_count: int = 0
    temp_file_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize doctor report to a JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "snapshot_count": self.snapshot_count,
            "orphaned_chunk_count": self.orphaned_chunk_count,
            "missing_chunk_count": self.missing_chunk_count,
            "unindexed_disk_chunks": self.unindexed_disk_chunks,
            "dangling_db_chunks": self.dangling_db_chunks,
            "corrupt_chunk_count": self.corrupt_chunk_count,
            "temp_file_count": self.temp_file_count,
            "format_version": self.format_version,
            "sqlite_integrity": self.sqlite_integrity,
            "issues": list(self.issues),
        }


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
            if prefix_dir.is_symlink():
                errors.append(f"Chunk shard directory is a symlink: {prefix_dir}")
                continue
            if not prefix_dir.is_dir():
                continue
            for chunk_file in sorted(prefix_dir.glob("*.zlib")):
                if chunk_file.is_symlink():
                    errors.append(f"Chunk file is a symlink: {chunk_file}")
                    continue
                stem = chunk_file.stem
                if not SHA256_HEX_RE.fullmatch(stem):
                    errors.append(f"Invalid chunk filename on disk: {chunk_file.name}")
                    continue
                if prefix_dir.name != stem[:2]:
                    errors.append(
                        f"Chunk {stem} stored in wrong shard directory {prefix_dir.name!r}"
                    )
                    continue
                disk_chunks.add(stem)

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


def _check_mode_and_symlink(
    path: Path,
    label: str,
    *,
    expect_dir: bool,
    expected_mode: int,
    issues: list[str],
) -> bool:
    if path.is_symlink():
        issues.append(f"{label} must not be a symlink: {path}")
        return False
    exists = path.is_dir() if expect_dir else path.is_file()
    if not exists:
        kind = "directory" if expect_dir else "file"
        issues.append(f"Missing {kind} {label}: {path}")
        return False
    if os.name == "posix":
        actual_mode = stat.S_IMODE(path.stat().st_mode)
        if actual_mode != expected_mode:
            issues.append(f"{label} has mode {oct(actual_mode)}, expected {oct(expected_mode)}")
    return True


def run_doctor(repo: CasRepository) -> DoctorReport:
    """Inspect repository permissions, symlinks, config, SQLite integrity, and orphans."""
    if repo.lock_path.is_symlink():
        return DoctorReport(
            ok=False,
            snapshot_count=0,
            orphaned_chunk_count=0,
            format_version=None,
            sqlite_integrity="skipped",
            issues=(f"lock file must not be a symlink: {repo.lock_path}",),
        )
    if not repo.root.exists() or not repo.root.is_dir():
        issues: list[str] = []
        if repo.raw_root.is_symlink():
            issues.append(f"root directory must not be a symlink: {repo.raw_root}")
        issues.append(f"Missing directory root directory: {repo.root}")
        return DoctorReport(
            ok=False,
            snapshot_count=0,
            orphaned_chunk_count=0,
            format_version=None,
            sqlite_integrity="missing",
            issues=tuple(issues),
        )
    with repo.lock(exclusive=False):
        return _run_doctor_locked(repo)


def _doctor_check_config(repo: CasRepository, issues: list[str]) -> int | None:
    try:
        cfg = json.loads(repo.config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        issues.append(f"Failed to parse config.json: {exc}")
        return None
    if not isinstance(cfg, dict):
        issues.append("config.json root must be a JSON object")
        return None
    ver = cfg.get("format_version")
    if isinstance(ver, bool) or not isinstance(ver, int):
        issues.append(f"Invalid config.json format_version: {ver!r}")
        return None
    if ver != FORMAT_VERSION:
        issues.append(f"Unsupported config.json format_version {ver} (expected {FORMAT_VERSION})")
    return ver


def _doctor_scan_temp_files(repo: CasRepository, issues: list[str]) -> int:
    """Detect leftover .tmp* staging files left behind by interrupted atomic writes."""
    scan_dirs: list[Path] = []
    if repo.root.is_dir() and not repo.raw_root.is_symlink():
        scan_dirs.append(repo.root)
    if repo.snapshots_dir.is_dir() and not repo.snapshots_dir.is_symlink():
        scan_dirs.append(repo.snapshots_dir)
    if repo.chunks_dir.is_dir() and not repo.chunks_dir.is_symlink():
        scan_dirs.append(repo.chunks_dir)
        for prefix_dir in sorted(repo.chunks_dir.iterdir()):
            if prefix_dir.is_dir() and not prefix_dir.is_symlink():
                scan_dirs.append(prefix_dir)

    temp_files: list[Path] = []
    for directory in scan_dirs:
        for entry in sorted(directory.iterdir()):
            if entry.name.startswith(".tmp"):
                temp_files.append(entry)
                rel = entry.relative_to(repo.root)
                issues.append(f"Leftover temporary file from interrupted write: {rel}")
    return len(temp_files)


def _doctor_scan_chunks(repo: CasRepository, issues: list[str]) -> tuple[set[str], int]:
    disk_chunks: set[str] = set()
    corrupt_chunk_count = 0
    for prefix_dir in sorted(repo.chunks_dir.iterdir()):
        if prefix_dir.is_symlink():
            issues.append(f"Chunk shard directory is a symlink: {prefix_dir}")
            continue
        if not prefix_dir.is_dir():
            continue
        if os.name == "posix":
            shard_mode = stat.S_IMODE(prefix_dir.stat().st_mode)
            if shard_mode != 0o700:
                issues.append(
                    f"Chunk shard directory {prefix_dir.name} has mode {oct(shard_mode)}, "
                    f"expected {oct(0o700)}"
                )
        for chunk_file in sorted(prefix_dir.glob("*.zlib")):
            if chunk_file.is_symlink():
                issues.append(f"Chunk file is a symlink: {chunk_file}")
                continue
            if os.name == "posix":
                chunk_mode = stat.S_IMODE(chunk_file.stat().st_mode)
                if chunk_mode != 0o600:
                    issues.append(
                        f"Chunk file {chunk_file.name} has mode {oct(chunk_mode)}, "
                        f"expected {oct(0o600)}"
                    )
            stem = chunk_file.stem
            if not SHA256_HEX_RE.fullmatch(stem):
                issues.append(f"Invalid chunk filename on disk: {chunk_file.name}")
                continue
            if prefix_dir.name != stem[:2]:
                issues.append(
                    f"Chunk file {chunk_file.name} in wrong shard directory {prefix_dir.name!r}"
                )
                continue
            disk_chunks.add(stem)
            try:
                repo.read_chunk(stem)
            except SnapVaultError as exc:
                corrupt_chunk_count += 1
                issues.append(str(exc))
    return disk_chunks, corrupt_chunk_count


def _doctor_scan_snapshots(repo: CasRepository, issues: list[str]) -> tuple[int, set[str]]:
    referenced_chunks: set[str] = set()
    snapshot_count = 0
    for manifest_file in sorted(repo.snapshots_dir.glob("*.json")):
        if manifest_file.is_symlink():
            issues.append(f"Snapshot manifest is a symlink: {manifest_file}")
            continue
        if os.name == "posix":
            manifest_mode = stat.S_IMODE(manifest_file.stat().st_mode)
            if manifest_mode != 0o600:
                issues.append(
                    f"Snapshot manifest {manifest_file.name} has mode {oct(manifest_mode)}, "
                    f"expected {oct(0o600)}"
                )
        snapshot_count += 1
        try:
            manifest = load_snapshot(repo, manifest_file.stem, verify_checksum=True)
        except SnapVaultError as exc:
            issues.append(f"Snapshot {manifest_file.stem}: {exc}")
            continue
        for entry in manifest.files:
            for chunk_ref in entry.chunks:
                referenced_chunks.add(chunk_ref.sha256)
    return snapshot_count, referenced_chunks


def _run_doctor_locked(repo: CasRepository) -> DoctorReport:
    issues: list[str] = []

    if repo.raw_root.is_symlink():
        issues.append(f"root directory must not be a symlink: {repo.raw_root}")
    _check_mode_and_symlink(
        repo.root, "root directory", expect_dir=True, expected_mode=0o700, issues=issues
    )
    chunks_ok = _check_mode_and_symlink(
        repo.chunks_dir, "chunks directory", expect_dir=True, expected_mode=0o700, issues=issues
    )
    snaps_ok = _check_mode_and_symlink(
        repo.snapshots_dir,
        "snapshots directory",
        expect_dir=True,
        expected_mode=0o700,
        issues=issues,
    )
    config_ok = _check_mode_and_symlink(
        repo.config_path, "config.json", expect_dir=False, expected_mode=0o600, issues=issues
    )
    db_ok = _check_mode_and_symlink(
        repo.db_path, "index.db", expect_dir=False, expected_mode=0o600, issues=issues
    )

    format_version = _doctor_check_config(repo, issues) if config_ok else None

    sqlite_integrity = "missing"
    db_chunks: set[str] = set()
    db_checked = False
    if db_ok:
        try:
            rows = repo.sqlite_integrity_check()
            sqlite_integrity = "; ".join(rows) if rows else "empty"
            if rows != ["ok"]:
                issues.append(f"SQLite PRAGMA integrity_check failed: {sqlite_integrity}")
            else:
                db_checked = True
            db_chunks = {sha for sha, _, _ in repo.all_chunk_records()}
        except sqlite3.Error as exc:
            sqlite_integrity = f"error: {exc}"
            issues.append(f"SQLite error: {exc}")

    disk_chunks, corrupt_chunk_count = (
        _doctor_scan_chunks(repo, issues) if chunks_ok else (set(), 0)
    )
    snapshot_count, referenced_chunks = (
        _doctor_scan_snapshots(repo, issues) if snaps_ok else (0, set())
    )
    temp_file_count = _doctor_scan_temp_files(repo, issues)

    orphaned_chunk_count = len((disk_chunks | db_chunks) - referenced_chunks)
    if orphaned_chunk_count > 0:
        issues.append(
            f"Found {orphaned_chunk_count} orphaned chunk(s) not referenced by any snapshot"
        )

    missing_chunk_count = len(referenced_chunks - disk_chunks)
    if missing_chunk_count > 0:
        issues.append(f"Found {missing_chunk_count} missing chunk(s) referenced by snapshots")

    unindexed_disk_chunks = 0
    dangling_db_chunks = 0
    if db_checked:
        unindexed_disk_chunks = len(disk_chunks - db_chunks)
        if unindexed_disk_chunks > 0:
            issues.append(
                f"Found {unindexed_disk_chunks} unindexed chunk(s) on disk missing from SQLite"
            )
        dangling_db_chunks = len(db_chunks - disk_chunks)
        if dangling_db_chunks > 0:
            issues.append(
                f"Found {dangling_db_chunks} dangling chunk record(s) in SQLite missing from disk"
            )

    return DoctorReport(
        ok=len(issues) == 0,
        snapshot_count=snapshot_count,
        orphaned_chunk_count=orphaned_chunk_count,
        missing_chunk_count=missing_chunk_count,
        unindexed_disk_chunks=unindexed_disk_chunks,
        dangling_db_chunks=dangling_db_chunks,
        corrupt_chunk_count=corrupt_chunk_count,
        temp_file_count=temp_file_count,
        format_version=format_version,
        sqlite_integrity=sqlite_integrity,
        issues=tuple(issues),
    )

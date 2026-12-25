"""Command-line interface for SnapVault."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from snapvault import __version__
from snapvault.cas import CasRepository
from snapvault.models import RepositoryError, RetentionPolicy, SnapVaultError
from snapvault.retention import prune_repo
from snapvault.snapshot import (
    create_snapshot,
    diff_snapshots,
    list_snapshots,
    load_snapshot,
    restore_snapshot,
    restore_snapshot_file,
)
from snapvault.verify import run_doctor, verify_repo
from snapvault.web import create_server
from snapvault.web_utils import format_host_for_url


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False))


def _format_bytes(num: int) -> str:
    if num < 1024:
        return f"{num} B"
    val = float(num)
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        val /= 1024.0
        if val < 1024.0 or unit == "TiB":
            return f"{val:.1f} {unit}"
    return f"{num} B"


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser with all SnapVault subcommands."""
    parser = argparse.ArgumentParser(
        prog="snapvault",
        description="Local-first deduplicated CAS backup engine with anti-bitrot verification.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize a new SnapVault repository")
    p_init.add_argument("--repo", required=True, type=Path, help="Repository directory path")
    p_init.add_argument("--json", action="store_true", help="Emit JSON output")

    p_backup = sub.add_parser("backup", help="Create an immutable snapshot of a directory")
    p_backup.add_argument("--repo", required=True, type=Path, help="Repository directory path")
    p_backup.add_argument("--source", required=True, type=Path, help="Source directory to back up")
    p_backup.add_argument("--label", default=None, help="Optional snapshot label")
    p_backup.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Exclude files or directories matching glob pattern (repeatable)",
    )
    p_backup.add_argument("--json", action="store_true", help="Emit JSON output")

    p_list = sub.add_parser("list", help="List snapshots in the repository")
    p_list.add_argument("--repo", required=True, type=Path, help="Repository directory path")
    p_list.add_argument("--json", action="store_true", help="Emit JSON output")

    p_show = sub.add_parser("show", help="Inspect a snapshot manifest")
    p_show.add_argument("--repo", required=True, type=Path, help="Repository directory path")
    p_show.add_argument("snapshot_id", help="Snapshot ID")
    p_show.add_argument("--json", action="store_true", help="Emit JSON output")

    p_diff = sub.add_parser("diff", help="Diff two snapshots")
    p_diff.add_argument("--repo", required=True, type=Path, help="Repository directory path")
    p_diff.add_argument("snapshot_a", help="Base snapshot ID")
    p_diff.add_argument("snapshot_b", help="Target snapshot ID")
    p_diff.add_argument("--json", action="store_true", help="Emit JSON output")

    p_restore = sub.add_parser("restore", help="Safely restore a snapshot to a target directory")
    p_restore.add_argument("--repo", required=True, type=Path, help="Repository directory path")
    p_restore.add_argument("snapshot_id", help="Snapshot ID to restore")
    p_restore.add_argument("--target", required=True, type=Path, help="Restore destination dir")
    p_restore.add_argument(
        "--overwrite", action="store_true", help="Overwrite existing destination files"
    )
    p_restore.add_argument("--json", action="store_true", help="Emit JSON output")

    p_restore_file = sub.add_parser(
        "restore-file", help="Safely restore a single file from a snapshot"
    )
    p_restore_file.add_argument(
        "--repo", required=True, type=Path, help="Repository directory path"
    )
    p_restore_file.add_argument("snapshot_id", help="Snapshot ID")
    p_restore_file.add_argument("rel_path", help="Relative POSIX path inside snapshot")
    p_restore_file.add_argument("--output", required=True, type=Path, help="Output file path")
    p_restore_file.add_argument(
        "--overwrite", action="store_true", help="Overwrite existing output file"
    )
    p_restore_file.add_argument("--json", action="store_true", help="Emit JSON output")

    p_verify = sub.add_parser("verify", help="Run anti-bitrot verification on chunks & manifests")
    p_verify.add_argument("--repo", required=True, type=Path, help="Repository directory path")
    p_verify.add_argument("--json", action="store_true", help="Emit JSON output")

    p_doctor = sub.add_parser(
        "doctor", help="Check repository permissions, symlinks, SQLite integrity, and orphans"
    )
    p_doctor.add_argument("--repo", required=True, type=Path, help="Repository directory path")
    p_doctor.add_argument("--json", action="store_true", help="Emit JSON output")

    p_prune = sub.add_parser("prune", help="Apply GFS retention policy and garbage-collect chunks")
    p_prune.add_argument("--repo", required=True, type=Path, help="Repository directory path")
    p_prune.add_argument("--keep-last", type=int, default=5, help="Keep most recent N snapshots")
    p_prune.add_argument("--keep-daily", type=int, default=7, help="Keep N daily snapshots")
    p_prune.add_argument("--keep-weekly", type=int, default=4, help="Keep N weekly snapshots")
    p_prune.add_argument("--keep-monthly", type=int, default=6, help="Keep N monthly snapshots")
    p_prune.add_argument("--dry-run", action="store_true", help="Preview changes without deleting")
    p_prune.add_argument("--yes", action="store_true", help="Confirm destructive deletion")
    p_prune.add_argument("--json", action="store_true", help="Emit JSON output")

    p_serve = sub.add_parser("serve", help="Start loopback Web Dashboard and REST API")
    p_serve.add_argument("--repo", required=True, type=Path, help="Repository directory path")
    p_serve.add_argument("--host", default="127.0.0.1", help="Loopback bind host (127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=8772, help="Port to listen on (default: 8772)")
    p_serve.add_argument("--token", default=None, help="Access token (or SNAPVAULT_TOKEN env)")
    p_serve.add_argument("--source", type=Path, default=None, help="Default backup source dir")

    return parser


def _cmd_init(args: argparse.Namespace) -> int:
    repo = CasRepository.init(args.repo)
    if args.json:
        _print_json({"status": "initialized", "repo": str(repo.root)})
    else:
        print(f"Initialized SnapVault repository at {repo.root}")
    return 0


def _cmd_backup(args: argparse.Namespace) -> int:
    repo = CasRepository.open(args.repo)
    manifest = create_snapshot(repo, args.source, label=args.label, exclude_patterns=args.exclude)
    stats = repo.get_stats()
    if args.json:
        _print_json({"snapshot": manifest.to_dict(), "stats": stats.to_dict()})
    else:
        print(
            f"Snapshot {manifest.id}: {manifest.file_count} files, "
            f"{_format_bytes(manifest.total_bytes)} "
            f"(dedup ratio {stats.dedup_ratio:.2f}x)"
        )
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    repo = CasRepository.open(args.repo)
    snaps = list_snapshots(repo)
    if args.json:
        _print_json(
            {
                "snapshots": [
                    {
                        "id": s.id,
                        "created_at": s.created_at,
                        "label": s.label,
                        "file_count": s.file_count,
                        "total_bytes": s.total_bytes,
                    }
                    for s in snaps
                ]
            }
        )
    elif not snaps:
        print("No snapshots found.")
    else:
        for s in snaps:
            label = f" [{s.label}]" if s.label else ""
            size_str = _format_bytes(s.total_bytes)
            print(f"{s.id}  {s.created_at}  {s.file_count} files  {size_str}{label}")
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    repo = CasRepository.open(args.repo)
    manifest = load_snapshot(repo, args.snapshot_id)
    if args.json:
        _print_json(manifest.to_dict())
    else:
        print(f"Snapshot: {manifest.id}")
        print(f"Created:  {manifest.created_at}")
        print(f"Source:   {manifest.source}")
        print(f"Label:    {manifest.label or '-'}")
        print(f"Root SHA: {manifest.root_checksum}")
        print(f"Files ({manifest.file_count}, {_format_bytes(manifest.total_bytes)}):")
        for entry in manifest.files:
            print(f"  {entry.path}  ({_format_bytes(entry.size)}, {entry.sha256[:12]}...)")
    return 0


def _format_signed_bytes(delta: int) -> str:
    if delta == 0:
        return "0 B"
    sign = "+" if delta > 0 else "-"
    return f"{sign}{_format_bytes(abs(delta))}"


def _cmd_diff(args: argparse.Namespace) -> int:
    repo = CasRepository.open(args.repo)
    diff = diff_snapshots(repo, args.snapshot_a, args.snapshot_b)
    if args.json:
        _print_json(diff.to_dict())
    else:
        print(
            f"Diff {diff.snapshot_a} -> {diff.snapshot_b}: "
            f"+{len(diff.added)} ~{len(diff.modified)} -{len(diff.removed)} "
            f"({diff.unchanged_count} unchanged, delta {_format_signed_bytes(diff.size_delta)})"
        )
        if diff.chunk_stats is not None:
            cs = diff.chunk_stats
            print(
                f"Chunks: reused {cs.reused_chunks}/{cs.chunks_b} ({cs.reuse_pct:.1f}%), "
                f"+{cs.unique_b_chunks} new ({_format_bytes(cs.unique_b_bytes)}), "
                f"-{cs.unique_a_chunks} removed ({_format_bytes(cs.unique_a_bytes)})"
            )
        for item in (*diff.added, *diff.modified, *diff.removed):
            if item.status in ("added", "removed"):
                detail = f"({_format_signed_bytes(item.size_delta)})"
            else:
                old_str = _format_bytes(item.old_size or 0)
                new_str = _format_bytes(item.new_size or 0)
                delta_str = _format_signed_bytes(item.size_delta)
                detail = f"({old_str} -> {new_str}, {delta_str})"
            print(f"  [{item.status}] {item.path} {detail}")
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    repo = CasRepository.open(args.repo)
    result = restore_snapshot(repo, args.snapshot_id, args.target, overwrite=args.overwrite)
    if args.json:
        _print_json(result)
    else:
        print(
            f"Restored {result['files_restored']} file(s) "
            f"({_format_bytes(result['bytes_restored'])}) to {args.target}"
        )
    return 0


def _cmd_restore_file(args: argparse.Namespace) -> int:
    repo = CasRepository.open(args.repo)
    result = restore_snapshot_file(
        repo,
        args.snapshot_id,
        args.rel_path,
        args.output,
        overwrite=args.overwrite,
    )
    if args.json:
        _print_json(result)
    else:
        print(
            f"Restored {result['path']} ({_format_bytes(result['size'])}, "
            f"{result['sha256'][:12]}...) to {result['output']}"
        )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    repo = CasRepository.open(args.repo)
    report = verify_repo(repo)
    if args.json:
        _print_json(report.to_dict())
    else:
        status = "OK" if report.ok else "CORRUPT"
        print(
            f"Verify {status}: {report.chunks_checked} chunks, "
            f"{report.snapshots_checked} snapshots ({report.duration_ms} ms)"
        )
        for err in report.errors:
            print(f"  ERROR: {err}", file=sys.stderr)
    return 0 if report.ok else 1


def _cmd_doctor(args: argparse.Namespace) -> int:
    raw_path: Path = args.repo
    if not raw_path.exists() and not raw_path.is_symlink():
        raise RepositoryError(f"Repository path does not exist: {raw_path}")
    report = run_doctor(CasRepository(raw_path))
    if args.json:
        _print_json(report.to_dict())
    else:
        status = "OK" if report.ok else "ISSUES"
        print(
            f"Doctor {status}: {report.snapshot_count} snapshots, "
            f"{report.orphaned_chunk_count} orphaned chunks, "
            f"{len(report.issues)} issue(s)"
        )
        for issue in report.issues:
            print(f"  ISSUE: {issue}", file=sys.stderr)
    return 0 if report.ok else 1


def _cmd_prune(args: argparse.Namespace) -> int:
    repo = CasRepository.open(args.repo)
    policy = RetentionPolicy(
        keep_last=args.keep_last,
        keep_daily=args.keep_daily,
        keep_weekly=args.keep_weekly,
        keep_monthly=args.keep_monthly,
    )
    dry_run = bool(args.dry_run or not args.yes)
    report = prune_repo(repo, policy, dry_run=dry_run)
    if args.json:
        _print_json(report.to_dict())
    else:
        prefix = "Dry-run (pass --yes to execute)" if report.dry_run else "Pruned"
        print(
            f"{prefix}: keep {len(report.kept_ids)}, delete {len(report.deleted_ids)}, "
            f"chunks {report.chunks_removed}, reclaim {_format_bytes(report.bytes_reclaimed)}"
        )
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    if not (0 <= args.port <= 65535):
        raise RepositoryError(f"Port must be between 0 and 65535, got {args.port}")
    repo = CasRepository.open(args.repo)
    token = args.token or os.environ.get("SNAPVAULT_TOKEN")
    server, effective_token = create_server(
        repo=repo,
        host=args.host,
        port=args.port,
        auth_token=token,
        default_source=args.source,
    )
    actual_host, actual_port = server.server_address[:2]
    print(f"SnapVault Dashboard: http://{format_host_for_url(str(actual_host))}:{actual_port}")
    print(f"Access Token: {effective_token}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


_DISPATCH = {
    "init": _cmd_init,
    "backup": _cmd_backup,
    "list": _cmd_list,
    "show": _cmd_show,
    "diff": _cmd_diff,
    "restore": _cmd_restore,
    "restore-file": _cmd_restore_file,
    "verify": _cmd_verify,
    "doctor": _cmd_doctor,
    "prune": _cmd_prune,
    "serve": _cmd_serve,
}


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    handler = _DISPATCH[args.command]
    try:
        return handler(args)
    except SnapVaultError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

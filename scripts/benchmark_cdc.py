#!/usr/bin/env python3
"""Stdlib-only benchmark measuring Gear CDC throughput, compression, and shift deduplication."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
_SRC = str(_ROOT / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from snapvault.cas import AVG_CHUNK_SIZE, CasRepository, iter_chunks_from_stream  # noqa: E402
from snapvault.snapshot import create_snapshot, diff_snapshots  # noqa: E402

_MIB = 1024 * 1024


def _build_structured_text(size_bytes: int) -> bytes:
    """Generate deterministic structured JSON-lines log data of exact size_bytes."""
    buf = bytearray()
    seq = 0
    levels = ("INFO", "WARN", "ERROR", "DEBUG")
    services = ("ingest", "verify", "prune", "api", "storage")
    while len(buf) < size_bytes:
        digest = hashlib.blake2b(seq.to_bytes(8, "little"), digest_size=8).hexdigest()
        line = (
            f'{{"ts":"2026-12-25T00:{seq % 60:02d}:{seq % 60:02d}Z",'
            f'"seq":{seq},"level":"{levels[seq % len(levels)]}",'
            f'"svc":"{services[seq % len(services)]}","req":"{digest}",'
            f'"msg":"processed snapshot payload segment {seq % 97}"}}\n'
        )
        buf.extend(line.encode("ascii"))
        seq += 1
    return bytes(buf[:size_bytes])


def _build_binary_data(size_bytes: int) -> bytes:
    """Generate deterministic high-entropy binary data of exact size_bytes."""
    return hashlib.shake_128(b"snapvault-benchmark-binary-v1").digest(size_bytes)


def _fixed_chunk_reuse_pct(base_data: bytes, modified_data: bytes, chunk_size: int) -> float:
    base_hashes = {
        hashlib.sha256(base_data[i : i + chunk_size]).hexdigest()
        for i in range(0, len(base_data), chunk_size)
    }
    mod_hashes = [
        hashlib.sha256(modified_data[i : i + chunk_size]).hexdigest()
        for i in range(0, len(modified_data), chunk_size)
    ]
    reused = sum(1 for h in mod_hashes if h in base_hashes)
    return round((reused / len(mod_hashes)) * 100.0, 1) if mod_hashes else 0.0


def _gear_chunk_reuse_pct(base_data: bytes, modified_data: bytes) -> tuple[float, int, int]:
    base_hashes = {
        hashlib.sha256(c).hexdigest() for c in iter_chunks_from_stream(io.BytesIO(base_data))
    }
    mod_hashes = [
        hashlib.sha256(c).hexdigest() for c in iter_chunks_from_stream(io.BytesIO(modified_data))
    ]
    reused = sum(1 for h in mod_hashes if h in base_hashes)
    pct = round((reused / len(mod_hashes)) * 100.0, 1) if mod_hashes else 0.0
    return pct, reused, len(mod_hashes)


def _run_corpus_benchmark(
    label: str,
    base_bytes: bytes,
    prepend_bytes: bytes,
) -> dict[str, Any]:
    modified_bytes = prepend_bytes + base_bytes
    with tempfile.TemporaryDirectory(prefix=f"sv-bench-{label}-") as tmp:
        root = Path(tmp)
        repo_dir = root / "vault"
        src_dir = root / "src"
        src_dir.mkdir()
        target_file = src_dir / f"{label}.dat"

        repo = CasRepository.init(repo_dir)
        target_file.write_bytes(base_bytes)

        t0 = time.perf_counter()
        s1 = create_snapshot(repo, src_dir, label=f"{label}-base")
        base_elapsed = time.perf_counter() - t0
        base_stats = repo.get_stats()

        target_file.write_bytes(modified_bytes)
        t1 = time.perf_counter()
        s2 = create_snapshot(repo, src_dir, label=f"{label}-shifted")
        shifted_elapsed = time.perf_counter() - t1
        combined_stats = repo.get_stats()

        t2 = time.perf_counter()
        diff = diff_snapshots(repo, s1.id, s2.id)
        diff_elapsed_ms = (time.perf_counter() - t2) * 1000.0

    gear_pct, gear_reused, gear_total = _gear_chunk_reuse_pct(base_bytes, modified_bytes)
    fixed_pct = _fixed_chunk_reuse_pct(base_bytes, modified_bytes, AVG_CHUNK_SIZE)
    size_mib = len(base_bytes) / _MIB

    return {
        "corpus": label,
        "base_size_bytes": len(base_bytes),
        "prepend_bytes": len(prepend_bytes),
        "base_backup_s": round(base_elapsed, 3),
        "base_throughput_mib_s": round(size_mib / base_elapsed, 2) if base_elapsed > 0 else 0.0,
        "base_stored_bytes": base_stats.stored_bytes,
        "base_chunks": base_stats.chunk_count,
        "shifted_backup_s": round(shifted_elapsed, 3),
        "shifted_throughput_mib_s": (
            round((len(modified_bytes) / _MIB) / shifted_elapsed, 2) if shifted_elapsed > 0 else 0.0
        ),
        "combined_logical_bytes": combined_stats.logical_bytes,
        "combined_stored_bytes": combined_stats.stored_bytes,
        "combined_dedup_ratio": combined_stats.dedup_ratio,
        "combined_savings_pct": combined_stats.space_savings_pct,
        "gear_reused_chunks": gear_reused,
        "gear_total_chunks": gear_total,
        "gear_chunk_reuse_pct": gear_pct,
        "fixed_128k_reuse_pct": fixed_pct,
        "diff_reuse_pct": diff.chunk_stats.reuse_pct if diff.chunk_stats else 0.0,
        "diff_elapsed_ms": round(diff_elapsed_ms, 2),
    }


def run_benchmarks(size_mib_each: int = 8, prepend_len: int = 137) -> dict[str, Any]:
    """Run structured text and binary CDC benchmarks using temporary directories."""
    size_bytes = size_mib_each * _MIB
    prepend_bytes = b"SNAPVAULT-HEADER-" + (b"0123456789ABCDEF" * ((prepend_len // 16) + 1))
    prepend_bytes = prepend_bytes[:prepend_len]

    text_data = _build_structured_text(size_bytes)
    binary_data = _build_binary_data(size_bytes)

    return {
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
            "size_mib_per_corpus": size_mib_each,
            "prepend_bytes": prepend_len,
            "avg_chunk_kib": AVG_CHUNK_SIZE // 1024,
        },
        "results": [
            _run_corpus_benchmark("structured-text", text_data, prepend_bytes),
            _run_corpus_benchmark("random-binary", binary_data, prepend_bytes),
        ],
    }


def _print_table(report: dict[str, Any]) -> None:
    env = report["environment"]
    print(
        f"Python {env['python_version']} | {env['platform']} | "
        f"{env['cpu_count']} CPUs | {env['size_mib_per_corpus']} MiB/corpus | "
        f"+{env['prepend_bytes']} B prepended"
    )
    print()
    header = (
        f"{'Corpus':<16} {'Base (s)':>8} {'MiB/s':>7} {'Shift (s)':>9} "
        f"{'Gear Reuse':>11} {'Fixed 128K':>11} {'Ratio':>7} {'Saved':>7}"
    )
    print(header)
    print("-" * len(header))
    for r in report["results"]:
        print(
            f"{r['corpus']:<16} {r['base_backup_s']:>8.3f} {r['base_throughput_mib_s']:>7.2f} "
            f"{r['shifted_backup_s']:>9.3f} {r['gear_chunk_reuse_pct']:>10.1f}% "
            f"{r['fixed_128k_reuse_pct']:>10.1f}% {r['combined_dedup_ratio']:>6.2f}x "
            f"{r['combined_savings_pct']:>6.1f}%"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark SnapVault Gear CDC deduplication.")
    parser.add_argument(
        "--size-mib",
        type=int,
        default=8,
        help="Size in MiB per synthetic corpus (default: 8)",
    )
    parser.add_argument(
        "--prepend-bytes",
        type=int,
        default=137,
        help="Number of bytes prepended in the shifted snapshot (default: 137)",
    )
    parser.add_argument("--json", action="store_true", help="Emit raw JSON report")
    args = parser.parse_args()

    if args.size_mib < 1 or args.prepend_bytes < 1:
        print("Error: --size-mib and --prepend-bytes must be >= 1", file=sys.stderr)
        return 1

    report = run_benchmarks(size_mib_each=args.size_mib, prepend_len=args.prepend_bytes)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_table(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# SnapVault

[![CI](https://github.com/ilian21012005-bit/snapvault/actions/workflows/ci.yml/badge.svg)](https://github.com/ilian21012005-bit/snapvault/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ilian21012005-bit/snapvault?label=release)](https://github.com/ilian21012005-bit/snapvault/releases/latest)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776ab.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-0ea5e9.svg)](#key-features--architecture)

> **Zero-dependency, local-first Content-Addressable Storage (CAS) backup engine for Python 3.12+.**

SnapVault provides immutable deduplicated backups, bounded content-defined chunking, `.snapvaultignore`/`--exclude` filtering, end-to-end SHA-256 anti-bitrot verification, repository health diagnostics (`doctor`), Grandfather-Father-Son (GFS) retention pruning, a structured CLI, and a hardened loopback Web Dashboard with one-click single-file recovery — using **only the Python standard library** (`hashlib`, `zlib`, `sqlite3`, `http.server`, `hmac`, `secrets`, `pathlib`) with **zero background daemons**.

---

## Architecture Overview

```mermaid
flowchart LR
  Src["Source Tree (+ .snapvaultignore)"] --> Walk["Safe Walk & Ignore Filter"]
  Walk --> CDC["Bounded Gear CDC (64-512 KiB)"]
  CDC --> Chunks["chunks/ab/<sha256>.zlib (0600)"]
  Walk --> Manifest["snapshots/<id>.json (root_checksum)"]
  CDC --> DB["index.db (SQLite)"]
  Chunks --> Ops["Verify / Doctor / Single-File & Full Restore"]
  Manifest --> Ops
  DB --> Ops
  Ops --> Interfaces["CLI & Loopback Web Dashboard"]
```

---

## Key Features & Architecture

### 1. Deduplicated Content-Addressable Storage (`cas.py`)
- **Bounded Content-Defined Chunking (CDC)**: Uses a deterministic 64-bit Gear rolling hash (`64 KiB` min, `128 KiB` target, `512 KiB` max) so shifted edits still deduplicate across snapshots.
- **Zlib Compression, Bomb Guard & Sharding**: Chunks are zlib-compressed and stored under `chunks/<sha256[:2]>/<sha256>.zlib`, with bounded decompression capped at `MAX_CHUNK_SIZE` (512 KiB) and cross-platform repository locking (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows).
- **Atomic Crash-Safe Writes**: All chunks, manifests, and config files are written via `tempfile` + `fsync` + `os.chmod(0o600)` + `os.replace`, with `0o700` repository directories.
- **SQLite Index (`index.db`)**: Tracks chunk sizes and snapshot metadata to compute `logical_bytes`, `stored_bytes`, `dedup_ratio`, and `space_savings_pct`.

### 2. Immutable Snapshots, `.snapvaultignore` & Safe Restore (`snapshot.py`, `manifest.py`, `restore.py`, `ignore.py`)
- **`.snapvaultignore` & `--exclude`**: Reads an optional non-symlink `.snapvaultignore` at the source root (ignoring empty lines and `#` comments) plus repeatable `--exclude` patterns or API `exclude_patterns`. Supports directory rules (`__pycache__/`), basename globs (`*.tmp`), and path globs (`dist/**`, `foo/*.log`), pruning ignored directories early during `os.walk`.
- **Safe Directory Walk**: Skips the repository directory (if nested inside source) and ignores symlinks resolving outside the source root.
- **Tamper-Evident Manifests (`manifest.py`)**: Each snapshot (`snapshots/<id>.json`) stores sorted file metadata, chunk references, and a canonical SHA-256 `root_checksum`. Parsing, invariant checks, serialization, and safe disk I/O live in `manifest.py` (re-exported from `snapshot.py`).
- **Rich Snapshot Diffing (`diff_snapshots`)**: Reports added, modified (old/new size and signed `size_delta`), removed, and unchanged files alongside unique/reused chunk counts, byte breakdowns, and `reuse_pct`.
- **Strict Anti-Path-Traversal Restore & Single-File Recovery (`restore.py`)**: Validates every relative path against `..`, absolute/drive prefixes, NUL bytes, and intermediate symlink escapes before writing files atomically (`restore`, `restore-file`) or streaming verified single-file bytes via `iter_snapshot_file_chunks()` / `read_snapshot_file_bytes()`.
- **Scope Note (Encryption at Rest)**: Encryption at rest is intentionally **out of scope** to keep SnapVault's core strictly stdlib-only and dependency-free. To protect backups at rest, store repositories on encrypted volumes (LUKS, FileVault, BitLocker) or wrap exports with external tools such as `age` or `gpg`.

### 3. Anti-Bitrot Verification & Repository Doctor (`verify.py`)
- **`verify`**: Scrubs every `.zlib` chunk on disk (decompression + SHA-256 verification against its address) and validates every snapshot manifest's `root_checksum` and chunk references.
- **`doctor`**: Inspects `0700`/`0600` directory and file permissions, checks for unexpected symlinks, validates `config.json` `format_version`, runs SQLite `PRAGMA integrity_check`, verifies chunk integrity on disk, flags leftover `.tmp*` staging files from interrupted writes, and counts snapshots, corrupt chunks, and orphaned chunks.

### 4. GFS Retention & Garbage Collection (`retention.py`)
- Applies `keep_last`, `keep_daily`, `keep_weekly`, and `keep_monthly` policies deterministically.
- Supports dry-run previews before deleting expired snapshots and garbage-collecting unreferenced chunks.

### 5. Hardened Loopback Web Dashboard (`web.py` + `static/`)
- Binds strictly to loopback addresses (`127.0.0.1` / `::1`) via `ThreadingHTTPServer` (`allow_reuse_address`, `15s` socket timeout) with strict `Host`/`Origin` DNS-rebinding guards, sliding-window login rate limiting, and FIFO TTL sessions.
- Constant-time `hmac.compare_digest` Bearer token and `HttpOnly; SameSite=Strict` session cookie authentication.
- Strict Content Security Policy (`default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'`), zero `innerHTML`, zero inline scripts/styles.
- WCAG 2.2 AA Dark/Light dashboard with `tabular-nums` KPIs, Snapshot Timeline, File Explorer with live `X / Y files` counter and one-click **Download** button, compact Diff Viewer with size deltas and chunk reuse bar, 1-click Integrity Scrub, `<dialog role="alertdialog">` Prune confirmation, and keyboard shortcuts (`/` focuses file filter, `r` refreshes dashboard, `Esc` closes dialog).

---

## Screenshots

Captured directly from a running `snapvault serve` instance on a synthetic demo repository (`/tmp/sv-demo-repo`, 2 snapshots: `initial-backup` → `after-refactor`).

### Dashboard & File Explorer

![SnapVault Web Dashboard showing deduplication KPIs, healthy anti-bitrot scrub status, snapshot timeline, and file explorer](docs/screenshots/dashboard.png)

### Snapshot Diff & Chunk Reuse

![SnapVault Diff Viewer comparing initial-backup to after-refactor with added, modified, and removed files plus 81.9% chunk reuse bar](docs/screenshots/diff.png)

---

## Quick Start

### CLI

```bash
# Run directly from source (no install required) or install with pip
PYTHONPATH=src python3 -m snapvault init --repo /path/to/vault

# Create immutable deduplicated snapshots (honors .snapvaultignore automatically)
PYTHONPATH=src python3 -m snapvault backup --repo /path/to/vault --source /path/to/data \
  --label baseline --exclude '*.tmp' --exclude 'dist/**'
PYTHONPATH=src python3 -m snapvault list --repo /path/to/vault

# Inspect, diff, verify, run health diagnostics, and restore safely
PYTHONPATH=src python3 -m snapvault show --repo /path/to/vault <snapshot-id>
PYTHONPATH=src python3 -m snapvault diff --repo /path/to/vault <id-a> <id-b>
PYTHONPATH=src python3 -m snapvault verify --repo /path/to/vault
PYTHONPATH=src python3 -m snapvault doctor --repo /path/to/vault --json
PYTHONPATH=src python3 -m snapvault restore --repo /path/to/vault <snapshot-id> --target /path/to/restore
PYTHONPATH=src python3 -m snapvault restore-file --repo /path/to/vault <snapshot-id> docs/readme.txt \
  --output /path/to/readme.txt --json

# Preview GFS retention and prune with explicit confirmation
PYTHONPATH=src python3 -m snapvault prune --repo /path/to/vault --keep-last 5 --keep-daily 7 --dry-run
PYTHONPATH=src python3 -m snapvault prune --repo /path/to/vault --keep-last 5 --keep-daily 7 --yes
```

### Example `.snapvaultignore`

```gitignore
# Comments and blank lines are ignored
*.tmp
__pycache__/
node_modules/
dist/**
logs/*.log
```

### Web Dashboard & REST API

```bash
PYTHONPATH=src python3 -m snapvault serve --repo /path/to/vault --source /path/to/data --port 8772
```

Open `http://127.0.0.1:8772` and enter the access token printed in your terminal, or query the JSON/download API directly:

```bash
curl -H "Authorization: Bearer <TOKEN>" http://127.0.0.1:8772/api/stats
curl -H "Authorization: Bearer <TOKEN>" \
  "http://127.0.0.1:8772/api/snapshots/<SNAPSHOT_ID>/file?path=docs/readme.txt" -o readme.txt
```

| Endpoint | Method | Auth | Purpose |
| --- | --- | --- | --- |
| `/api/health` | `GET` | Public | Liveness check |
| `/api/session` | `POST` | Token body | Issue `HttpOnly` session cookie |
| `/api/stats` | `GET` | Required | Storage & deduplication KPIs |
| `/api/snapshots` | `GET` | Required | List snapshot summaries |
| `/api/snapshots/{id}` | `GET` | Required | Full snapshot manifest & files |
| `/api/snapshots/{id}/file?path=...` | `GET` | Required | Download & SHA-256 verify single file |
| `/api/diff?from=...&to=...` | `GET` | Required | Compare two snapshots with deltas & chunk reuse stats (legacy `?a=...&b=...` alias supported) |
| `/api/verify` | `POST` | Required | Run anti-bitrot scrub |
| `/api/backup` | `POST` | Required | Trigger new snapshot (optional `exclude_patterns`) |
| `/api/prune` | `POST` | Required | GFS preview (`dry_run: true`) or GC |

---

## Benchmarks

Measured with [`scripts/benchmark_cdc.py`](scripts/benchmark_cdc.py) (stdlib-only, pure Python Gear CDC + zlib level 6) on:
- **Python**: `3.12.16`
- **OS**: `Linux-6.18.65-x86_64-with-glibc2.39`
- **CPU**: `Intel(R) Xeon(R) CPU @ 2.00GHz` (`4` vCPUs)
- **Workload**: 8 MiB synthetic corpus per test (`structured-text` JSON-lines logs and `random-binary` SHAKE-128 stream), followed by a second snapshot with **137 bytes prepended** at offset 0.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 scripts/benchmark_cdc.py --size-mib 8 --prepend-bytes 137
```

| Corpus | Base (s) | Base MiB/s | Shifted (s) | Shifted MiB/s | Chunks (Base) | Gear CDC Reuse | Fixed 128 KiB Reuse | Diff Byte Reuse | Diff (ms) | Combined Ratio | Space Saved |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `structured-text` (8 MiB + 137 B) | 3.940 | 2.03 | 3.255 | 2.46 | 19 | **94.7%** (18/19) | 0.0% | 94.1% | 1.20 | 13.87x | 92.8% |
| `random-binary` (8 MiB + 137 B) | 3.770 | 2.12 | 2.030 | 3.94 | 45 | **97.8%** (44/45) | 0.0% | 97.4% | 1.64 | 1.95x | 48.7% |

Exact storage bytes recorded across both snapshots (`16,777,353` logical bytes each):
- `structured-text`: `1,141,583 B` stored (base) → `1,209,631 B` stored (base + shifted).
- `random-binary`: `8,391,543 B` stored (base) → `8,609,601 B` stored (base + shifted).

---

## Development & Verification

```bash
ruff format --check src tests
bash scripts/check.sh
```

`scripts/check.sh` runs `ruff check .`, `ty check .`, `unittest`, and `gitleaks`.

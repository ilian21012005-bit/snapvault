# SnapVault

> **Zero-dependency, local-first Content-Addressable Storage (CAS) backup engine for Python 3.12+.**

SnapVault provides immutable deduplicated backups, bounded content-defined chunking, end-to-end SHA-256 anti-bitrot verification, Grandfather-Father-Son (GFS) retention pruning, a structured CLI, and a hardened loopback Web Dashboard — using **only the Python standard library** (`hashlib`, `zlib`, `sqlite3`, `http.server`, `hmac`, `secrets`, `pathlib`) with **zero background daemons**.

---

## Key Features & Architecture

### 1. Deduplicated Content-Addressable Storage (`cas.py`)
- **Bounded Content-Defined Chunking (CDC)**: Uses a deterministic 64-bit Gear rolling hash (`64 KiB` min, `128 KiB` target, `512 KiB` max) so shifted edits still deduplicate across snapshots.
- **Zlib Compression & Sharding**: Chunks are zlib-compressed and stored under `chunks/<sha256[:2]>/<sha256>.zlib`.
- **Atomic Crash-Safe Writes**: All chunks, manifests, and config files are written via `tempfile` + `fsync` + `os.chmod(0o600)` + `os.replace`, with `0o700` repository directories.
- **SQLite Index (`index.db`)**: Tracks chunk sizes and snapshot metadata to compute `logical_bytes`, `stored_bytes`, `dedup_ratio`, and `space_savings_pct`.

### 2. Immutable Snapshots & Safe Restore (`snapshot.py`)
- **Safe Directory Walk**: Skips the repository directory (if nested inside source) and ignores symlinks resolving outside the source root.
- **Tamper-Evident Manifests**: Each snapshot (`snapshots/<id>.json`) stores sorted file metadata, chunk references, and a canonical SHA-256 `root_checksum`.
- **Strict Anti-Path-Traversal Restore**: Validates every relative path against `..`, absolute/drive prefixes, NUL bytes, and intermediate symlink escapes before writing files atomically and verifying full-file SHA-256 digests.

### 3. Anti-Bitrot Verification (`verify.py`)
- Scrubs every `.zlib` chunk on disk (decompression + SHA-256 verification against its address) and validates every snapshot manifest's `root_checksum` and chunk references.

### 4. GFS Retention & Garbage Collection (`retention.py`)
- Applies `keep_last`, `keep_daily`, `keep_weekly`, and `keep_monthly` policies deterministically.
- Supports dry-run previews before deleting expired snapshots and garbage-collecting unreferenced chunks.

### 5. Hardened Loopback Web Dashboard (`web.py` + `static/`)
- Binds strictly to loopback addresses (`127.0.0.1` / `::1`) via `ThreadingHTTPServer` (`allow_reuse_address`, `15s` socket timeout).
- Constant-time `hmac.compare_digest` Bearer token and `HttpOnly; SameSite=Strict` session cookie authentication.
- Strict Content Security Policy (`default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'`), zero `innerHTML`, zero inline scripts/styles.
- WCAG 2.2 AA Dark/Light dashboard with `tabular-nums` KPIs, Snapshot Timeline, File Explorer, Diff Viewer, 1-click Integrity Scrub, and `<dialog role="alertdialog">` Prune confirmation.

---

## Quick Start

### CLI

```bash
# Run directly from source (no install required) or install with pip
PYTHONPATH=src python3 -m snapvault init --repo /path/to/vault

# Create immutable deduplicated snapshots
PYTHONPATH=src python3 -m snapvault backup --repo /path/to/vault --source /path/to/data --label baseline
PYTHONPATH=src python3 -m snapvault list --repo /path/to/vault

# Inspect, diff, verify, and restore safely
PYTHONPATH=src python3 -m snapvault show --repo /path/to/vault <snapshot-id>
PYTHONPATH=src python3 -m snapvault diff --repo /path/to/vault <id-a> <id-b>
PYTHONPATH=src python3 -m snapvault verify --repo /path/to/vault
PYTHONPATH=src python3 -m snapvault restore --repo /path/to/vault <snapshot-id> --target /path/to/restore

# Preview GFS retention and prune with explicit confirmation
PYTHONPATH=src python3 -m snapvault prune --repo /path/to/vault --keep-last 5 --keep-daily 7 --dry-run
PYTHONPATH=src python3 -m snapvault prune --repo /path/to/vault --keep-last 5 --keep-daily 7 --yes
```

### Web Dashboard & REST API

```bash
PYTHONPATH=src python3 -m snapvault serve --repo /path/to/vault --source /path/to/data --port 8772
```

Open `http://127.0.0.1:8772` and enter the access token printed in your terminal, or query the JSON API directly:

```bash
curl -H "Authorization: Bearer <TOKEN>" http://127.0.0.1:8772/api/stats
```

| Endpoint | Method | Auth | Purpose |
| --- | --- | --- | --- |
| `/api/health` | `GET` | Public | Liveness check |
| `/api/session` | `POST` | Token body | Issue `HttpOnly` session cookie |
| `/api/stats` | `GET` | Required | Storage & deduplication KPIs |
| `/api/snapshots` | `GET` | Required | List snapshot summaries |
| `/api/snapshots/{id}` | `GET` | Required | Full snapshot manifest & files |
| `/api/diff?a=...&b=...` | `GET` | Required | Compare two snapshots |
| `/api/verify` | `POST` | Required | Run anti-bitrot scrub |
| `/api/backup` | `POST` | Required | Trigger new snapshot |
| `/api/prune` | `POST` | Required | GFS preview (`dry_run: true`) or GC |

---

## Development & Verification

```bash
bash scripts/check.sh
```

`scripts/check.sh` runs `ruff check .`, `ty check .`, `unittest`, and `gitleaks`.

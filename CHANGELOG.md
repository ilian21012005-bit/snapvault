# Changelog

All notable changes to SnapVault will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Documentation
- Added real Web Dashboard and Diff Viewer screenshots to `README.md` (`#7`).
- Added live GitHub Release badge to `README.md` (`#8`).

## [0.3.0] - 2026-12-25

### Added
- **Manifest & Restore Modularization (`manifest.py`, `restore.py`)**: Extracted manifest serialization, checksum computation, parsing, invariant validation, and safe disk I/O (including `UnicodeDecodeError` handling) into `src/snapvault/manifest.py`, and safe atomic restore helpers into `src/snapvault/restore.py`. All symbols remain re-exported in `src/snapvault/snapshot.py` for 100% backward compatibility, keeping every Python module strictly under 550 lines.
- **Rich Snapshot Diff & Chunk Reuse Stats (`models.py`, `snapshot.py`, `cli.py`, `web.py`, `web_utils.py`, `static/`)**: Extended `diff_snapshots()` with `DiffChunkStats` (`chunks_a`, `chunks_b`, `reused_chunks`, `unique_a_chunks`, `unique_b_chunks`, `total_unique_chunks`, byte breakdowns, `reuse_pct`), per-item `size_delta`, sorted `unchanged` list, and total byte deltas. Updated `snapvault diff` text/JSON output, standardized `GET /api/diff?from=<id>&to=<id>` (keeping `?a=&b=` as a backward-compatible alias with strict validation against traversal/duplicates/conflicts), and upgraded the Web Diff Viewer with a compact chunk reuse bar (`<progress>`, zero inline styles) and signed `Delta` column using pure DOM APIs (zero `innerHTML`).
- **Doctor Temp-File & Chunk Integrity Checks (`verify.py`)**: Extended `DoctorReport` with `temp_file_count` and `corrupt_chunk_count`; `run_doctor()` now detects leftover `.tmp*` staging files across repository directories and verifies chunk integrity on disk.
- **Stress & Edge-Case Suite (`tests/test_stress_and_edge_cases.py`)**: Added multi-threaded reader/writer locking stress tests, leftover `.tmp*` doctor tests, partially corrupt/non-UTF-8 manifest & altered chunk doctor tests, empirical Gear CDC vs fixed-128 KiB shift-deduplication proof, and full `diff` coverage (Python API, CLI text/JSON, HTTP 200/400/401/404).
- **CDC Benchmark Script (`scripts/benchmark_cdc.py`)**: Added stdlib-only benchmark measuring Gear CDC throughput, compression, and shift-deduplication across 8 MiB structured text and binary corpora, with real measurements recorded in `README.md`.
- **Single-File CLI Restore (`restore-file`)**: Added `snapvault restore-file --repo <path> <snapshot_id> <rel_path> --output <path>` (`--overwrite`, `--json`) reusing `iter_snapshot_file_chunks()` with end-to-end SHA-256 verification, strict path-traversal and symlink guards on both source path and destination/parent directories, and atomic `tempfile` + `fsync` + `chmod(0600)` + `os.replace` writes.
- **Release Workflow (`.github/workflows/release.yml`)**: Automated tag-triggered (`v*`) GitHub Releases with full-SHA pinned actions, least-privilege permissions (`contents: read` globally, `contents: write` on the `release` job only), tag/version validation, `ruff`/`ty`/`unittest` verification, wheel + sdist build, and `CHECKSUMS.sha256`.
- **Cross-Platform File Locking (`cas.py`)**: Added native Windows `msvcrt.locking` fallback alongside POSIX `fcntl.flock` + `O_NOFOLLOW`, plus reentrant shared-to-exclusive lock upgrades, enabling full native execution and typechecking on Linux and Windows.
- **CLI Polish (`cli.py`)**: Added `snapvault --version` flag and strict `0..65535` port range validation on `snapvault serve`.

### Security
- **Cookie Parsing Hardening (`web.py`)**: Narrowed session cookie parsing exception handling from `except Exception:` to `except (CookieError, ValueError):`.
- **Policy & Scope Documentation (`SECURITY.md`, `README.md`)**: Updated supported versions in `SECURITY.md` (`0.3.x` supported, `0.2.x` security fixes only, `0.1.x` unsupported) and documented explicitly that encryption at rest is out of scope to preserve the stdlib-only core.
- **Zlib Bomb Protection (`cas.py`)**: Bounded chunk decompression via `zlib.decompressobj()` capped strictly at `MAX_CHUNK_SIZE` (512 KiB) with compressed file size bounds and rejection of truncated or trailing-garbage streams.
- **DNS Rebinding & Host/Origin CSRF Hardening (`web.py`, `web_utils.py`)**: Strictly validate HTTP `Host` headers against the bound loopback socket address/port on all GET and POST requests, reject duplicate `Host` and `Content-Length` headers (`400 Bad Request`), derive allowed `Origin` values exclusively from the server's trusted loopback endpoints (never from client-supplied `Host`), reject `Transfer-Encoding` on JSON bodies, and add `Cross-Origin-Resource-Policy: same-origin` and `Permissions-Policy` headers.
- **Session & Brute-Force Hardening (`web.py`)**: Replaced full-set session clearing with bounded FIFO eviction + 12-hour TTL, added atomic slot-reservation login rate limiting (`429 Too Many Requests` + `Retry-After`, eliminating concurrent TOCTOU races), enforced strict boolean typing for `dry_run` on `POST /api/prune`, and validated `source`/`label` bounds and NUL bytes on `POST /api/backup`.
- **Canonical Paths, Manifest Invariants & Symlink Guards (`models.py`, `cas.py`, `snapshot.py`, `verify.py`)**: Reject non-canonical relative paths (`a//b`, `a/./b`, trailing `/`), enforce snapshot filename-to-ID binding, verify `file_count`, `total_bytes`, contiguous chunk offsets, and file/directory path conflicts during manifest parsing, guard against symlinked repository/chunk/manifest paths, acquire shared repository locks during `restore` and `diff`, reject directory overwrites and file-blocking-parent conflicts atomically before restore writes, and detect wrong shard directories or invalid chunk filenames in `verify` and `doctor`.

### Fixed
- **CI `gitleaks` Job & Actions Deprecations (`.github/workflows/ci.yml`)**: Replaced `gitleaks/gitleaks-action@v2` (which failed with `fatal: ambiguous argument '<root>^..HEAD'` on root-commit pushes and HTTP 403 on pull requests without `pull-requests: read`) with a SHA-256-verified official `gitleaks v8.30.1` CLI scan of full git history and working tree; pinned `actions/checkout@v7.0.1` and `actions/setup-python@v7.1.0` to eliminate Node.js 20 deprecation warnings.
- **GFS Timestamp Parsing (`retention.py`)**: Surface malformed `created_at` timestamps as `CorruptDataError` rather than raw `ValueError`.

## [0.2.0] - 2026-11-30

### Added
- **`.snapvaultignore` & `--exclude` Support**: Automatic ignore-rule loading from `.snapvaultignore` (with symlink guard, comments, trailing `/` directory rules, basename globs, and `**` path globs), repeatable `--exclude PATTERN` on `snapvault backup`, `exclude_patterns` validation on `POST /api/backup`, and an exclude field in the Web Dashboard.
- **One-Click Single-File Recovery**: `read_snapshot_file_bytes()` with per-chunk and full-file SHA-256 verification, authenticated `GET /api/snapshots/{id}/file?path=...` endpoint (`Content-Disposition: attachment` with sanitized ASCII filenames, `nosniff`, `no-store`), row **Download** buttons and live `X / Y files` counter in the File Explorer, plus keyboard shortcuts (`/`, `r`, `Esc`).
- **`snapvault doctor` Command**: `DoctorReport` and `run_doctor()` checking `0700`/`0600` permissions, symlinks, `config.json` `format_version`, SQLite `PRAGMA integrity_check`, snapshot count, and orphaned chunk count (`--json` supported).
- **OSS & CI Templates**: Multi-version Python `3.12`/`3.13` CI matrix with `ruff format --check`, wheel entry verification, `gitleaks` CI job, `dependabot.yml`, issue/PR templates, and `CHANGELOG.md`.

### Fixed
- **Wheel Build Duplicate Entry**: Removed redundant `[tool.hatch.build.targets.wheel.force-include]` from `pyproject.toml` so `snapvault/static/*` assets are packaged cleanly once per wheel.
- **PEP 639 Packaging Metadata**: Updated `pyproject.toml` to `hatchling>=1.27.0`, `license = "MIT"`, `license-files = ["LICENSE"]`, and `[project.urls]`.

## [0.1.0] - 2026-11-29

### Added
- Initial release of SnapVault zero-dependency local CAS backup engine.
- Bounded Gear CDC chunking, zlib compression, atomic writes, and SQLite metadata index.
- Immutable snapshot manifests, diffing, safe anti-traversal restore, anti-bitrot `verify`, GFS `prune`, CLI, and loopback Web Dashboard.

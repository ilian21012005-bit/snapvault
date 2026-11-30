# Changelog

All notable changes to SnapVault will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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

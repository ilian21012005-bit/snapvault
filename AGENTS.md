# AGENTS.md — SnapVault

## Scope & Target Architecture
Greenfield Python 3 local backup engine built around Content-Addressable Storage (CAS):
- **CAS & Snapshots**: Deduplicated chunk store addressed by SHA-256, immutable snapshot manifests, and GFS (Grandfather-Father-Son) retention pruning.
- **Integrity & Crash Safety**: Atomic writes (`tempfile` in target dir + `fsync` + `os.replace`) and end-to-end SHA-256 anti-bitrot verification on ingest, restore, and scrub.
- **Interfaces**: CLI, Bearer-authenticated HTTP JSON API (`hmac.compare_digest`), and self-contained inline Web dashboard (zero external CDN).

## Engineering Rules
- **Stdlib-first & Zero Daemons**: Prefer Python 3 standard library (`hashlib`, `sqlite3`, `http.server`, `argparse`, `pathlib`); never add third-party dependencies without explicit approval.
- **Vertical Slices**: Follow `Spec -> Thin Slice -> Unit/Edge Tests -> ./scripts/check.sh`. Never weaken or skip existing tests.
- **Path & Symlink Safety**: Reject path traversal (`..`), enforce explicit symlink policies during backup/restore, and never follow untrusted symlinks outside the restore target root.
- **Type & Lint Cleanliness**: New Python modules must include type annotations and pass `ruff check` and `ty check` cleanly.

## Verification (Single Gate)
Run from repository root after every slice:
```bash
./scripts/check.sh
```

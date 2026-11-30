# Contributing to SnapVault

Thank you for your interest in SnapVault!

## Core Engineering Guidelines

1. **Zero runtime dependencies**: SnapVault uses only the Python 3.12+ standard library (`hashlib`, `zlib`, `sqlite3`, `http.server`, `hmac`, `secrets`, `pathlib`). Do not add third-party runtime packages.
2. **Modularity**: Keep modules focused and under 400 lines with full type annotations.
3. **Safety first**: Preserve atomic file writes (`0600`), path-traversal validation, symlink containment, and strict CSP without `innerHTML`.
4. **Tests & Verification**: Every change must include tests and pass the repository check gate:

```bash
bash scripts/check.sh
```

## Development Workflow

```bash
# Run linter, typechecker, unit tests, and secret scan
bash scripts/check.sh

# Run CLI from source
PYTHONPATH=src python3 -m snapvault --help
```

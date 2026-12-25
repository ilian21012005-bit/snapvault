# Security Policy

## Supported Versions

| Version | Supported           |
| ------- | ------------------- |
| 0.3.x   | Yes                 |
| 0.2.x   | Security fixes only |
| 0.1.x   | No                  |

## Security Design Principles

SnapVault is designed as a zero-dependency, local-first backup engine with defensive defaults:

- **Loopback-only HTTP binding**: `snapvault serve` binds exclusively to loopback addresses (`127.0.0.1` / `::1`) and rejects non-loopback hosts.
- **Constant-time authentication**: Bearer tokens and Web UI sessions are verified with `hmac.compare_digest` and stored in `HttpOnly; SameSite=Strict` cookies.
- **Strict Content Security Policy**: `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'`, zero `innerHTML`, zero inline scripts/styles.
- **Anti-path-traversal & symlink safety**: Backup walks skip symlinks escaping the source root; restores validate every path component against `..`, absolute paths, and symlink escapes before writing atomically.
- **Restrictive permissions**: Repository files and chunks are written atomically (`tempfile` + `fsync` + `os.replace`) with `0600` file permissions and `0700` directory permissions.

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities. Report suspected vulnerabilities privately to the repository maintainers with steps to reproduce and affected versions. We aim to acknowledge reports within 72 hours.

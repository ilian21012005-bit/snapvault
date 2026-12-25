"""Validation and sanitization helpers for the SnapVault HTTP server."""

from __future__ import annotations

import ipaddress
from pathlib import PurePosixPath
from typing import Any

from snapvault.models import PathValidationError, validate_snapshot_id

_MAX_EXCLUDE_PATTERNS = 100
_MAX_PATTERN_LEN = 200
_DISALLOWED_FILENAME_CHARS = frozenset({'"', "'", "\\", "/", ";", "\r", "\n"})


def format_host_for_url(host: str) -> str:
    """Wrap bare IPv6 addresses in square brackets for valid HTTP URLs/Origins."""
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def is_loopback_host(host: str) -> bool:
    """Return True only if host is a loopback address or 'localhost'."""
    normalized = host.strip().lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def allowed_loopback_hosts(bound_host: str, port: int) -> frozenset[str]:
    """Build the strict set of allowed loopback Host header values for a bound socket."""
    formatted = format_host_for_url(bound_host.strip().lower())
    hosts = {f"{formatted}:{port}", f"localhost:{port}"}
    if formatted == "localhost":
        hosts.add(f"127.0.0.1:{port}")
        hosts.add(f"[::1]:{port}")
    return frozenset(hosts)


def parse_non_neg_int(value: Any, name: str) -> int:
    """Parse a non-negative integer field, rejecting booleans and negatives."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PathValidationError(f"{name} must be a non-negative integer")
    return value


def parse_bool(value: Any, name: str) -> bool:
    """Parse a strict boolean field, rejecting integers and strings."""
    if not isinstance(value, bool):
        raise PathValidationError(f"{name} must be a boolean")
    return value


def parse_exclude_patterns(raw: Any) -> list[str]:
    """Validate optional exclude_patterns list (<=100 trimmed strings, <=200 chars)."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise PathValidationError("'exclude_patterns' must be a list of strings")
    if len(raw) > _MAX_EXCLUDE_PATTERNS:
        raise PathValidationError(
            f"'exclude_patterns' exceeds maximum of {_MAX_EXCLUDE_PATTERNS} items"
        )

    patterns: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise PathValidationError("Each item in 'exclude_patterns' must be a string")
        trimmed = item.strip()
        if not trimmed:
            raise PathValidationError("Exclude patterns must not be empty")
        if "\x00" in trimmed:
            raise PathValidationError("Exclude patterns must not contain NUL bytes")
        if len(trimmed) > _MAX_PATTERN_LEN:
            raise PathValidationError(
                f"Exclude pattern exceeds maximum of {_MAX_PATTERN_LEN} characters"
            )
        patterns.append(trimmed)
    return patterns


def sanitize_download_filename(rel_path: str) -> str:
    """Return a safe ASCII basename for Content-Disposition attachment headers."""
    base = PurePosixPath(rel_path).name
    cleaned = "".join(
        ch for ch in base if 0x20 <= ord(ch) < 0x7F and ch not in _DISALLOWED_FILENAME_CHARS
    ).strip()
    if not cleaned or cleaned in (".", ".."):
        return "download.bin"
    return cleaned


def _single_query_param(query: dict[str, list[str]], key: str) -> str:
    values = query.get(key) or []
    if len(values) > 1:
        raise PathValidationError(f"Duplicate query parameter '{key}'")
    return values[0] if values else ""


def parse_diff_query(query: dict[str, list[str]]) -> tuple[str, str]:
    """Extract and strictly validate snapshot IDs from ?from=&to= (or legacy ?a=&b=)."""
    id_from = _single_query_param(query, "from")
    id_to = _single_query_param(query, "to")
    id_a = _single_query_param(query, "a")
    id_b = _single_query_param(query, "b")

    if id_from and id_a and id_from != id_a:
        raise PathValidationError("Conflicting 'from' and 'a' query parameters")
    if id_to and id_b and id_to != id_b:
        raise PathValidationError("Conflicting 'to' and 'b' query parameters")

    resolved_a = id_from or id_a
    resolved_b = id_to or id_b
    if not resolved_a or not resolved_b:
        raise PathValidationError("Query parameters 'from' and 'to' are required")
    return validate_snapshot_id(resolved_a), validate_snapshot_id(resolved_b)

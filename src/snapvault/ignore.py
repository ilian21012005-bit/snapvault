"""Ignore-pattern loading (.snapvaultignore + --exclude) and path matching."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Any

from snapvault.models import PathValidationError, RepositoryError

_MAX_IGNORE_FILE_BYTES = 1024 * 1024
_MAX_WILDCARD_GROUPS = 12


@dataclass(frozen=True, slots=True)
class _IgnoreRule:
    negated: bool
    dir_only: bool
    anchored: bool
    has_slash: bool
    core: str


def _collapse_glob(pattern: str) -> str:
    """Collapse redundant consecutive '*' / '**' segments to guard against ReDoS."""
    collapsed = re.sub(r"\*{3,}", "**", pattern)
    collapsed = re.sub(r"(?:\*\*/)+", "**/", collapsed)
    return re.sub(r"\*\*(?:/\*\*)+", "**", collapsed)


def _parse_char_class(pattern: str, idx: int) -> tuple[re.Pattern[str] | None, str, int]:
    """Parse a '[...]' character class safely, falling back to literal '[' on invalid syntax."""
    end = pattern.find("]", idx + 1)
    if end == -1 or end == idx + 1:
        return None, re.escape("["), idx + 1

    body = pattern[idx + 1 : end]
    if body in ("!", "^"):
        return None, re.escape("["), idx + 1

    inner = f"^{body[1:]}" if body.startswith("!") else body
    inner = inner.replace("\\", "\\\\").replace("[", r"\[")
    class_expr = f"[{inner}]"
    try:
        compiled = re.compile(f"(?!/){class_expr}")
    except re.error:
        return None, re.escape("["), idx + 1
    return compiled, class_expr, end + 1


@lru_cache(maxsize=512)
def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Convert a POSIX glob pattern supporting '*', '?', '[...]', and '**' into a regex."""
    normalized = _collapse_glob(pattern)
    if len(re.findall(r"\*+", normalized)) > _MAX_WILDCARD_GROUPS:
        raise PathValidationError(f"Ignore pattern exceeds maximum wildcard count: {pattern!r}")

    out: list[str] = ["^"]
    idx = 0
    length = len(normalized)
    while idx < length:
        if normalized[idx : idx + 3] == "**/":
            out.append("(?:.+/)?")
            idx += 3
        elif normalized[idx : idx + 2] == "**":
            out.append(".*")
            idx += 2
        elif normalized[idx] == "*":
            out.append("[^/]*")
            idx += 1
        elif normalized[idx] == "?":
            out.append("[^/]")
            idx += 1
        elif normalized[idx] == "[":
            _, class_expr, next_idx = _parse_char_class(normalized, idx)
            out.append(class_expr)
            idx = next_idx
        else:
            out.append(re.escape(normalized[idx]))
            idx += 1
    out.append("$")
    try:
        return re.compile("".join(out))
    except re.error:
        return re.compile(f"^{re.escape(pattern)}$")


@lru_cache(maxsize=512)
def _tokenize_glob(pattern: str) -> tuple[tuple[str, Any], ...]:
    """Compile a glob pattern into linear-time NFA tokens."""
    normalized = _collapse_glob(pattern)
    tokens: list[tuple[str, Any]] = []
    idx = 0
    length = len(normalized)
    while idx < length:
        if normalized[idx : idx + 3] == "**/":
            tokens.append(("STARSTAR_SLASH", None))
            idx += 3
        elif normalized[idx : idx + 2] == "**":
            tokens.append(("STARSTAR", None))
            idx += 2
        elif normalized[idx] == "*":
            tokens.append(("STAR", None))
            idx += 1
        elif normalized[idx] == "?":
            tokens.append(("QMARK", None))
            idx += 1
        elif normalized[idx] == "[":
            compiled, _, next_idx = _parse_char_class(normalized, idx)
            if compiled is None:
                tokens.append(("LIT", "["))
            else:
                tokens.append(("CLASS", compiled))
            idx = next_idx
        else:
            tokens.append(("LIT", normalized[idx]))
            idx += 1
    return tuple(tokens)


def _match_glob(pattern: str, text: str) -> bool:
    """Match pattern against text in O(len(pattern) * len(text)) time using a bitset NFA."""
    tokens = _tokenize_glob(pattern)
    n = len(text)
    full_mask = (1 << (n + 1)) - 1
    non_slash_mask = 0
    slash_mask = 0
    for pos, ch in enumerate(text, start=1):
        bit = 1 << pos
        if ch == "/":
            slash_mask |= bit
        else:
            non_slash_mask |= bit

    dp = 1  # bit 0 = empty prefix matched
    for kind, arg in tokens:
        if dp == 0:
            return False
        if kind == "LIT":
            char_mask = 0
            for pos, ch in enumerate(text, start=1):
                if ch == arg:
                    char_mask |= 1 << pos
            dp = (dp << 1) & char_mask
        elif kind == "QMARK":
            dp = (dp << 1) & non_slash_mask
        elif kind == "CLASS":
            class_mask = 0
            for pos, ch in enumerate(text, start=1):
                if ch != "/" and arg.fullmatch(ch) is not None:
                    class_mask |= 1 << pos
            dp = (dp << 1) & class_mask
        elif kind == "STAR":
            cur = dp
            while cur:
                nxt = (cur << 1) & non_slash_mask & ~dp
                dp |= nxt
                cur = nxt
        elif kind == "STARSTAR":
            lsb = dp & -dp
            dp = full_mask & ~(lsb - 1)
        elif kind == "STARSTAR_SLASH":
            lsb = dp & -dp
            after_one = full_mask & ~((lsb << 1) - 1)
            dp |= after_one & slash_mask

    return bool(dp & (1 << n))


@lru_cache(maxsize=512)
def _parse_rule(raw_pat: str) -> _IgnoreRule | None:
    pat = raw_pat.strip()
    if not pat or pat.startswith("#"):
        return None
    negated = False
    if pat.startswith("!"):
        negated = True
        pat = pat[1:].strip()
    if not pat:
        return None
    dir_only = pat.endswith("/")
    core = pat.rstrip("/")
    anchored = core.startswith("/")
    core = core.lstrip("/")
    if not core:
        return None
    return _IgnoreRule(
        negated=negated,
        dir_only=dir_only,
        anchored=anchored,
        has_slash="/" in core,
        core=core,
    )


def _rule_matches(
    rule: _IgnoreRule,
    rel: str,
    is_dir: bool,
    parts: tuple[str, ...],
    dir_prefixes: tuple[str, ...],
) -> bool:
    if not rule.anchored and not rule.has_slash:
        candidates = parts if (not rule.dir_only or is_dir) else parts[:-1]
        return any(_match_glob(rule.core, part) for part in candidates)

    if rule.dir_only:
        candidates = (*dir_prefixes, rel) if is_dir else dir_prefixes
    else:
        candidates = (*dir_prefixes, rel)
    return any(_match_glob(rule.core, cand) for cand in candidates)


def load_ignore_patterns(
    source_root: Path,
    extra_patterns: Sequence[str] = (),
) -> list[str]:
    """Load ignore patterns from optional non-symlink .snapvaultignore and extra patterns."""
    patterns: list[str] = []
    ignore_file = source_root / ".snapvaultignore"
    if not ignore_file.is_symlink() and ignore_file.is_file():
        try:
            if ignore_file.stat().st_size > _MAX_IGNORE_FILE_BYTES:
                raise RepositoryError(
                    f".snapvaultignore exceeds maximum size of {_MAX_IGNORE_FILE_BYTES} bytes"
                )
            content = ignore_file.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            raise RepositoryError(f"Failed to read .snapvaultignore: {exc}") from exc
        for line in content.splitlines():
            if "\x00" in line:
                raise PathValidationError("Ignore pattern must not contain NUL bytes")
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                patterns.append(stripped)

    for raw in extra_patterns:
        if "\x00" in raw:
            raise PathValidationError("Ignore pattern must not contain NUL bytes")
        stripped = raw.strip()
        if stripped:
            patterns.append(stripped)

    return patterns


def is_ignored(rel_posix: str, is_dir: bool, patterns: Sequence[str]) -> bool:
    """Return True if rel_posix matches ordered ignore rules (supporting '!' negation)."""
    rel = rel_posix.strip("/")
    if not rel or not patterns:
        return False

    parts = PurePosixPath(rel).parts
    dir_prefixes = tuple("/".join(parts[:idx]) for idx in range(1, len(parts)))

    ignored = False
    for raw_pat in patterns:
        rule = _parse_rule(raw_pat)
        if rule is None:
            continue
        if _rule_matches(rule, rel, is_dir, parts, dir_prefixes):
            ignored = not rule.negated
    return ignored


def _negation_can_match_descendant(rule: _IgnoreRule, dir_parts: tuple[str, ...]) -> bool:
    """Return True if a negation rule could match a file or subdir under dir_parts."""
    if not rule.anchored and not rule.has_slash:
        return True
    pat_parts = PurePosixPath(_collapse_glob(rule.core)).parts
    for idx, pat_seg in enumerate(pat_parts):
        if "**" in pat_seg:
            return True
        if idx >= len(dir_parts):
            return True
        if not _match_glob(pat_seg, dir_parts[idx]):
            return False
    return False


def should_prune_dir(rel_dir: str, patterns: Sequence[str]) -> bool:
    """Return True if directory rel_dir is ignored and no later '!' rule can un-ignore children."""
    rel = rel_dir.strip("/")
    if not rel or not patterns:
        return False

    parts = PurePosixPath(rel).parts
    dir_prefixes = tuple("/".join(parts[:idx]) for idx in range(1, len(parts)))

    ignored = False
    last_ignore_idx = -1
    parsed_rules: list[_IgnoreRule] = []
    for raw_pat in patterns:
        rule = _parse_rule(raw_pat)
        if rule is None:
            continue
        idx = len(parsed_rules)
        parsed_rules.append(rule)
        if _rule_matches(rule, rel, True, parts, dir_prefixes):
            ignored = not rule.negated
            if ignored:
                last_ignore_idx = idx

    if not ignored:
        return False

    for later_rule in parsed_rules[last_ignore_idx + 1 :]:
        if later_rule.negated and _negation_can_match_descendant(later_rule, parts):
            return False
    return True

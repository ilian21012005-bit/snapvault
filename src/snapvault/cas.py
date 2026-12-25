"""Content-Addressable Storage (CAS) engine with bounded Gear CDC and zlib compression."""

from __future__ import annotations

import errno
import hashlib
import os
import sqlite3
import sys
import threading
import time
import zlib
from collections.abc import Generator, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import IO

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

from snapvault.models import (
    ChunkRef,
    CorruptDataError,
    RepositoryError,
    RepoStats,
    atomic_write_bytes,
    atomic_write_json,
    ensure_dir,
    utc_now_iso,
    validate_sha256_hex,
)

FORMAT_VERSION = 1
MIN_CHUNK_SIZE = 64 * 1024
AVG_CHUNK_SIZE = 128 * 1024
MAX_CHUNK_SIZE = 512 * 1024
_GEAR_WINDOW = 64
_GEAR_MASK = AVG_CHUNK_SIZE - 1
_ZLIB_LEVEL = 6
_READ_BUFFER_SIZE = 4 * MAX_CHUNK_SIZE
_MAX_COMPRESSED_CHUNK_BYTES = MAX_CHUNK_SIZE + 64 * 1024
_WIN_LOCK_TIMEOUT_SECONDS = 15.0
_WIN_LOCK_POLL_INTERVAL = 0.02


def _acquire_os_lock(fd: int, *, exclusive: bool) -> None:
    if sys.platform == "win32":
        deadline = time.monotonic() + _WIN_LOCK_TIMEOUT_SECONDS
        while True:
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                    raise RepositoryError(f"Failed to acquire repository lock: {exc}") from exc
                if time.monotonic() >= deadline:
                    raise RepositoryError("Timed out acquiring repository lock") from exc
                time.sleep(_WIN_LOCK_POLL_INTERVAL)
    else:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)


def _release_os_lock(fd: int) -> None:
    if sys.platform == "win32":
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)


def _build_gear_table() -> tuple[int, ...]:
    """Build a deterministic 256-entry 64-bit Gear hash lookup table."""
    entries: list[int] = []
    for idx in range(256):
        digest = hashlib.sha256(f"snapvault-gear-v1:{idx}".encode("ascii")).digest()
        entries.append(int.from_bytes(digest[:8], "big"))
    return tuple(entries)


_GEAR_TABLE = _build_gear_table()


def find_chunk_boundary(data: memoryview) -> int:
    """Return the bounded content-defined cut offset in [MIN_CHUNK_SIZE, MAX_CHUNK_SIZE]."""
    length = len(data)
    if length <= MIN_CHUNK_SIZE:
        return length

    limit = min(length, MAX_CHUNK_SIZE)
    warmup_start = MIN_CHUNK_SIZE - _GEAR_WINDOW
    gear_hash = 0
    table = _GEAR_TABLE

    for idx in range(warmup_start, MIN_CHUNK_SIZE):
        gear_hash = ((gear_hash << 1) + table[data[idx]]) & 0xFFFFFFFFFFFFFFFF

    for idx in range(MIN_CHUNK_SIZE, limit):
        if (gear_hash & _GEAR_MASK) == 0:
            return idx
        gear_hash = ((gear_hash << 1) + table[data[idx]]) & 0xFFFFFFFFFFFFFFFF

    return limit


def iter_chunks_from_stream(stream: IO[bytes]) -> Iterator[bytes]:
    """Yield content-defined chunks (64 KiB - 512 KiB) from a binary stream."""
    buffer = bytearray()
    eof = False

    while True:
        while not eof and len(buffer) < MAX_CHUNK_SIZE:
            chunk = stream.read(_READ_BUFFER_SIZE)
            if not chunk:
                eof = True
            else:
                buffer.extend(chunk)

        if not buffer:
            return

        if eof and len(buffer) <= MIN_CHUNK_SIZE:
            yield bytes(buffer)
            buffer.clear()
            return

        cut = find_chunk_boundary(memoryview(buffer))
        if not eof and cut == len(buffer) and len(buffer) < MAX_CHUNK_SIZE:
            continue

        yield bytes(buffer[:cut])
        del buffer[:cut]


class CasRepository:
    """SQLite-indexed Content-Addressable Storage repository."""

    def __init__(self, root: Path) -> None:
        self.raw_root = Path(root)
        self.root = self.raw_root.resolve()
        self.chunks_dir = self.root / "chunks"
        self.snapshots_dir = self.root / "snapshots"
        self.config_path = self.root / "config.json"
        self.db_path = self.root / "index.db"
        self.lock_path = self.root / ".snapvault.lock"
        self._thread_lock = threading.RLock()
        self._flock_depth = 0
        self._flock_fd: int | None = None
        self._flock_exclusive = False

    @contextmanager
    def lock(self, *, exclusive: bool = True) -> Generator[None]:
        """Acquire a reentrant thread + OS advisory file lock on the repository."""
        with self._thread_lock:
            if self._flock_depth == 0:
                if self.lock_path.is_symlink():
                    raise RepositoryError(f"Lock file must not be a symlink: {self.lock_path}")
                open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(self.lock_path, open_flags, 0o600)
                try:
                    _acquire_os_lock(fd, exclusive=exclusive)
                except BaseException:
                    os.close(fd)
                    raise
                self._flock_fd = fd
                self._flock_exclusive = exclusive
            elif exclusive and not self._flock_exclusive and self._flock_fd is not None:
                if sys.platform != "win32":
                    _acquire_os_lock(self._flock_fd, exclusive=True)
                self._flock_exclusive = True
            self._flock_depth += 1
            try:
                yield
            finally:
                self._flock_depth -= 1
                if self._flock_depth == 0 and self._flock_fd is not None:
                    fd_to_close = self._flock_fd
                    self._flock_fd = None
                    self._flock_exclusive = False
                    try:
                        _release_os_lock(fd_to_close)
                    finally:
                        os.close(fd_to_close)

    @classmethod
    def init(cls, path: Path, exist_ok: bool = False) -> CasRepository:
        """Initialize a new SnapVault CAS repository with 0700/0600 permissions."""
        repo = cls(path)
        if repo.raw_root.is_symlink():
            raise RepositoryError(f"Repository root must not be a symlink: {repo.raw_root}")
        if repo.config_path.exists():
            if not exist_ok:
                raise RepositoryError(f"Repository already initialized at {repo.root}")
            return cls.open(repo.root)

        ensure_dir(repo.root, mode=0o700)
        ensure_dir(repo.chunks_dir, mode=0o700)
        ensure_dir(repo.snapshots_dir, mode=0o700)

        config = {
            "format_version": FORMAT_VERSION,
            "created_at": utc_now_iso(),
            "chunking": {
                "algorithm": "gear-cdc",
                "min_bytes": MIN_CHUNK_SIZE,
                "avg_bytes": AVG_CHUNK_SIZE,
                "max_bytes": MAX_CHUNK_SIZE,
            },
            "compression": "zlib",
        }
        atomic_write_json(repo.config_path, config, mode=0o600)
        repo._init_db()
        return repo

    @classmethod
    def open(cls, path: Path) -> CasRepository:
        """Open an existing SnapVault CAS repository and validate structure."""
        repo = cls(path)
        if (
            repo.raw_root.is_symlink()
            or repo.config_path.is_symlink()
            or repo.db_path.is_symlink()
            or repo.chunks_dir.is_symlink()
            or repo.snapshots_dir.is_symlink()
        ):
            raise RepositoryError(f"Refusing to open symlinked repository path: {repo.raw_root}")
        if not repo.config_path.is_file() or not repo.db_path.is_file():
            raise RepositoryError(f"Not a valid SnapVault repository: {repo.root}")
        return repo

    @contextmanager
    def _connect(self) -> Generator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS chunks (
                    sha256 TEXT PRIMARY KEY,
                    raw_size INTEGER NOT NULL,
                    stored_size INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS snapshots (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    label TEXT,
                    file_count INTEGER NOT NULL,
                    total_bytes INTEGER NOT NULL,
                    root_checksum TEXT NOT NULL
                );
                """
            )
        if self.db_path.exists() and os.name == "posix":
            os.chmod(self.db_path, 0o600)

    def chunk_path(self, sha256: str) -> Path:
        """Return the on-disk path for a chunk digest."""
        digest = validate_sha256_hex(sha256)
        return self.chunks_dir / digest[:2] / f"{digest}.zlib"

    def put_chunk(self, data: bytes) -> tuple[str, int, bool]:
        """Store a chunk if absent and return (sha256, stored_size, was_new)."""
        if len(data) > MAX_CHUNK_SIZE:
            raise RepositoryError(
                f"Chunk size {len(data)} exceeds MAX_CHUNK_SIZE ({MAX_CHUNK_SIZE})"
            )
        digest = hashlib.sha256(data).hexdigest()
        dest = self.chunk_path(digest)
        now = utc_now_iso()

        if dest.is_symlink() or dest.parent.is_symlink():
            raise CorruptDataError(f"Refusing to write chunk through symlink: {dest}")

        if dest.is_file():
            stored_size = dest.stat().st_size
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO chunks (sha256, raw_size, stored_size, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (digest, len(data), stored_size, now),
                )
            return digest, stored_size, False

        ensure_dir(dest.parent, mode=0o700)
        compressed = zlib.compress(data, level=_ZLIB_LEVEL)
        atomic_write_bytes(dest, compressed, mode=0o600)
        stored_size = len(compressed)

        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO chunks (sha256, raw_size, stored_size, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (digest, len(data), stored_size, now),
            )
        return digest, stored_size, True

    def ingest_file(self, file_path: Path) -> tuple[str, int, tuple[ChunkRef, ...]]:
        """Stream, chunk, deduplicate, and hash a file; return (sha256, size, chunks)."""
        file_hash = hashlib.sha256()
        chunks: list[ChunkRef] = []
        offset = 0

        with file_path.open("rb") as handle:
            for raw_chunk in iter_chunks_from_stream(handle):
                file_hash.update(raw_chunk)
                chunk_sha, _, _ = self.put_chunk(raw_chunk)
                length = len(raw_chunk)
                chunks.append(ChunkRef(sha256=chunk_sha, offset=offset, length=length))
                offset += length

        return file_hash.hexdigest(), offset, tuple(chunks)

    def read_chunk(self, sha256: str) -> bytes:
        """Read, bounded-decompress, and SHA-256 verify a chunk from disk."""
        digest = validate_sha256_hex(sha256)
        path = self.chunk_path(digest)
        if path.is_symlink() or path.parent.is_symlink():
            raise CorruptDataError(f"Refusing to read symlinked chunk {digest}")
        if not path.is_file():
            raise CorruptDataError(f"Missing chunk {digest}")

        try:
            st = path.stat()
            if st.st_size > _MAX_COMPRESSED_CHUNK_BYTES:
                raise CorruptDataError(
                    f"Compressed chunk {digest} exceeds maximum size ({st.st_size}B)"
                )
            compressed = path.read_bytes()
        except OSError as exc:
            raise CorruptDataError(f"Failed to read chunk {digest}: {exc}") from exc
        try:
            decompressor = zlib.decompressobj()
            raw = decompressor.decompress(compressed, MAX_CHUNK_SIZE + 1)
            if decompressor.unconsumed_tail or len(raw) > MAX_CHUNK_SIZE:
                raise CorruptDataError(
                    f"Chunk {digest} decompressed size exceeds MAX_CHUNK_SIZE ({MAX_CHUNK_SIZE}B)"
                )
            tail = decompressor.flush(MAX_CHUNK_SIZE - len(raw) + 1)
            raw += tail
            if len(raw) > MAX_CHUNK_SIZE:
                raise CorruptDataError(
                    f"Chunk {digest} decompressed size exceeds MAX_CHUNK_SIZE ({MAX_CHUNK_SIZE}B)"
                )
            if not decompressor.eof or decompressor.unused_data:
                raise CorruptDataError(
                    f"Truncated or trailing-garbage zlib stream in chunk {digest}"
                )
        except zlib.error as exc:
            raise CorruptDataError(f"Corrupt zlib stream in chunk {digest}: {exc}") from exc

        actual = hashlib.sha256(raw).hexdigest()
        if actual != digest:
            raise CorruptDataError(f"Chunk bitrot detected for {digest}: got {actual}")
        return raw

    def record_snapshot(
        self,
        snapshot_id: str,
        created_at: str,
        source: str,
        label: str | None,
        file_count: int,
        total_bytes: int,
        root_checksum: str,
    ) -> None:
        """Insert or update snapshot metadata in SQLite."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO snapshots
                    (id, created_at, source, label, file_count, total_bytes, root_checksum)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (snapshot_id, created_at, source, label, file_count, total_bytes, root_checksum),
            )

    def remove_snapshot_records(self, snapshot_ids: Iterable[str]) -> None:
        """Delete snapshot metadata rows from SQLite."""
        ids = list(snapshot_ids)
        if not ids:
            return
        with self._connect() as conn:
            conn.executemany("DELETE FROM snapshots WHERE id = ?", [(sid,) for sid in ids])

    def all_chunk_records(self) -> list[tuple[str, int, int]]:
        """Return [(sha256, raw_size, stored_size), ...] from the chunk index."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT sha256, raw_size, stored_size FROM chunks ORDER BY sha256"
            ).fetchall()
        return [(str(r["sha256"]), int(r["raw_size"]), int(r["stored_size"])) for r in rows]

    def sqlite_integrity_check(self) -> list[str]:
        """Run SQLite PRAGMA integrity_check and return result rows."""
        with self._connect() as conn:
            rows = conn.execute("PRAGMA integrity_check").fetchall()
        return [str(row[0]) for row in rows]

    def delete_chunks(self, digests: Iterable[str]) -> tuple[int, int]:
        """Remove unreferenced chunks from disk and index; return (count, bytes_reclaimed)."""
        removed = 0
        reclaimed = 0
        to_delete: list[str] = []

        for sha in digests:
            digest = validate_sha256_hex(sha)
            path = self.chunk_path(digest)
            if path.is_symlink():
                raise CorruptDataError(f"Refusing to delete symlinked chunk: {path}")
            if path.is_file():
                reclaimed += path.stat().st_size
                path.unlink()
            removed += 1
            to_delete.append(digest)

        if to_delete:
            with self._connect() as conn:
                conn.executemany("DELETE FROM chunks WHERE sha256 = ?", [(d,) for d in to_delete])

        return removed, reclaimed

    def get_stats(self) -> RepoStats:
        """Compute deduplication and storage statistics across snapshots and chunks."""
        with self._connect() as conn:
            snap_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt, COALESCE(SUM(total_bytes), 0) AS logical
                FROM snapshots
                """
            ).fetchone()
            chunk_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS cnt,
                    COALESCE(SUM(raw_size), 0) AS raw_total,
                    COALESCE(SUM(stored_size), 0) AS stored_total
                FROM chunks
                """
            ).fetchone()

        snapshot_count = int(snap_row["cnt"])
        logical_bytes = int(snap_row["logical"])
        chunk_count = int(chunk_row["cnt"])
        unique_raw_bytes = int(chunk_row["raw_total"])
        stored_bytes = int(chunk_row["stored_total"])

        dedup_ratio = round(logical_bytes / stored_bytes, 2) if stored_bytes > 0 else 1.0
        savings = (
            round(max(0.0, (1.0 - (stored_bytes / logical_bytes)) * 100.0), 1)
            if logical_bytes > 0
            else 0.0
        )

        return RepoStats(
            snapshot_count=snapshot_count,
            chunk_count=chunk_count,
            logical_bytes=logical_bytes,
            unique_raw_bytes=unique_raw_bytes,
            stored_bytes=stored_bytes,
            dedup_ratio=dedup_ratio,
            space_savings_pct=savings,
        )

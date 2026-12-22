"""Shared bounded I/O helpers for pure-stdlib archive readers."""

from __future__ import annotations

import io
from typing import BinaryIO

from ..exceptions import CorruptedArchiveError


class LimitedReader(io.RawIOBase):
    """Read-only stream view capped at exactly `limit` bytes from `raw`."""

    def __init__(self, raw: BinaryIO, limit: int) -> None:
        if limit < 0:
            raise CorruptedArchiveError(f"Negative member size in archive: {limit}")
        self._raw = raw
        self._remaining = limit

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if self._remaining <= 0:
            return b""
        if size is None or size < 0 or size > self._remaining:
            to_read = self._remaining
        else:
            to_read = size
        chunk = self._raw.read(to_read)
        self._remaining -= len(chunk)
        return chunk

    def readinto(self, b: object) -> int:
        view = memoryview(b).cast("B")  # type: ignore[arg-type]
        data = self.read(len(view))
        n = len(data)
        view[:n] = data
        return n

    def drain(self, chunk_size: int = 262_144) -> None:
        """Discard any unread bytes remaining in this bounded slice."""
        while self._remaining > 0:
            chunk = self._raw.read(min(self._remaining, chunk_size))
            if not chunk:
                raise CorruptedArchiveError("Unexpected end of archive stream")
            self._remaining -= len(chunk)


def read_exact(stream: BinaryIO, n: int) -> bytes:
    """Read exactly `n` bytes from `stream`, raising CorruptedArchiveError if short."""
    if n < 0:
        raise CorruptedArchiveError(f"Invalid negative read length: {n}")
    if n == 0:
        return b""
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            raise CorruptedArchiveError("Unexpected end of archive stream")
        buf.extend(chunk)
    return bytes(buf)


def skip_bytes(stream: BinaryIO, n: int, chunk_size: int = 262_144) -> None:
    """Skip exactly `n` bytes in `stream`, raising CorruptedArchiveError if short."""
    if n < 0:
        raise CorruptedArchiveError(f"Invalid negative skip length: {n}")
    if n == 0:
        return
    if (
        isinstance(stream, (io.FileIO, io.BufferedReader, io.BytesIO))
        and stream.seekable()
    ):
        try:
            cur = stream.tell()
            end = stream.seek(0, io.SEEK_END)
            if cur + n > end:
                raise CorruptedArchiveError("Unexpected end of archive stream")
            stream.seek(cur + n, io.SEEK_SET)
            return
        except (io.UnsupportedOperation, OSError):
            pass
    remaining = n
    while remaining > 0:
        chunk = stream.read(min(remaining, chunk_size))
        if not chunk:
            raise CorruptedArchiveError("Unexpected end of archive stream")
        remaining -= len(chunk)

"""Pure-stdlib RPM package extractor (Lead + Signature + Header + CPIO payload)."""

from __future__ import annotations

import bz2
import gzip
import importlib
import io
import lzma
import struct
import zlib
from pathlib import Path
from typing import BinaryIO, Optional, cast

from ..exceptions import (
    ArchiveExtractionError,
    CorruptedArchiveError,
    UnsupportedFormatError,
)
from ..safety import ExtractionSession
from ._io import read_exact, skip_bytes
from .cpio import extract_cpio_stream
from .stdlib import has_stdlib_zstd

_RPM_LEAD_MAGIC = b"\xed\xab\xee\xdb"
_RPM_HEADER_MAGIC = b"\x8e\xad\xe8\x01\x00\x00\x00\x00"
_RPM_LEAD_SIZE = 96
_MAX_INDEX_COUNT = 65_536
_MAX_HEADER_DATA = 64 * (1 << 20)


class _PrefixReader(io.RawIOBase):
    def __init__(self, prefix: bytes, raw: BinaryIO) -> None:
        self._prefix = prefix
        self._pos = 0
        self._raw = raw

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if self._pos < len(self._prefix):
            if size is None or size < 0:
                end = len(self._prefix)
                chunk = self._prefix[self._pos : end]
                self._pos = end
                return chunk + self._raw.read()
            end = min(self._pos + size, len(self._prefix))
            chunk = self._prefix[self._pos : end]
            self._pos = end
            if len(chunk) < size:
                return chunk + self._raw.read(size - len(chunk))
            return chunk
        return self._raw.read(size)

    def readinto(self, b: object) -> int:
        view = memoryview(b).cast("B")  # type: ignore[arg-type]
        data = self.read(len(view))
        n = len(data)
        view[:n] = data
        return n


def _skip_rpm_header(fh: BinaryIO, align_8: bool) -> None:
    magic = read_exact(fh, 8)
    if magic != _RPM_HEADER_MAGIC:
        raise CorruptedArchiveError("Invalid RPM header magic")
    nindex, hsize = struct.unpack(">II", read_exact(fh, 8))
    if nindex > _MAX_INDEX_COUNT or hsize > _MAX_HEADER_DATA:
        raise CorruptedArchiveError("RPM header dimensions exceed safety bounds")
    skip_bytes(fh, nindex * 16 + hsize)
    if align_8:
        pad = (8 - (hsize % 8)) % 8
        skip_bytes(fh, pad)


def extract_rpm(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract an RPM package's compressed CPIO payload."""
    del password
    try:
        with open(archive_path, "rb") as fh:
            lead = read_exact(fh, _RPM_LEAD_SIZE)
            if lead[:4] != _RPM_LEAD_MAGIC:
                raise CorruptedArchiveError(f"Invalid RPM lead magic: {archive_path}")
            major = lead[4]
            if major < 3:
                raise UnsupportedFormatError(f"Unsupported RPM format version: {major}")

            _skip_rpm_header(fh, align_8=True)
            _skip_rpm_header(fh, align_8=False)

            peek = fh.read(6)
            if not peek:
                raise CorruptedArchiveError(f"Empty RPM payload: {archive_path}")

            if fh.seekable():
                fh.seek(-len(peek), io.SEEK_CUR)
                combined: BinaryIO = fh
            else:
                combined = cast(BinaryIO, _PrefixReader(peek, fh))
            decompressed: Optional[BinaryIO] = None
            try:
                if peek.startswith(b"\x1f\x8b"):
                    decompressed = cast(
                        BinaryIO, gzip.GzipFile(fileobj=combined, mode="rb")
                    )
                elif len(peek) >= 4 and peek[:3] == b"BZh" and 49 <= peek[3] <= 57:
                    decompressed = cast(BinaryIO, bz2.BZ2File(combined, mode="rb"))
                elif peek.startswith((b"\xfd7zXZ\x00", b"\x5d\x00\x00")):
                    decompressed = cast(BinaryIO, lzma.LZMAFile(combined, mode="rb"))
                elif peek.startswith(b"\x28\xb5\x2f\xfd"):
                    if not has_stdlib_zstd():
                        fh.close()
                        from .external import extract_external

                        extract_external(archive_path, session, None, ".rpm")
                        return
                    zstd_mod = importlib.import_module("compression.zstd")
                    decompressed = cast(
                        BinaryIO, zstd_mod.ZstdFile(combined, mode="rb")
                    )
                elif peek.startswith((b"070701", b"070702", b"070707")):
                    decompressed = combined
                else:
                    raise UnsupportedFormatError(
                        f"Unsupported RPM payload compression in {archive_path}"
                    )

                extract_cpio_stream(decompressed, session)
            finally:
                if decompressed is not None and decompressed is not combined:
                    try:
                        decompressed.close()
                    except OSError:
                        pass
    except (EOFError, zlib.error, lzma.LZMAError, struct.error, OSError) as exc:
        if isinstance(exc, ArchiveExtractionError):
            raise
        raise CorruptedArchiveError(f"Corrupted RPM archive: {archive_path}") from exc

"""Pure-Python streaming UNIX compress (.Z / .tar.Z) LZW decoder and encoder."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path
from typing import BinaryIO, Optional

from ..exceptions import CorruptedArchiveError
from ..safety import MULTI_COPY_BUFSIZE, ExtractionSession
from .stdlib import _derive_single_output_name, extract_tar_fileobj

_LZW_MAGIC = b"\x1f\x9d"
_CLEAR_CODE = 256
_MAX_BITS_LIMIT = 16
_MIN_BITS_LIMIT = 9


class LzwReader(io.RawIOBase):
    """Streaming decoder for UNIX `compress` LZW (.Z) bitstreams."""

    def __init__(self, raw: BinaryIO) -> None:
        header = raw.read(3)
        if len(header) < 3 or header[:2] != _LZW_MAGIC:
            raise CorruptedArchiveError("Invalid UNIX compress (.Z) header")
        flags = header[2]
        if flags & 0x60:
            raise CorruptedArchiveError("Invalid reserved flag bits in .Z header")
        max_bits = flags & 0x1F
        if max_bits < _MIN_BITS_LIMIT or max_bits > _MAX_BITS_LIMIT:
            raise CorruptedArchiveError(f"Unsupported LZW max_bits: {max_bits}")

        self._raw = raw
        self._max_bits = max_bits
        self._block_mode = bool(flags & 0x80)
        self._maxmaxcode = 1 << max_bits
        self._n_bits = 9
        self._maxcode = (1 << 9) - 1
        self._free_ent = 257 if self._block_mode else 256
        self._prefix = [0] * self._maxmaxcode
        self._suffix = bytearray(self._maxmaxcode)
        for i in range(256):
            self._suffix[i] = i

        self._group = b""
        self._bit_offset = 0
        self._bit_size = 0
        self._eof = False
        self._initialized = False
        self._oldcode = 0
        self._finchar = 0
        self._pending = bytearray()
        self._pending_pos = 0
        self._stack = bytearray()

    def readable(self) -> bool:
        return True

    def _getcode(self) -> int:
        if self._free_ent > self._maxcode or self._bit_offset >= self._bit_size:
            if self._free_ent > self._maxcode:
                if self._n_bits < self._max_bits:
                    self._n_bits += 1
                    self._maxcode = (
                        self._maxmaxcode
                        if self._n_bits == self._max_bits
                        else (1 << self._n_bits) - 1
                    )
                else:
                    self._maxcode = self._maxmaxcode
            group = self._raw.read(self._n_bits)
            if not group:
                return -1
            self._group = group
            self._bit_offset = 0
            self._bit_size = (len(group) << 3) - (self._n_bits - 1)
            if self._bit_size <= 0:
                return -1

        bp = self._bit_offset >> 3
        r_off = self._bit_offset & 7
        group = self._group
        code = group[bp] >> r_off
        bp += 1
        bits_read = 8 - r_off
        if self._n_bits - bits_read >= 8:
            code |= group[bp] << bits_read
            bp += 1
            bits_read += 8
        rem = self._n_bits - bits_read
        if rem > 0:
            code |= (group[bp] & ((1 << rem) - 1)) << bits_read
        self._bit_offset += self._n_bits
        return code

    def _decode_chunk(self, target_bytes: int) -> None:
        out = bytearray()
        stack = self._stack
        prefix = self._prefix
        suffix = self._suffix

        if not self._initialized:
            self._initialized = True
            first = self._getcode()
            if first == -1:
                self._eof = True
                return
            if first > 255:
                raise CorruptedArchiveError("Corrupt initial code in .Z stream")
            self._oldcode = first
            self._finchar = first
            out.append(first)

        while len(out) < target_bytes:
            code = self._getcode()
            if code == -1:
                self._eof = True
                break
            if code == _CLEAR_CODE and self._block_mode:
                self._n_bits = 9
                self._maxcode = (1 << 9) - 1
                self._bit_offset = self._bit_size
                self._free_ent = 256
                next_first = self._getcode()
                if next_first == -1:
                    self._eof = True
                    break
                if next_first > 255:
                    raise CorruptedArchiveError("Corrupt code after CLEAR in .Z stream")
                self._oldcode = next_first
                self._finchar = next_first
                out.append(next_first)
                self._free_ent = 257
                continue

            incode = code
            stack.clear()
            if code >= self._free_ent:
                if code > self._free_ent:
                    raise CorruptedArchiveError("Invalid LZW code in .Z stream")
                stack.append(self._finchar)
                code = self._oldcode

            steps = 0
            while code >= 256:
                steps += 1
                if steps > self._maxmaxcode:
                    raise CorruptedArchiveError("Cycle detected in LZW dictionary")
                stack.append(suffix[code])
                code = prefix[code]
            self._finchar = suffix[code]
            stack.append(self._finchar)
            stack.reverse()
            out.extend(stack)

            if self._free_ent < self._maxmaxcode:
                prefix[self._free_ent] = self._oldcode
                suffix[self._free_ent] = self._finchar
                self._free_ent += 1
            self._oldcode = incode

        self._pending = out
        self._pending_pos = 0

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            chunks: list[bytes] = []
            while True:
                part = self.read(MULTI_COPY_BUFSIZE)
                if not part:
                    break
                chunks.append(part)
            return b"".join(chunks)

        if size == 0:
            return b""

        if self._pending_pos >= len(self._pending):
            if self._eof:
                return b""
            self._decode_chunk(max(size, 65_536))
            if self._pending_pos >= len(self._pending):
                return b""

        end = min(self._pending_pos + size, len(self._pending))
        result = bytes(self._pending[self._pending_pos : end])
        self._pending_pos = end
        return result

    def readinto(self, b: object) -> int:
        view = memoryview(b).cast("B")  # type: ignore[arg-type]
        data = self.read(len(view))
        n = len(data)
        view[:n] = data
        return n


def compress_lzw(data: bytes, max_bits: int = 16, block_mode: bool = True) -> bytes:
    """Encode bytes into UNIX `compress` (.Z) format (used by tests)."""
    flags = max_bits | (0x80 if block_mode else 0)
    out = bytearray([0x1F, 0x9D, flags])
    if not data:
        return bytes(out)

    n_bits = 9
    extcode = (1 << n_bits) + 1
    maxmaxcode = 1 << max_bits
    free_ent = 257 if block_mode else 256
    table: dict[bytes, int] = {bytes([i]): i for i in range(256)}
    buf = bytearray(max_bits)
    offset = 0

    def putcode(code: int) -> None:
        nonlocal offset, n_bits, extcode
        bp = offset >> 3
        r_off = offset & 7
        buf[bp] = (buf[bp] & ((1 << r_off) - 1)) | ((code << r_off) & 0xFF)
        bp += 1
        bits = n_bits - (8 - r_off)
        c = code >> (8 - r_off)
        if bits >= 8:
            buf[bp] = c & 0xFF
            bp += 1
            c >>= 8
            bits -= 8
        if bits > 0:
            buf[bp] = c & 0xFF
        offset += n_bits
        if offset == (n_bits << 3):
            out.extend(buf[:n_bits])
            buf[:] = b"\x00" * max_bits
            offset = 0
        if free_ent >= extcode:
            if offset > 0:
                out.extend(buf[:n_bits])
                buf[:] = b"\x00" * max_bits
                offset = 0
            if n_bits < max_bits:
                n_bits += 1
                extcode = (1 << n_bits) + 1 if n_bits < max_bits else maxmaxcode + 1
            else:
                extcode = maxmaxcode + 1

    ent = data[0:1]
    for b in data[1:]:
        cand = ent + bytes([b])
        if cand in table:
            ent = cand
        else:
            if free_ent < maxmaxcode:
                table[cand] = free_ent
                free_ent += 1
            putcode(table[ent])
            ent = bytes([b])
    putcode(table[ent])
    if offset > 0:
        out.extend(buf[: (offset + 7) >> 3])
    return bytes(out)


def extract_z(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract a standalone UNIX compress (.Z) file."""
    del password
    out_name = _derive_single_output_name(archive_path, (".z",))
    session.precheck_conflicts((out_name,))
    try:
        with open(archive_path, "rb") as raw:
            reader = io.BufferedReader(LzwReader(raw), buffer_size=MULTI_COPY_BUFSIZE)
            session.write_stream(out_name, reader, chunk_size=MULTI_COPY_BUFSIZE)
    except OSError as exc:
        raise CorruptedArchiveError(
            f"Failed to read .Z archive: {archive_path}"
        ) from exc


def extract_tar_z(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract a LZW-compressed TAR archive (.tar.Z / .taz)."""
    del password
    try:
        with open(archive_path, "rb") as raw:
            reader = io.BufferedReader(LzwReader(raw), buffer_size=MULTI_COPY_BUFSIZE)
            with tarfile.open(fileobj=reader, mode="r|") as tf:
                extract_tar_fileobj(tf, session, archive_label=archive_path)
    except (tarfile.TarError, OSError) as exc:
        raise CorruptedArchiveError(
            f"Failed to read .tar.Z archive: {archive_path}"
        ) from exc

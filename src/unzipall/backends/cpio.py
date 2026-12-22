"""Pure-stdlib CPIO archive reader (newc, crc, odc, and old binary)."""

from __future__ import annotations

import stat
import struct
from pathlib import Path
from typing import BinaryIO, Optional

from ..exceptions import CorruptedArchiveError, UnsafeArchiveError
from ..safety import MULTI_COPY_BUFSIZE, ExtractionSession, validate_relative_path
from ._io import LimitedReader, read_exact, skip_bytes

_MAX_NAMESIZE = 8192
_MAX_FILESIZE = 100 * (1 << 30)  # Sanity cap per header before policy checks
_TRAILER_NAME = "TRAILER!!!"


def _pad(stream: BinaryIO, length: int, alignment: int) -> None:
    rem = length % alignment
    if rem:
        skip_bytes(stream, alignment - rem)


def _parse_hex_field(raw: bytes) -> int:
    try:
        return int(raw.decode("ascii"), 16)
    except (UnicodeDecodeError, ValueError) as exc:
        raise CorruptedArchiveError("Invalid hexadecimal field in CPIO header") from exc


def _parse_oct_field(raw: bytes) -> int:
    try:
        return int(raw.decode("ascii"), 8)
    except (UnicodeDecodeError, ValueError) as exc:
        raise CorruptedArchiveError("Invalid octal field in CPIO header") from exc


def _decode_name(raw_name: bytes) -> str:
    if raw_name.endswith(b"\x00"):
        raw_name = raw_name[:-1]
    try:
        return raw_name.decode("utf-8", errors="surrogateescape")
    except Exception as exc:
        raise CorruptedArchiveError("Invalid filename encoding in CPIO entry") from exc


def _read_entry_header(
    stream: BinaryIO,
) -> Optional[tuple[str, int, int, int, tuple[int, int, int], int]]:
    """Return (name, mode, filesize, nlink, inode_key, alignment) or None on EOF."""
    magic = stream.read(2)
    if not magic:
        return None
    if len(magic) < 2:
        raise CorruptedArchiveError("Truncated CPIO header")

    # Old binary format (little-endian 070707 or big-endian 070707)
    if magic in (b"\xc7\x71", b"\x71\xc7"):
        endian = "<" if magic == b"\xc7\x71" else ">"
        rest = read_exact(stream, 24)
        (
            dev,
            ino,
            mode,
            _uid,
            _gid,
            nlink,
            _rdev,
            _mtime_hi,
            _mtime_lo,
            namesize,
            size_hi,
            size_lo,
        ) = struct.unpack(f"{endian}12H", rest)
        filesize = (size_hi << 16) | size_lo
        alignment = 2
        inode_key = (dev, 0, ino)
    else:
        magic_full = magic + read_exact(stream, 4)
        if magic_full in (b"070701", b"070702"):
            rest = read_exact(stream, 104)
            ino = _parse_hex_field(rest[0:8])
            mode = _parse_hex_field(rest[8:16])
            nlink = _parse_hex_field(rest[32:40])
            filesize = _parse_hex_field(rest[48:56])
            devmajor = _parse_hex_field(rest[56:64])
            devminor = _parse_hex_field(rest[64:72])
            namesize = _parse_hex_field(rest[88:96])
            alignment = 4
            inode_key = (devmajor, devminor, ino)
        elif magic_full == b"070707":
            rest = read_exact(stream, 70)
            dev = _parse_oct_field(rest[0:6])
            ino = _parse_oct_field(rest[6:12])
            mode = _parse_oct_field(rest[12:18])
            nlink = _parse_oct_field(rest[30:36])
            namesize = _parse_oct_field(rest[53:59])
            filesize = _parse_oct_field(rest[59:70])
            alignment = 1
            inode_key = (dev, 0, ino)
        else:
            raise CorruptedArchiveError(f"Unknown CPIO header magic: {magic_full!r}")

    if namesize < 1 or namesize > _MAX_NAMESIZE:
        raise CorruptedArchiveError(f"Invalid CPIO filename length: {namesize}")
    if filesize < 0 or filesize > _MAX_FILESIZE:
        raise CorruptedArchiveError(f"Invalid CPIO entry size: {filesize}")

    raw_name = read_exact(stream, namesize)
    if alignment == 4:
        _pad(stream, 110 + namesize, 4)
    elif alignment == 2:
        _pad(stream, namesize, 2)

    name = _decode_name(raw_name)
    return name, mode, filesize, nlink, inode_key, alignment


def extract_cpio_stream(stream: BinaryIO, session: ExtractionSession) -> None:
    """Extract a CPIO stream through ExtractionSession."""
    deferred_hardlinks: dict[tuple[int, int, int], list[str]] = {}
    extracted_inodes: dict[tuple[int, int, int], str] = {}

    while True:
        header = _read_entry_header(stream)
        if header is None:
            break
        name, mode, filesize, nlink, inode_key, alignment = header
        if name == _TRAILER_NAME:
            break

        ftype = stat.S_IFMT(mode)
        if ftype in (stat.S_IFIFO, stat.S_IFCHR, stat.S_IFBLK, stat.S_IFSOCK):
            raise UnsafeArchiveError(f"Special file forbidden in CPIO: {name!r}")

        parts = validate_relative_path(name, session.policy)
        if not parts:
            # Root directory entry ('.')
            skip_bytes(stream, filesize)
            if alignment in (2, 4):
                _pad(stream, filesize, alignment)
            continue

        if ftype == stat.S_IFDIR:
            skip_bytes(stream, filesize)
            if alignment in (2, 4):
                _pad(stream, filesize, alignment)
            session.mkdir(name, mode=mode & 0o7777)
            continue

        if ftype == stat.S_IFLNK:
            if filesize > _MAX_NAMESIZE:
                raise UnsafeArchiveError(f"Symlink target too long in CPIO: {name!r}")
            raw_target = read_exact(stream, filesize)
            if alignment in (2, 4):
                _pad(stream, filesize, alignment)
            try:
                target = raw_target.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise UnsafeArchiveError(
                    f"Invalid symlink encoding in CPIO: {name!r}"
                ) from exc
            session.symlink(name, target)
            continue

        if ftype not in (0, stat.S_IFREG):
            raise UnsafeArchiveError(f"Unsupported CPIO entry mode for {name!r}")

        # SVR4 newc/crc stores payload only on the last entry of a hardlink group.
        if nlink > 1 and filesize == 0:
            if inode_key in extracted_inodes:
                session.hardlink(name, extracted_inodes[inode_key])
            else:
                deferred_hardlinks.setdefault(inode_key, []).append(name)
            continue

        limited = LimitedReader(stream, filesize)
        session.write_stream(
            name,
            limited,  # type: ignore[arg-type]
            mode=mode & 0o7777,
            expected_size=filesize,
            chunk_size=MULTI_COPY_BUFSIZE,
        )
        limited.drain()
        if alignment in (2, 4):
            _pad(stream, filesize, alignment)

        if nlink > 1:
            extracted_inodes[inode_key] = name
            for pending_name in deferred_hardlinks.pop(inode_key, ()):
                session.hardlink(pending_name, name)

    # Any remaining zero-byte deferred links are legitimate empty files.
    for pending_names in deferred_hardlinks.values():
        for pending_name in pending_names:
            session.write_stream(
                pending_name,
                LimitedReader(stream, 0),  # type: ignore[arg-type]
                mode=0o644,
                expected_size=0,
            )


def extract_cpio(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract a .cpio archive file."""
    del password
    try:
        with open(archive_path, "rb") as fh:
            extract_cpio_stream(fh, session)
    except OSError as exc:
        raise CorruptedArchiveError(
            f"Failed to read CPIO archive: {archive_path}"
        ) from exc

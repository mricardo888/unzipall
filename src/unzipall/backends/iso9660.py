"""Pure-stdlib read-only ISO 9660 reader (PVD, Joliet, Rock Ridge PX/SL/NM/CE)."""

from __future__ import annotations

import io
import stat
import struct
from pathlib import Path
from typing import BinaryIO, Optional, cast

from ..exceptions import (
    ArchiveExtractionError,
    CorruptedArchiveError,
    UnsafeArchiveError,
    UnsupportedFormatError,
)
from ..safety import MULTI_COPY_BUFSIZE, ExtractionSession, validate_relative_path

_SYSTEM_AREA_SIZE = 16 * 2048
_DESCRIPTOR_SIZE = 2048
_MAX_DESCRIPTORS = 64
_VALID_BLOCK_SIZES = frozenset({512, 1024, 2048, 4096, 8192})
_JOLIET_ESCAPES = frozenset({b"%/@", b"%/C", b"%/E"})
_MAX_SUSP_NAME_BYTES = 1024
_MAX_SYMLINK_TARGET_BYTES = 4096
_MAX_CE_HOPS = 8
_MAX_SUSP_TOTAL_BYTES = 65_536
_SUSP_RR_MARKERS = frozenset({b"SP", b"RR", b"PX", b"CE"})


class _MultiExtentReader(io.RawIOBase):
    """Sequential reader over one or more (offset, length) slices of a seekable file."""

    def __init__(self, fh: BinaryIO, extents: list[tuple[int, int]]) -> None:
        self._fh = fh
        self._extents = extents
        self._idx = 0
        self._pos_in_extent = 0

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if self._idx >= len(self._extents) or size == 0:
            return b""
        remaining_req = size if size is not None and size > 0 else None
        out = bytearray()
        while self._idx < len(self._extents):
            offset, length = self._extents[self._idx]
            avail = length - self._pos_in_extent
            if avail <= 0:
                self._idx += 1
                self._pos_in_extent = 0
                continue
            to_read = avail if remaining_req is None else min(avail, remaining_req)
            self._fh.seek(offset + self._pos_in_extent)
            chunk = self._fh.read(to_read)
            if not chunk:
                raise CorruptedArchiveError("Truncated ISO file extent")
            self._pos_in_extent += len(chunk)
            out.extend(chunk)
            if remaining_req is not None:
                remaining_req -= len(chunk)
                if remaining_req <= 0:
                    break
        return bytes(out)

    def readinto(self, b: object) -> int:
        view = memoryview(b).cast("B")  # type: ignore[arg-type]
        data = self.read(len(view))
        n = len(data)
        view[:n] = data
        return n


def _clean_iso_name(name: str, is_dir: bool) -> str:
    if ";" in name:
        name = name.rsplit(";", 1)[0]
    if not is_dir and name.endswith("."):
        name = name[:-1]
    return name


def _collect_susp_entries(
    fh: BinaryIO, file_size: int, block_size: int, system_use: bytes
) -> list[tuple[bytes, bytes]]:
    """Parse SUSP entries, following CE Continuation Area pointers safely."""
    entries: list[tuple[bytes, bytes]] = []
    pending_areas: list[bytes] = [system_use] if system_use else []
    total_bytes = len(system_use)
    hops = 0

    while pending_areas:
        area = pending_areas.pop(0)
        pos = 0
        area_len = len(area)
        while pos + 4 <= area_len:
            sig = area[pos : pos + 2]
            elen = area[pos + 2]
            if elen < 4 or pos + elen > area_len:
                break
            data = area[pos + 4 : pos + elen]
            pos += elen
            if sig == b"CE" and len(data) >= 20:
                hops += 1
                if hops > _MAX_CE_HOPS:
                    raise UnsafeArchiveError("ISO SUSP CE hop limit exceeded")
                ce_lba, _, ce_off, _, ce_len = struct.unpack("<IIIII", data[:20])
                total_bytes += ce_len
                if total_bytes > _MAX_SUSP_TOTAL_BYTES:
                    raise UnsafeArchiveError("ISO SUSP continuation size exceeded")
                ce_start = ce_lba * block_size + ce_off
                if ce_start + ce_len > file_size:
                    raise CorruptedArchiveError("ISO SUSP CE area exceeds image bounds")
                fh.seek(ce_start)
                ce_buf = fh.read(ce_len)
                if len(ce_buf) < ce_len:
                    raise CorruptedArchiveError("Truncated ISO SUSP CE area")
                pending_areas.append(ce_buf)
            elif sig == b"ST":
                break
            else:
                entries.append((sig, data))
    return entries


def _parse_sl_payloads(sl_payloads: list[bytes]) -> Optional[str]:
    """Reconstruct POSIX symlink target from Rock Ridge SL entry payloads."""
    if not sl_payloads:
        return None
    segments: list[str] = []
    continue_prev = False
    total_len = 0

    for data in sl_payloads:
        if len(data) < 1:
            continue
        pos = 1  # byte 0 is SL flags
        while pos + 2 <= len(data):
            c_flags = data[pos]
            c_len = data[pos + 1]
            pos += 2
            if pos + c_len > len(data):
                break
            c_bytes = data[pos : pos + c_len]
            pos += c_len

            if c_flags & 0x08:  # ROOT
                part = ""
                if not segments:
                    segments.append("")
                continue_prev = False
                continue
            if c_flags & 0x02:  # CURRENT
                part = "."
            elif c_flags & 0x04:  # PARENT
                part = ".."
            else:
                part = c_bytes.decode("utf-8", errors="replace")

            total_len += len(part) + 1
            if total_len > _MAX_SYMLINK_TARGET_BYTES:
                raise UnsafeArchiveError("Rock Ridge symlink target exceeds limit")

            if continue_prev and segments:
                segments[-1] += part
            else:
                segments.append(part)
            continue_prev = bool(c_flags & 0x01)

    if not segments:
        return None
    if segments == [""]:
        return "/"
    return "/".join(segments)


def _parse_rock_ridge(
    entries: list[tuple[bytes, bytes]],
) -> tuple[Optional[str], Optional[int], Optional[str]]:
    """Extract (nm_name, px_mode, sl_target) from collected SUSP entries."""
    nm_chunks: list[bytes] = []
    nm_done = False
    px_mode: Optional[int] = None
    sl_payloads: list[bytes] = []

    for sig, data in entries:
        if sig == b"NM" and not nm_done and len(data) >= 1:
            flags = data[0]
            if flags & 0x06:  # CURRENT (.) or PARENT (..)
                nm_chunks.clear()
                nm_done = True
                continue
            nm_chunks.append(data[1:])
            if sum(len(c) for c in nm_chunks) > _MAX_SUSP_NAME_BYTES:
                raise UnsafeArchiveError("Rock Ridge filename exceeds safety limit")
            if not (flags & 0x01):
                nm_done = True
        elif sig == b"PX" and len(data) >= 4 and px_mode is None:
            px_mode = struct.unpack("<I", data[:4])[0]
        elif sig == b"SL":
            sl_payloads.append(data)

    nm_name: Optional[str] = (
        b"".join(nm_chunks).decode("utf-8", errors="replace") if nm_chunks else None
    )
    sl_target = _parse_sl_payloads(sl_payloads)
    return nm_name, px_mode, sl_target


def _record_has_rock_ridge(
    fh: BinaryIO, file_size: int, block_size: int, root_rec: bytes
) -> bool:
    if len(root_rec) < 34:
        return False
    dr_len = root_rec[0]
    ident_len = root_rec[32]
    sys_use_start = 33 + ident_len + (1 if ident_len % 2 == 0 else 0)
    if sys_use_start >= min(dr_len, len(root_rec)):
        return False
    su = root_rec[sys_use_start : min(dr_len, len(root_rec))]
    pos = 0
    while pos + 4 <= len(su):
        sig = su[pos : pos + 2]
        elen = su[pos + 2]
        if elen < 4 or pos + elen > len(su):
            break
        if sig in _SUSP_RR_MARKERS:
            return True
        pos += elen
    _ = (fh, file_size, block_size)
    return False


def _decode_identifier(
    ident: bytes, rr_name: Optional[str], is_joliet: bool, is_dir: bool
) -> str:
    if is_joliet:
        try:
            raw_name = ident.decode("utf-16-be", errors="replace")
        except Exception as exc:
            raise CorruptedArchiveError("Invalid Joliet filename encoding") from exc
        return _clean_iso_name(raw_name, is_dir)

    if rr_name is not None:
        return rr_name

    raw_name = ident.decode("latin-1")
    return _clean_iso_name(raw_name, is_dir)


def _walk_directory(
    fh: BinaryIO,
    file_size: int,
    block_size: int,
    extent_lba: int,
    data_len: int,
    rel_prefix: str,
    is_joliet: bool,
    depth: int,
    ancestors: frozenset[int],
    session: ExtractionSession,
) -> None:
    if depth > session.policy.max_depth:
        raise UnsafeArchiveError(
            f"ISO directory depth exceeds limit ({session.policy.max_depth})"
        )
    if extent_lba in ancestors:
        raise UnsafeArchiveError("Directory extent cycle detected in ISO image")
    next_ancestors = ancestors | {extent_lba}

    start_offset = extent_lba * block_size
    if data_len < 0 or start_offset + data_len > file_size:
        raise CorruptedArchiveError("ISO directory extent exceeds image bounds")

    fh.seek(start_offset)
    dir_bytes = fh.read(data_len)
    if len(dir_bytes) < data_len:
        raise CorruptedArchiveError("Truncated ISO directory extent")

    pending_extents: list[tuple[int, int]] = []
    pos = 0
    while pos < data_len:
        dr_len = dir_bytes[pos]
        if dr_len == 0:
            next_block = ((pos // block_size) + 1) * block_size
            if next_block <= pos:
                break
            pos = next_block
            continue
        if dr_len < 34 or pos + dr_len > data_len:
            raise CorruptedArchiveError("Invalid ISO directory record length")

        rec = dir_bytes[pos : pos + dr_len]
        pos += dr_len

        rec_lba = struct.unpack("<I", rec[2:6])[0]
        rec_size = struct.unpack("<I", rec[10:14])[0]
        file_flags = rec[25]
        ident_len = rec[32]
        if 33 + ident_len > dr_len:
            raise CorruptedArchiveError("ISO file identifier exceeds record length")

        ident = rec[33 : 33 + ident_len]
        if ident in (b"\x00", b"\x01"):
            continue

        sys_use_start = 33 + ident_len + (1 if ident_len % 2 == 0 else 0)
        system_use = rec[sys_use_start:] if sys_use_start < dr_len else b""
        is_dir = bool(file_flags & 0x02)
        is_multi_extent = bool(file_flags & 0x80)

        rr_name: Optional[str] = None
        px_mode: Optional[int] = None
        sl_target: Optional[str] = None
        if not is_joliet and system_use:
            susp_entries = _collect_susp_entries(fh, file_size, block_size, system_use)
            rr_name, px_mode, sl_target = _parse_rock_ridge(susp_entries)

        if px_mode is not None and (
            stat.S_ISFIFO(px_mode)
            or stat.S_ISSOCK(px_mode)
            or stat.S_ISCHR(px_mode)
            or stat.S_ISBLK(px_mode)
        ):
            raise UnsafeArchiveError(f"Special file forbidden in ISO: {ident!r}")

        name = _decode_identifier(ident, rr_name, is_joliet, is_dir)
        if not name:
            continue
        rel_path = name if not rel_prefix else f"{rel_prefix}/{name}"
        validate_relative_path(rel_path, session.policy)

        # Rock Ridge symlinks store dummy LBAs (e.g. 0xFFFFFFEE) with rec_size == 0.
        if (px_mode is not None and stat.S_ISLNK(px_mode)) or sl_target is not None:
            pending_extents.clear()
            session.symlink(rel_path, sl_target or "")
            continue

        rec_offset = rec_lba * block_size
        if rec_offset + rec_size > file_size:
            raise CorruptedArchiveError(f"ISO entry exceeds image bounds: {rel_path!r}")

        if is_dir:
            pending_extents.clear()
            dir_mode = (px_mode & 0o7777) if px_mode is not None else None
            session.mkdir(rel_path, mode=dir_mode)
            _walk_directory(
                fh,
                file_size,
                block_size,
                rec_lba,
                rec_size,
                rel_path,
                is_joliet,
                depth + 1,
                next_ancestors,
                session,
            )
            continue

        pending_extents.append((rec_offset, rec_size))
        if is_multi_extent:
            continue

        extents = pending_extents
        pending_extents = []
        total_size = sum(length for _off, length in extents)
        file_mode = (px_mode & 0o7777) if px_mode is not None else None
        reader = _MultiExtentReader(fh, extents)
        session.write_stream(
            rel_path,
            cast(BinaryIO, reader),
            mode=file_mode,
            expected_size=total_size,
            chunk_size=MULTI_COPY_BUFSIZE,
        )


def extract_iso(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract an ISO 9660 image (PVD, Joliet, Rock Ridge PX/SL/NM/CE)."""
    del password
    try:
        file_size = archive_path.stat().st_size
        if file_size < _SYSTEM_AREA_SIZE + _DESCRIPTOR_SIZE:
            raise CorruptedArchiveError(f"ISO image too small: {archive_path}")

        pvd: Optional[bytes] = None
        joliet_svd: Optional[bytes] = None

        with open(archive_path, "rb") as fh:
            for idx in range(_MAX_DESCRIPTORS):
                offset = _SYSTEM_AREA_SIZE + idx * _DESCRIPTOR_SIZE
                if offset + _DESCRIPTOR_SIZE > file_size:
                    break
                fh.seek(offset)
                vd = fh.read(_DESCRIPTOR_SIZE)
                if vd[1:6] != b"CD001":
                    if vd[1:6] in (b"BEA01", b"NSR02", b"NSR03"):
                        fh.close()
                        from .external import extract_external

                        extract_external(archive_path, session, None, ".iso")
                        return
                    break
                vd_type = vd[0]
                if vd_type == 1 and pvd is None:
                    pvd = vd
                elif vd_type == 2 and vd[88:91] in _JOLIET_ESCAPES:
                    joliet_svd = vd
                elif vd_type == 255:
                    break

            chosen: Optional[bytes] = None
            is_joliet = False
            if pvd is not None:
                pvd_root = pvd[156:190]
                if len(pvd_root) >= 34 and pvd_root[0] >= 34:
                    pvd_root_lba = struct.unpack("<I", pvd_root[2:6])[0]
                    pvd_root_size = struct.unpack("<I", pvd_root[10:14])[0]
                    if (
                        pvd_root_size >= 34
                        and pvd_root_lba * _DESCRIPTOR_SIZE + pvd_root_size <= file_size
                    ):
                        fh.seek(pvd_root_lba * _DESCRIPTOR_SIZE)
                        first_rec = fh.read(min(pvd_root_size, 256))
                        if _record_has_rock_ridge(
                            fh, file_size, _DESCRIPTOR_SIZE, first_rec
                        ):
                            chosen = pvd
                            is_joliet = False
            if chosen is None:
                chosen = joliet_svd if joliet_svd is not None else pvd
                is_joliet = joliet_svd is not None

            if chosen is None:
                if file_size >= 0x8006:
                    fh.seek(0x8001)
                    if fh.read(5) in (b"BEA01", b"NSR02", b"NSR03"):
                        fh.close()
                        from .external import extract_external

                        extract_external(archive_path, session, None, ".iso")
                        return
                raise CorruptedArchiveError(
                    f"No valid ISO 9660 volume descriptor found: {archive_path}"
                )

            block_size = struct.unpack("<H", chosen[128:130])[0]
            if block_size not in _VALID_BLOCK_SIZES:
                raise CorruptedArchiveError(
                    f"Invalid ISO 9660 logical block size: {block_size}"
                )

            root_rec = chosen[156:190]
            if len(root_rec) < 34 or root_rec[0] < 34:
                raise CorruptedArchiveError("Invalid ISO 9660 root directory record")
            root_lba = struct.unpack("<I", root_rec[2:6])[0]
            root_size = struct.unpack("<I", root_rec[10:14])[0]

            _walk_directory(
                fh,
                file_size,
                block_size,
                root_lba,
                root_size,
                "",
                is_joliet,
                0,
                frozenset(),
                session,
            )
    except (struct.error, OSError) as exc:
        if isinstance(exc, ArchiveExtractionError):
            raise
        if isinstance(exc, UnsupportedFormatError):
            raise
        raise CorruptedArchiveError(
            f"Failed to read ISO image: {archive_path}"
        ) from exc

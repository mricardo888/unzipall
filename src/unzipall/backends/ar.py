"""Pure-stdlib AR (.ar) and Debian package (.deb) extractor."""

from __future__ import annotations

import bz2
import gzip
import importlib
import io
import lzma
import os
import shutil
import subprocess  # nosec B404
import tarfile
import tempfile
import zlib
from pathlib import Path
from typing import BinaryIO, Optional, cast

from ..exceptions import (
    ArchiveExtractionError,
    CorruptedArchiveError,
    UnsupportedFormatError,
)
from ..safety import MULTI_COPY_BUFSIZE, ExtractionSession
from ._io import LimitedReader, read_exact
from .stdlib import extract_tar_fileobj, has_stdlib_zstd

_AR_MAGIC = b"!<arch>\n"
_HEADER_SIZE = 60
_MAX_STRTAB_SIZE = 16 * (1 << 20)
_MAX_BSD_NAME_LEN = 8192
_AR_SYMBOL_TABLES = frozenset(
    {
        "/",
        "/SYM64",
        "__.SYMDEF",
        "__.SYMDEF SORTED",
        "__.SYMDEF_64",
        "__.SYMDEF_64 SORTED",
    }
)


def _parse_decimal(raw: bytes, field: str) -> int:
    text = raw.decode("ascii", errors="strict").strip()
    if not text:
        return 0
    value = int(text, 10)
    if value < 0:
        raise CorruptedArchiveError(f"Negative AR {field}: {value}")
    return value


def _extract_deb_data_tar(
    member_name: str,
    limited: LimitedReader,
    archive_path: Path,
    session: ExtractionSession,
) -> None:
    lower = member_name.lower()
    raw_stream = cast(BinaryIO, limited)
    decompressed: Optional[BinaryIO] = None
    try:
        if lower == "data.tar":
            decompressed = raw_stream
        elif lower in ("data.tar.gz", "data.tar.tgz"):
            decompressed = cast(BinaryIO, gzip.GzipFile(fileobj=raw_stream, mode="rb"))
        elif lower == "data.tar.bz2":
            decompressed = cast(BinaryIO, bz2.BZ2File(raw_stream, mode="rb"))
        elif lower in ("data.tar.xz", "data.tar.lzma"):
            decompressed = cast(BinaryIO, lzma.LZMAFile(raw_stream, mode="rb"))
        elif lower in ("data.tar.z", "data.tar.taz"):
            from .lzw import LzwReader

            decompressed = cast(
                BinaryIO,
                io.BufferedReader(
                    LzwReader(raw_stream), buffer_size=MULTI_COPY_BUFSIZE
                ),
            )
        elif lower == "data.tar.zst":
            if not has_stdlib_zstd():
                raise UnsupportedFormatError(
                    "DEB with zstd payload requires Python 3.14+ or 7-Zip/bsdtar CLI"
                )
            zstd_mod = importlib.import_module("compression.zstd")
            decompressed = cast(BinaryIO, zstd_mod.ZstdFile(raw_stream, mode="rb"))
        else:
            raise UnsupportedFormatError(f"Unsupported DEB data payload: {member_name}")

        with tarfile.open(fileobj=decompressed, mode="r|") as tf:
            extract_tar_fileobj(tf, session, archive_label=archive_path)
    except (tarfile.TarError, EOFError, zlib.error, lzma.LZMAError, OSError) as exc:
        if isinstance(exc, ArchiveExtractionError):
            raise
        raise CorruptedArchiveError(
            f"Corrupted DEB payload ({member_name}) in {archive_path}"
        ) from exc
    finally:
        if decompressed is not None and decompressed is not raw_stream:
            try:
                decompressed.close()
            except OSError:
                pass


def _stream_tar_from_cmd(
    cmd: list[str],
    archive_path: Path,
    session: ExtractionSession,
) -> None:
    proc = subprocess.Popen(  # nosec B603
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
    )
    killed = False
    try:
        if proc.stdout is None:  # pragma: no cover
            raise CorruptedArchiveError("Failed to open subprocess stdout pipe")
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
            extract_tar_fileobj(tf, session, archive_label=archive_path)
        while proc.stdout.read(MULTI_COPY_BUFSIZE):
            pass
    except Exception:
        killed = True
        proc.kill()
        raise
    finally:
        if proc.stdout is not None:
            proc.stdout.close()
        stderr_bytes = b""
        if proc.stderr is not None:
            try:
                stderr_bytes = proc.stderr.read()
            finally:
                proc.stderr.close()
        rc = proc.wait()
        if not killed and rc != 0:
            msg = stderr_bytes.decode("utf-8", errors="replace").strip()
            raise CorruptedArchiveError(
                f"Corrupted DEB zstd payload in {archive_path}: {msg or rc}"
            )


def _resolve_ar_name(
    raw_name: bytes,
    raw_size: int,
    fh: BinaryIO,
    gnu_strtab: bytes,
) -> tuple[str, int]:
    """Return (resolved_name, payload_size)."""
    if raw_name.startswith(b"#1/"):
        try:
            name_len = int(raw_name[3:].strip(), 10)
        except ValueError as exc:
            raise CorruptedArchiveError("Invalid BSD AR extended filename") from exc
        if name_len < 0 or name_len > _MAX_BSD_NAME_LEN or name_len > raw_size:
            raise CorruptedArchiveError("Out-of-bounds BSD AR extended filename")
        ext_name = read_exact(fh, name_len).split(b"\x00", 1)[0]
        try:
            return (
                ext_name.decode("utf-8", errors="surrogateescape"),
                raw_size - name_len,
            )
        except Exception as exc:
            raise CorruptedArchiveError("Invalid AR filename encoding") from exc

    stripped = raw_name.rstrip(b" ")
    if stripped.startswith(b"/") and len(stripped) > 1 and stripped[1:].isdigit():
        offset = int(stripped[1:], 10)
        if offset >= len(gnu_strtab):
            raise CorruptedArchiveError("GNU AR string table offset out of bounds")
        end = gnu_strtab.find(b"/\n", offset)
        if end == -1:
            end = gnu_strtab.find(b"\n", offset)
        if end == -1:
            end = len(gnu_strtab)
        name_bytes = gnu_strtab[offset:end].rstrip(b"/")
        return name_bytes.decode("utf-8", errors="surrogateescape"), raw_size

    name = stripped.decode("utf-8", errors="surrogateescape")
    if name not in ("/", "//") and name.endswith("/"):
        name = name[:-1]
    return name, raw_size


def extract_ar(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract a .deb package (its data.tar* payload) or generic .ar archive."""
    del password
    delegate_external = False
    try:
        file_size = archive_path.stat().st_size
        with open(archive_path, "rb") as fh:
            magic = fh.read(len(_AR_MAGIC))
            if magic != _AR_MAGIC:
                raise CorruptedArchiveError(
                    f"Invalid AR/DEB archive magic: {archive_path}"
                )

            gnu_strtab = b""
            extracted_deb = False
            saw_data_tar = False
            is_deb = archive_path.suffix.lower() == ".deb"

            data_tar_entry: Optional[tuple[str, int, int]] = None
            members: list[tuple[str, int, int]] = []
            pos = len(_AR_MAGIC)
            while pos < file_size:
                fh.seek(pos)
                header = read_exact(fh, _HEADER_SIZE)
                if header[58:60] != b"`\n":
                    raise CorruptedArchiveError(
                        f"Invalid AR member header trailer in {archive_path}"
                    )
                try:
                    raw_size = _parse_decimal(header[48:58], "member size")
                except (UnicodeDecodeError, ValueError) as exc:
                    raise CorruptedArchiveError(
                        f"Invalid AR member size in {archive_path}"
                    ) from exc

                data_start = pos + _HEADER_SIZE
                if data_start + raw_size > file_size:
                    raise CorruptedArchiveError(
                        f"AR member extends past EOF in {archive_path}"
                    )

                raw_name = header[0:16]
                if raw_name.rstrip(b" ") == b"//":
                    if raw_size > _MAX_STRTAB_SIZE:
                        raise CorruptedArchiveError("AR string table exceeds limit")
                    gnu_strtab = read_exact(fh, raw_size)
                else:
                    name, payload_size = _resolve_ar_name(
                        raw_name, raw_size, fh, gnu_strtab
                    )
                    payload_offset = data_start + (raw_size - payload_size)
                    if name not in _AR_SYMBOL_TABLES:
                        if name.lower().startswith("data.tar"):
                            saw_data_tar = True
                            data_tar_entry = (name, payload_offset, payload_size)
                        members.append((name, payload_offset, payload_size))

                pos = data_start + raw_size + (raw_size & 1)

            if saw_data_tar and data_tar_entry is not None:
                name, payload_offset, payload_size = data_tar_entry
                fh.seek(payload_offset)
                limited = LimitedReader(fh, payload_size)
                try:
                    _extract_deb_data_tar(name, limited, archive_path, session)
                    extracted_deb = True
                except UnsupportedFormatError:
                    if name.lower() == "data.tar.zst":
                        delegate_external = True
                    else:
                        raise

            if not extracted_deb and not delegate_external:
                if is_deb and not saw_data_tar:
                    raise CorruptedArchiveError(
                        f"DEB archive missing data.tar member: {archive_path}"
                    )
                session.precheck_conflicts(m[0] for m in members)
                for name, payload_offset, payload_size in members:
                    fh.seek(payload_offset)
                    limited = LimitedReader(fh, payload_size)
                    session.write_stream(
                        name,
                        cast(BinaryIO, limited),
                        expected_size=payload_size,
                        chunk_size=MULTI_COPY_BUFSIZE,
                    )
        if delegate_external and data_tar_entry is not None:
            zstd_bin = shutil.which("zstd")
            dpkg_deb_bin = shutil.which("dpkg-deb") if zstd_bin is None else None
            if zstd_bin is not None:
                _, payload_offset, payload_size = data_tar_entry
                fd, tmp_name = tempfile.mkstemp(
                    prefix=".unzipall_deb_", suffix=".tar.zst", dir=session.root_real
                )
                tmp_path = Path(tmp_name)
                try:
                    with open(archive_path, "rb") as raw, os.fdopen(fd, "wb") as dst:
                        raw.seek(payload_offset)
                        limited = LimitedReader(raw, payload_size)
                        while True:
                            buf = limited.read(MULTI_COPY_BUFSIZE)
                            if not buf:
                                break
                            dst.write(buf)
                    _stream_tar_from_cmd(
                        [
                            os.path.abspath(zstd_bin),
                            "-dc",
                            "--",
                            str(tmp_path.resolve()),
                        ],
                        archive_path,
                        session,
                    )
                finally:
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass
            elif dpkg_deb_bin is not None:
                _stream_tar_from_cmd(
                    [
                        os.path.abspath(dpkg_deb_bin),
                        "--fsys-tarfile",
                        "--",
                        str(archive_path.resolve()),
                    ],
                    archive_path,
                    session,
                )
            else:
                from .external import _bsdtar_command, _extract_staged, find_bsdtar

                tool_bsdtar = find_bsdtar()
                if tool_bsdtar is None:
                    raise UnsupportedFormatError(
                        "DEB with zstd payload requires Python 3.14+, "
                        "zstd, dpkg-deb, or bsdtar CLI"
                    )
                _, payload_offset, payload_size = data_tar_entry
                fd, tmp_name = tempfile.mkstemp(
                    prefix=".unzipall_deb_", suffix=".tar.zst", dir=session.root_real
                )
                tmp_path = Path(tmp_name)
                try:
                    with open(archive_path, "rb") as raw, os.fdopen(fd, "wb") as dst:
                        raw.seek(payload_offset)
                        limited = LimitedReader(raw, payload_size)
                        while True:
                            buf = limited.read(MULTI_COPY_BUFSIZE)
                            if not buf:
                                break
                            dst.write(buf)
                    _extract_staged(
                        lambda stage: _bsdtar_command(
                            tool_bsdtar, str(tmp_path.resolve()), None, stage
                        ),
                        archive_path,
                        session,
                        None,
                        300,
                    )
                finally:
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass
    except OSError as exc:
        if isinstance(exc, ArchiveExtractionError):
            raise
        raise CorruptedArchiveError(
            f"Failed to read AR/DEB archive: {archive_path}"
        ) from exc

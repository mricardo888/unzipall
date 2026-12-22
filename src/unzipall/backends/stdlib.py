"""Pure-stdlib backends for ZIP, TAR, GZIP, BZ2, XZ, LZMA, and ZSTD (3.14+)."""

from __future__ import annotations

import bz2
import errno
import gzip
import importlib
import importlib.util
import lzma
import os
import stat
import tarfile
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO, Optional, cast

from ..exceptions import (
    ArchiveExtractionError,
    CorruptedArchiveError,
    DiskSpaceError,
    ExtractionPermissionError,
    FileConflictError,
    InvalidPasswordError,
    PasswordRequiredError,
    UnsafeArchiveError,
    UnsupportedFormatError,
)
from ..safety import (
    COPY_BUFSIZE,
    MULTI_COPY_BUFSIZE,
    ExtractionSession,
    validate_relative_path,
)

_MAX_SYMLINK_TARGET_BYTES = 8192
_DATA_FILTER = getattr(tarfile, "data_filter", None)
_FILTER_ERROR: type[BaseException] = getattr(tarfile, "FilterError", Exception)


def has_stdlib_zstd() -> bool:
    """Return True when Python's built-in compression.zstd module is available."""
    try:
        return importlib.util.find_spec("compression.zstd") is not None
    except ModuleNotFoundError:
        return False


def _import_zstd_open() -> Callable[..., BinaryIO]:
    try:
        mod = importlib.import_module("compression.zstd")
    except ImportError as exc:
        raise UnsupportedFormatError(
            "ZSTD support requires Python 3.14+ (compression.zstd) or 7-Zip/bsdtar CLI"
        ) from exc
    return cast(Callable[..., BinaryIO], mod.open)


def _derive_single_output_name(archive_path: Path, suffixes: tuple[str, ...]) -> str:
    name = archive_path.name
    lower = name.lower()
    for suf in suffixes:
        if lower.endswith(suf) and len(name) > len(suf):
            return name[: -len(suf)]
    stem = archive_path.stem
    if stem and stem != name:
        return stem
    return f"{name}.out"


def _translate_os_error(exc: OSError, archive_path: Path) -> ArchiveExtractionError:
    if exc.errno == errno.ENOSPC:
        return DiskSpaceError(f"Insufficient disk space extracting: {archive_path}")
    if exc.errno in (errno.EACCES, errno.EPERM):
        return ExtractionPermissionError(
            f"Permission denied extracting: {archive_path}"
        )
    return CorruptedArchiveError(f"Corrupted or unreadable archive: {archive_path}")


def extract_zip(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract a ZIP-family archive with pre-checks and streamed safety enforcement."""
    try:
        zf = zipfile.ZipFile(archive_path, "r")
    except zipfile.BadZipFile as exc:
        raise CorruptedArchiveError(
            f"ZIP file is corrupted or invalid: {archive_path}"
        ) from exc
    except OSError as exc:
        raise _translate_os_error(exc, archive_path) from exc

    with zf:
        infos = zf.infolist()
        if any(info.flag_bits & 0x1 for info in infos) and not password:
            raise PasswordRequiredError(f"ZIP file requires password: {archive_path}")

        total_uncompressed = sum(max(info.file_size, 0) for info in infos)
        session.check_declared_totals(total_uncompressed, len(infos))

        validated_parts = [
            validate_relative_path(info.filename, session.policy) for info in infos
        ]
        if not session.policy.overwrite and not session.created_root:
            for info, parts in zip(infos, validated_parts):
                if not info.is_dir() and parts:
                    dest = os.path.join(session.root_real, *parts)
                    if os.path.lexists(dest) and not (
                        os.path.isdir(dest) and not os.path.islink(dest)
                    ):
                        raise FileConflictError(f"Destination already exists: {dest}")

        if password:
            zf.setpassword(password.encode("utf-8"))

        for info, parts in zip(infos, validated_parts):
            unix_mode = (info.external_attr >> 16) & 0xFFFF
            file_type = stat.S_IFMT(unix_mode)
            if info.is_dir():
                session.mkdir(info.filename, mode=unix_mode if unix_mode else None)
                continue

            if file_type == stat.S_IFLNK:
                try:
                    with zf.open(info, "r") as src:
                        raw_target = src.read(_MAX_SYMLINK_TARGET_BYTES + 1)
                except RuntimeError as exc:
                    raise _translate_zip_runtime_error(exc, archive_path) from exc
                except (zipfile.BadZipFile, zlib.error, EOFError) as exc:
                    raise CorruptedArchiveError(
                        f"ZIP file is corrupted or invalid: {archive_path}"
                    ) from exc
                if len(raw_target) > _MAX_SYMLINK_TARGET_BYTES:
                    raise UnsafeArchiveError(
                        f"Symlink target too long in ZIP: {info.filename!r}"
                    )
                try:
                    target = raw_target.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise UnsafeArchiveError(
                        f"Invalid symlink encoding in ZIP: {info.filename!r}"
                    ) from exc
                session.symlink(info.filename, target)
                continue

            if file_type in (stat.S_IFIFO, stat.S_IFCHR, stat.S_IFBLK, stat.S_IFSOCK):
                raise UnsafeArchiveError(
                    f"Special file forbidden in ZIP: {info.filename!r}"
                )

            mode: Optional[int] = (unix_mode & 0o7777) if unix_mode else None
            try:
                with zf.open(info, "r") as src:
                    session.write_stream(
                        info.filename,
                        cast(BinaryIO, src),
                        mode=mode,
                        expected_size=max(info.file_size, 0),
                        chunk_size=MULTI_COPY_BUFSIZE,
                        _validated_parts=parts,
                    )
            except RuntimeError as exc:
                raise _translate_zip_runtime_error(exc, archive_path) from exc
            except (
                zipfile.BadZipFile,
                zlib.error,
                EOFError,
                NotImplementedError,
            ) as exc:
                if isinstance(exc, NotImplementedError):
                    raise UnsupportedFormatError(
                        f"Unsupported ZIP compression method in {archive_path}: {exc}"
                    ) from exc
                raise CorruptedArchiveError(
                    f"ZIP file is corrupted or invalid: {archive_path}"
                ) from exc


def _translate_zip_runtime_error(
    exc: RuntimeError, archive_path: Path
) -> ArchiveExtractionError:
    msg = str(exc).lower()
    if "bad password" in msg:
        return InvalidPasswordError(f"Invalid password for ZIP file: {archive_path}")
    if "password" in msg:
        return PasswordRequiredError(f"ZIP file requires password: {archive_path}")
    if "compression method is not supported" in msg:
        return UnsupportedFormatError(
            f"Unsupported ZIP compression method in {archive_path}: {exc}"
        )
    return CorruptedArchiveError(f"ZIP extraction failed for {archive_path}: {exc}")


def extract_tar_fileobj(
    tf: tarfile.TarFile,
    session: ExtractionSession,
    archive_label: Optional[Path] = None,
) -> None:
    """Extract an open TarFile in a single pass with defense-in-depth checks."""
    label = str(archive_label) if archive_label is not None else "tar stream"
    try:
        for member in tf:
            # Validate raw member path BEFORE data_filter can silently strip leading '/'
            parts = validate_relative_path(member.name, session.policy)

            if member.isfifo() or member.ischr() or member.isblk() or member.isdev():
                raise UnsafeArchiveError(
                    f"Special file forbidden in TAR: {member.name!r}"
                )

            is_dir = member.isdir()
            is_file = member.isfile()
            if _DATA_FILTER is not None and not (is_dir or is_file):
                try:
                    filtered = _DATA_FILTER(member, session.root_real)
                except _FILTER_ERROR as exc:
                    raise UnsafeArchiveError(
                        f"Unsafe TAR member {member.name!r}: {exc}"
                    ) from exc
                if filtered is None:
                    continue
                member = filtered

            if not parts:
                continue

            if is_dir:
                session.mkdir(member.name, mode=member.mode)
            elif is_file:
                src = tf.extractfile(member)
                if src is None:
                    raise CorruptedArchiveError(
                        f"Missing payload for TAR member {member.name!r} in {label}"
                    )
                with src:
                    session.write_stream(
                        member.name,
                        cast(BinaryIO, src),
                        mode=member.mode,
                        expected_size=max(member.size, 0),
                        chunk_size=MULTI_COPY_BUFSIZE,
                        _validated_parts=parts,
                    )
            elif member.issym():
                session.symlink(member.name, member.linkname)
            elif member.islnk():
                session.hardlink(member.name, member.linkname)
            else:
                raise UnsafeArchiveError(
                    f"Unsupported TAR entry type for {member.name!r} in {label}"
                )
    except (tarfile.TarError, EOFError, zlib.error, lzma.LZMAError) as exc:
        raise CorruptedArchiveError(f"TAR archive is corrupted: {label}") from exc
    except OSError as exc:
        if "invalid data stream" in str(exc).lower():
            raise CorruptedArchiveError(f"TAR archive is corrupted: {label}") from exc
        raise


def extract_tar(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract a TAR archive (plain, gz, bz2, xz, lzma, or cbt) in a single pass."""
    del password
    try:
        tf = tarfile.open(archive_path, "r:*")
    except (tarfile.TarError, EOFError, zlib.error, lzma.LZMAError) as exc:
        raise CorruptedArchiveError(
            f"TAR file is corrupted or invalid: {archive_path}"
        ) from exc
    except OSError as exc:
        raise _translate_os_error(exc, archive_path) from exc

    with tf:
        extract_tar_fileobj(tf, session, archive_label=archive_path)


def extract_tar_zst(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract a .tar.zst archive using Python 3.14+ compression.zstd."""
    del password
    zstd_open = _import_zstd_open()
    try:
        with zstd_open(archive_path, "rb") as stream:
            with tarfile.open(fileobj=stream, mode="r|") as tf:
                extract_tar_fileobj(tf, session, archive_label=archive_path)
    except (tarfile.TarError, EOFError, OSError) as exc:
        if isinstance(exc, ArchiveExtractionError):
            raise
        raise CorruptedArchiveError(
            f"TAR.ZST file is corrupted or invalid: {archive_path}"
        ) from exc


def _extract_single_compressed(
    archive_path: Path,
    session: ExtractionSession,
    opener: Callable[[Path, str], BinaryIO],
    suffixes: tuple[str, ...],
    fmt_name: str,
) -> None:
    out_name = _derive_single_output_name(archive_path, suffixes)
    session.precheck_conflicts((out_name,))
    try:
        with opener(archive_path, "rb") as src:
            session.write_stream(out_name, src, chunk_size=COPY_BUFSIZE)
    except (gzip.BadGzipFile, EOFError, zlib.error, lzma.LZMAError) as exc:
        raise CorruptedArchiveError(
            f"{fmt_name} file is corrupted or invalid: {archive_path}"
        ) from exc
    except OSError as exc:
        if "invalid data stream" in str(exc).lower():
            raise CorruptedArchiveError(
                f"{fmt_name} file is corrupted or invalid: {archive_path}"
            ) from exc
        raise _translate_os_error(exc, archive_path) from exc


def extract_gzip(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract a standalone .gz file with a 1 MiB streaming buffer."""
    del password
    _extract_single_compressed(
        archive_path,
        session,
        lambda p, m: cast(BinaryIO, gzip.open(p, m)),
        (".gz",),
        "GZIP",
    )


def extract_bz2(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract a standalone .bz2 file with a 1 MiB streaming buffer."""
    del password
    _extract_single_compressed(
        archive_path,
        session,
        lambda p, m: cast(BinaryIO, bz2.open(p, m)),
        (".bz2",),
        "BZ2",
    )


def extract_xz(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract a standalone .xz file with a 1 MiB streaming buffer."""
    del password
    _extract_single_compressed(
        archive_path,
        session,
        lambda p, m: cast(BinaryIO, lzma.open(p, m)),
        (".xz",),
        "XZ",
    )


def extract_lzma(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract a standalone .lzma file with a 1 MiB streaming buffer."""
    del password
    _extract_single_compressed(
        archive_path,
        session,
        lambda p, m: cast(BinaryIO, lzma.open(p, m)),
        (".lzma",),
        "LZMA",
    )


def extract_zst(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract a standalone .zst file using Python 3.14+ compression.zstd."""
    del password
    zstd_open = _import_zstd_open()
    _extract_single_compressed(
        archive_path,
        session,
        lambda p, m: zstd_open(p, m),
        (".zst",),
        "ZSTD",
    )

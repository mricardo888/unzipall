"""Optional pure-Python backends (used only when user installs extras)."""

from __future__ import annotations

import importlib
import importlib.util
import lzma
import shutil
import tempfile
from pathlib import Path
from typing import Optional

from ..exceptions import (
    ArchiveExtractionError,
    CorruptedArchiveError,
    InvalidPasswordError,
    PasswordRequiredError,
    UnsupportedFormatError,
)
from ..safety import ExtractionSession, validate_relative_path


def has_py7zr() -> bool:
    """Return True if the optional `py7zr` package is importable."""
    return importlib.util.find_spec("py7zr") is not None


def is_7z_file(archive_path: Path) -> bool:
    """Return True when `py7zr` is installed and recognizes `archive_path` as 7z."""
    if not has_py7zr():
        return False
    try:
        py7zr = importlib.import_module("py7zr")
        return bool(py7zr.is_7zfile(archive_path))
    except Exception:
        return False


def extract_7z_py7zr(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract a 7Z archive using optional py7zr (>=1.1.3) via private staging."""
    if not has_py7zr():
        raise UnsupportedFormatError(
            "7Z extraction requires 7-Zip/bsdtar CLI or `pip install unzipall[7z]`"
        )

    py7zr = importlib.import_module("py7zr")
    stage_dir = Path(tempfile.mkdtemp(prefix=".unzipall_tmp_", dir=session.root_real))
    try:
        try:
            with py7zr.SevenZipFile(
                archive_path, mode="r", password=password
            ) as archive:
                infos = archive.list()
                total_uncompressed = 0
                for info in infos:
                    validate_relative_path(info.filename, session.policy)
                    if not getattr(info, "is_directory", False):
                        total_uncompressed += max(
                            int(getattr(info, "uncompressed", 0) or 0), 0
                        )
                session.check_declared_totals(total_uncompressed, len(infos))
                session.precheck_conflicts(
                    info.filename
                    for info in infos
                    if not getattr(info, "is_directory", False)
                )
                archive.extractall(path=stage_dir)
        except ArchiveExtractionError:
            raise
        except py7zr.PasswordRequired as exc:
            raise PasswordRequiredError(
                f"7Z archive requires a password: {archive_path}"
            ) from exc
        except py7zr.Bad7zFile as exc:
            msg = str(exc).lower()
            if "password" in msg or (password and "invalid block data" in msg):
                if password:
                    raise InvalidPasswordError(
                        f"Invalid password for 7Z archive: {archive_path}"
                    ) from exc
                raise PasswordRequiredError(
                    f"7Z archive requires a password: {archive_path}"
                ) from exc
            raise CorruptedArchiveError(
                f"7Z archive is corrupted or invalid: {archive_path}"
            ) from exc
        except Exception as exc:
            cls_name = type(exc).__name__.lower()
            msg = str(exc).lower()
            if "wrongpassword" in cls_name or "bad password" in msg:
                raise InvalidPasswordError(
                    f"Invalid password for 7Z archive: {archive_path}"
                ) from exc
            if "passwordrequired" in cls_name or "password required" in msg:
                raise PasswordRequiredError(
                    f"7Z archive requires a password: {archive_path}"
                ) from exc
            if isinstance(exc, lzma.LZMAError) and password:
                raise InvalidPasswordError(
                    f"Invalid password or corrupted 7Z archive: {archive_path}"
                ) from exc
            if "lzma" in cls_name or "corrupt" in msg or "crc" in msg:
                raise CorruptedArchiveError(
                    f"7Z archive is corrupted or invalid: {archive_path}"
                ) from exc
            raise CorruptedArchiveError(
                f"7Z extraction failed for {archive_path}: {exc}"
            ) from exc

        session.stage_and_commit(stage_dir)
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)

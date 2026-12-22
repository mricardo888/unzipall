"""Hardened subprocess runner for external CLI tools (replaces patool/rarfile)."""

from __future__ import annotations

import functools
import os
import shutil
import subprocess  # nosec B404
import sys
import tempfile
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Optional

from ..exceptions import (
    ArchiveExtractionError,
    CorruptedArchiveError,
    DiskSpaceError,
    ExtractionPermissionError,
    InvalidPasswordError,
    PasswordRequiredError,
    UnsupportedFormatError,
)
from ..safety import ExtractionSession
from .optional import extract_7z_py7zr, has_py7zr, is_7z_file
from .stdlib import extract_zip

DEFAULT_SUBPROCESS_TIMEOUT = 300

_7Z_CANDIDATES = ("7zz", "7z", "7za", "7zr")
_UNRAR_CANDIDATES = ("unrar", "unar")


@functools.cache
def find_7z() -> Optional[str]:
    """Locate an absolute path to a 7-Zip executable."""
    for name in _7Z_CANDIDATES:
        path = shutil.which(name)
        if path:
            return os.path.abspath(path)
    if sys.platform == "win32":
        for candidate in (
            r"C:\Program Files\7-Zip\7z.exe",
            r"C:\Program Files (x86)\7-Zip\7z.exe",
        ):
            if os.path.isfile(candidate):
                return candidate
    return None


@functools.cache
def find_bsdtar() -> Optional[str]:
    """Locate an absolute path to bsdtar (never GNU tar)."""
    path = shutil.which("bsdtar")
    if path:
        return os.path.abspath(path)
    tar_path = shutil.which("tar")
    if tar_path:
        abs_tar = os.path.abspath(tar_path)
        try:
            proc = subprocess.run(  # nosec B603
                [abs_tar, "--version"],
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                shell=False,
                timeout=5,
                check=False,
            )
            banner = f"{proc.stdout}\n{proc.stderr}".lower()
            if "bsdtar" in banner or "libarchive" in banner:
                return abs_tar
        except (OSError, subprocess.SubprocessError):
            return None
    return None


@functools.cache
def find_unrar() -> Optional[str]:
    """Locate an absolute path to unrar or unar."""
    for name in _UNRAR_CANDIDATES:
        path = shutil.which(name)
        if path:
            return os.path.abspath(path)
    return None


@functools.cache
def find_zpaq() -> Optional[str]:
    """Locate an absolute path to zpaq."""
    path = shutil.which("zpaq")
    return os.path.abspath(path) if path else None


@functools.cache
def find_msiexec() -> Optional[str]:
    """Locate an absolute path to msiexec on Windows."""
    if sys.platform != "win32":
        return None
    path = shutil.which("msiexec")  # type: ignore[unreachable]
    return os.path.abspath(path) if path else None


def _classify_cli_error(
    tool_name: str,
    returncode: int,
    stdout: str,
    stderr: str,
    archive_path: Path,
    password: Optional[str],
) -> ArchiveExtractionError:
    combined = f"{stdout}\n{stderr}".lower()
    if any(
        needle in combined
        for needle in (
            "wrong password",
            "incorrect password",
            "bad password",
            "checksum error in the encrypted file",
            "can not open encrypted archive. wrong password",
            "wrong password?",
        )
    ):
        if password:
            return InvalidPasswordError(f"Invalid password for archive: {archive_path}")
        return PasswordRequiredError(f"Archive requires a password: {archive_path}")

    if any(
        needle in combined
        for needle in (
            "password",
            "encrypted",
            "passphrase",
        )
    ):
        if password:
            return InvalidPasswordError(f"Invalid password for archive: {archive_path}")
        return PasswordRequiredError(f"Archive requires a password: {archive_path}")

    if any(needle in combined for needle in ("no space left", "disk full")):
        return DiskSpaceError(f"Insufficient disk space extracting: {archive_path}")

    if "permission denied" in combined:
        return ExtractionPermissionError(
            f"Permission denied extracting: {archive_path}"
        )

    if any(
        needle in combined
        for needle in (
            "cannot open the file as archive",
            "can not open the file as archive",
            "is not archive",
            "unrecognized archive format",
            "unsupported method",
            "unsupported format",
        )
    ):
        return CorruptedArchiveError(
            f"Archive is corrupted or not supported by {tool_name}: {archive_path}"
        )

    detail = (stderr or stdout).strip().splitlines()
    summary = detail[-1] if detail else f"exit code {returncode}"
    return CorruptedArchiveError(
        f"{tool_name} failed extracting {archive_path}: {summary}"
    )


def _run_tool(
    cmd: list[str],
    tool_label: str,
    archive_path: Path,
    password: Optional[str],
    timeout: int,
) -> None:
    try:
        proc = subprocess.run(  # nosec B603
            cmd,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            shell=False,
            cwd=None,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise CorruptedArchiveError(
            f"{tool_label} timed out after {timeout}s extracting {archive_path}"
        ) from exc
    except OSError as exc:
        raise ExtractionPermissionError(
            f"Failed to execute {tool_label}: {exc}"
        ) from exc

    if proc.returncode != 0:
        raise _classify_cli_error(
            tool_label,
            proc.returncode,
            proc.stdout or "",
            proc.stderr or "",
            archive_path,
            password,
        )


def _extract_staged(
    cmd_builder: Callable[[Path], tuple[str, list[str]]],
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str],
    timeout: int,
) -> None:
    stage_dir = Path(tempfile.mkdtemp(prefix=".unzipall_tmp_", dir=session.root_real))
    try:
        tool_label, cmd = cmd_builder(stage_dir)
        _run_tool(cmd, tool_label, archive_path, password, timeout)
        session.stage_and_commit(stage_dir)
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)


def _7z_command(
    tool_path: str, archive_abs: str, password: Optional[str], stage_dir: Path
) -> tuple[str, list[str]]:
    pw_arg = f"-p{password}" if password is not None else "-p"
    return (
        Path(tool_path).name,
        [
            tool_path,
            "x",
            "-y",
            "-bb0",
            "-bso0",
            f"-o{stage_dir}",
            pw_arg,
            "--",
            archive_abs,
        ],
    )


def _bsdtar_command(
    tool_path: str, archive_abs: str, password: Optional[str], stage_dir: Path
) -> tuple[str, list[str]]:
    del password
    return (
        Path(tool_path).name,
        [tool_path, "-xf", archive_abs, "-C", str(stage_dir)],
    )


def _unrar_command(
    tool_path: str, archive_abs: str, password: Optional[str], stage_dir: Path
) -> tuple[str, list[str]]:
    exe_name = Path(tool_path).name.lower()
    if exe_name.startswith("unar"):
        pw_args = ["-password", password if password is not None else ""]
        return (
            Path(tool_path).name,
            [
                tool_path,
                "-quiet",
                "-force-overwrite",
                "-output-directory",
                str(stage_dir),
                *pw_args,
                "--",
                archive_abs,
            ],
        )
    pw_arg = f"-p{password}" if password is not None else "-p-"
    return (
        Path(tool_path).name,
        [
            tool_path,
            "x",
            "-y",
            "-o+",
            pw_arg,
            "--",
            archive_abs,
            f"{stage_dir}{os.sep}",
        ],
    )


def _msiexec_command(
    tool_path: str, archive_abs: str, stage_dir: Path
) -> tuple[str, list[str]]:
    return (
        "msiexec",
        [tool_path, "/a", archive_abs, "/qn", f"TARGETDIR={stage_dir}"],
    )


def _zpaq_command(
    tool_path: str, archive_abs: str, stage_dir: Path
) -> tuple[str, list[str]]:
    return (
        "zpaq",
        [tool_path, "x", archive_abs, "-to", str(stage_dir)],
    )


def has_format_tool(fmt_ext: str) -> bool:
    """Return True if at least one backend is available for an external format."""
    if fmt_ext in (".7z", ".cb7"):
        return has_py7zr() or find_7z() is not None or find_bsdtar() is not None
    if fmt_ext in (".rar", ".cbr"):
        return (
            find_unrar() is not None
            or find_7z() is not None
            or find_bsdtar() is not None
        )
    if fmt_ext in (".cab", ".lzh", ".lha", ".udf"):
        return find_7z() is not None or find_bsdtar() is not None
    if fmt_ext in (".arj", ".chm", ".wim", ".vhd", ".cso"):
        return find_7z() is not None
    if fmt_ext == ".zpaq":
        return find_7z() is not None or find_zpaq() is not None
    if fmt_ext == ".msi":
        return find_7z() is not None or find_msiexec() is not None
    if fmt_ext == ".exe":
        return True  # Always able to probe ZIP-SFX via stdlib zipfile
    return False


def extract_7z(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
    timeout: int = DEFAULT_SUBPROCESS_TIMEOUT,
) -> None:
    """Extract .7z/.cb7 preferring optional py7zr (in-process), then 7z, then bsdtar."""
    if has_py7zr():
        extract_7z_py7zr(archive_path, session, password)
        return

    archive_abs = str(archive_path.resolve())
    tool_7z = find_7z()
    if tool_7z is not None:
        _extract_staged(
            lambda stage: _7z_command(tool_7z, archive_abs, password, stage),
            archive_path,
            session,
            password,
            timeout,
        )
        return

    tool_bsdtar = find_bsdtar()
    if tool_bsdtar is not None and not password:
        _extract_staged(
            lambda stage: _bsdtar_command(tool_bsdtar, archive_abs, password, stage),
            archive_path,
            session,
            password,
            timeout,
        )
        return

    if tool_bsdtar is not None and password:
        raise UnsupportedFormatError(
            "Password-protected 7Z extraction requires 7-Zip or "
            "`pip install unzipall[7z]`"
        )

    raise UnsupportedFormatError(
        "7Z support requires 7-Zip (7zz/7z), bsdtar, or `pip install unzipall[7z]`"
    )


def extract_rar(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
    timeout: int = DEFAULT_SUBPROCESS_TIMEOUT,
) -> None:
    """Extract .rar/.cbr using unrar/unar, 7z, or bsdtar directly."""
    archive_abs = str(archive_path.resolve())
    tool_unrar = find_unrar()
    if tool_unrar is not None:
        _extract_staged(
            lambda stage: _unrar_command(tool_unrar, archive_abs, password, stage),
            archive_path,
            session,
            password,
            timeout,
        )
        return

    tool_7z = find_7z()
    if tool_7z is not None:
        _extract_staged(
            lambda stage: _7z_command(tool_7z, archive_abs, password, stage),
            archive_path,
            session,
            password,
            timeout,
        )
        return

    tool_bsdtar = find_bsdtar()
    if tool_bsdtar is not None and not password:
        _extract_staged(
            lambda stage: _bsdtar_command(tool_bsdtar, archive_abs, password, stage),
            archive_path,
            session,
            password,
            timeout,
        )
        return

    raise UnsupportedFormatError(
        "RAR extraction requires unrar, unar, 7-Zip (7zz/7z), or bsdtar"
    )


def extract_exe(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
    timeout: int = DEFAULT_SUBPROCESS_TIMEOUT,
) -> None:
    """Extract self-extracting EXE archives (ZIP-SFX, 7z-SFX, or CLI)."""
    if zipfile.is_zipfile(archive_path):
        extract_zip(archive_path, session, password)
        return
    if is_7z_file(archive_path):
        extract_7z_py7zr(archive_path, session, password)
        return
    archive_abs = str(archive_path.resolve())
    tool_7z = find_7z()
    if tool_7z is not None:
        _extract_staged(
            lambda stage: _7z_command(tool_7z, archive_abs, password, stage),
            archive_path,
            session,
            password,
            timeout,
        )
        return
    tool_unrar = find_unrar()
    if tool_unrar is not None:
        _extract_staged(
            lambda stage: _unrar_command(tool_unrar, archive_abs, password, stage),
            archive_path,
            session,
            password,
            timeout,
        )
        return
    raise UnsupportedFormatError(
        "EXE extraction requires a ZIP-SFX archive, 7-Zip, or unrar"
    )


def extract_external(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str],
    fmt_ext: str,
    timeout: int = DEFAULT_SUBPROCESS_TIMEOUT,
) -> None:
    """Extract external/container formats using installed CLI tools."""
    archive_abs = str(archive_path.resolve())
    tool_7z = find_7z()
    tool_bsdtar = find_bsdtar()

    if fmt_ext in (".7z", ".cb7"):
        extract_7z(archive_path, session, password, timeout=timeout)
        return
    if fmt_ext in (".rar", ".cbr"):
        extract_rar(archive_path, session, password, timeout=timeout)
        return
    if fmt_ext == ".exe":
        extract_exe(archive_path, session, password, timeout=timeout)
        return

    if fmt_ext == ".msi":
        if tool_7z is not None:
            _extract_staged(
                lambda stage: _7z_command(tool_7z, archive_abs, password, stage),
                archive_path,
                session,
                password,
                timeout,
            )
            return
        msiexec = find_msiexec()
        if msiexec is not None:
            _extract_staged(
                lambda stage: _msiexec_command(msiexec, archive_abs, stage),
                archive_path,
                session,
                password,
                timeout,
            )
            return
        raise UnsupportedFormatError(
            "MSI extraction requires 7-Zip or msiexec (Windows)"
        )

    if fmt_ext == ".zpaq":
        if tool_7z is not None:
            _extract_staged(
                lambda stage: _7z_command(tool_7z, archive_abs, password, stage),
                archive_path,
                session,
                password,
                timeout,
            )
            return
        zpaq = find_zpaq()
        if zpaq is not None:
            _extract_staged(
                lambda stage: _zpaq_command(zpaq, archive_abs, stage),
                archive_path,
                session,
                password,
                timeout,
            )
            return
        raise UnsupportedFormatError("ZPAQ extraction requires 7-Zip or zpaq")

    if fmt_ext in (".cab", ".lzh", ".lha", ".udf", ".iso", ".deb", ".rpm"):
        if tool_7z is not None:
            _extract_staged(
                lambda stage: _7z_command(tool_7z, archive_abs, password, stage),
                archive_path,
                session,
                password,
                timeout,
            )
            return
        if tool_bsdtar is not None:
            _extract_staged(
                lambda stage: _bsdtar_command(
                    tool_bsdtar, archive_abs, password, stage
                ),
                archive_path,
                session,
                password,
                timeout,
            )
            return
        raise UnsupportedFormatError(
            f"{fmt_ext} extraction requires 7-Zip (7zz/7z) or bsdtar"
        )

    if fmt_ext in (".arj", ".chm", ".wim", ".vhd", ".cso"):
        if tool_7z is not None:
            _extract_staged(
                lambda stage: _7z_command(tool_7z, archive_abs, password, stage),
                archive_path,
                session,
                password,
                timeout,
            )
            return
        raise UnsupportedFormatError(f"{fmt_ext} extraction requires 7-Zip (7zz/7z)")

    raise UnsupportedFormatError(f"Unsupported archive format: {fmt_ext}")

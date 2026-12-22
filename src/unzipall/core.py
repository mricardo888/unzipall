"""Universal Archive Extractor core dispatcher."""

from __future__ import annotations

import importlib
import logging
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, Union

from .detect import detect_format
from .exceptions import (
    ArchiveExtractionError,
    ArchiveTooLargeError,
    CorruptedArchiveError,
    DiskSpaceError,
    ExtractionPermissionError,
    FileConflictError,
    InvalidPasswordError,
    PasswordRequiredError,
    UnsafeArchiveError,
    UnsupportedFormatError,
)
from .safety import (
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_RATIO,
    DEFAULT_MAX_TOTAL_SIZE,
    ExtractionSession,
    SafetyPolicy,
)

logger = logging.getLogger("unzipall")
logger.addHandler(logging.NullHandler())

_DEFAULT_TIMEOUT = 300


@dataclass(frozen=True)
class _FormatSpec:
    module: str
    func: str
    kind: str = "builtin"  # "builtin", "zstd", "external"


_FORMAT_REGISTRY: dict[str, _FormatSpec] = {
    # Pure-stdlib ZIP family
    ".zip": _FormatSpec("stdlib", "extract_zip"),
    ".jar": _FormatSpec("stdlib", "extract_zip"),
    ".war": _FormatSpec("stdlib", "extract_zip"),
    ".ear": _FormatSpec("stdlib", "extract_zip"),
    ".apk": _FormatSpec("stdlib", "extract_zip"),
    ".epub": _FormatSpec("stdlib", "extract_zip"),
    ".cbz": _FormatSpec("stdlib", "extract_zip"),
    # Pure-stdlib TAR family
    ".tar": _FormatSpec("stdlib", "extract_tar"),
    ".cbt": _FormatSpec("stdlib", "extract_tar"),
    ".tar.gz": _FormatSpec("stdlib", "extract_tar"),
    ".tgz": _FormatSpec("stdlib", "extract_tar"),
    ".tar.bz2": _FormatSpec("stdlib", "extract_tar"),
    ".tbz2": _FormatSpec("stdlib", "extract_tar"),
    ".tar.xz": _FormatSpec("stdlib", "extract_tar"),
    ".txz": _FormatSpec("stdlib", "extract_tar"),
    ".tar.lzma": _FormatSpec("stdlib", "extract_tar"),
    ".tlz": _FormatSpec("stdlib", "extract_tar"),
    # Pure-stdlib single-file compression
    ".gz": _FormatSpec("stdlib", "extract_gzip"),
    ".bz2": _FormatSpec("stdlib", "extract_bz2"),
    ".xz": _FormatSpec("stdlib", "extract_xz"),
    ".lzma": _FormatSpec("stdlib", "extract_lzma"),
    # Pure-Python UNIX compress (LZW)
    ".z": _FormatSpec("lzw", "extract_z"),
    ".tar.z": _FormatSpec("lzw", "extract_tar_z"),
    ".taz": _FormatSpec("lzw", "extract_tar_z"),
    # Pure-stdlib Python 3.14+ ZSTD
    ".zst": _FormatSpec("stdlib", "extract_zst", kind="zstd"),
    ".tar.zst": _FormatSpec("stdlib", "extract_tar_zst", kind="zstd"),
    ".tzst": _FormatSpec("stdlib", "extract_tar_zst", kind="zstd"),
    # Pure-stdlib container readers (no libarchive-c / pycdlib / patool)
    ".cpio": _FormatSpec("cpio", "extract_cpio"),
    ".ar": _FormatSpec("ar", "extract_ar"),
    ".deb": _FormatSpec("ar", "extract_ar"),
    ".rpm": _FormatSpec("rpm", "extract_rpm"),
    ".iso": _FormatSpec("iso9660", "extract_iso"),
    ".xar": _FormatSpec("xar", "extract_xar"),
    ".pkg": _FormatSpec("xar", "extract_xar"),
    # External CLI / optional py7zr
    ".7z": _FormatSpec("external", "extract_7z", kind="external"),
    ".cb7": _FormatSpec("external", "extract_7z", kind="external"),
    ".rar": _FormatSpec("external", "extract_rar", kind="external"),
    ".cbr": _FormatSpec("external", "extract_rar", kind="external"),
    ".exe": _FormatSpec("external", "extract_exe", kind="external"),
    ".cab": _FormatSpec("external", "extract_external", kind="external"),
    ".chm": _FormatSpec("external", "extract_external", kind="external"),
    ".arj": _FormatSpec("external", "extract_external", kind="external"),
    ".lzh": _FormatSpec("external", "extract_external", kind="external"),
    ".lha": _FormatSpec("external", "extract_external", kind="external"),
    ".wim": _FormatSpec("external", "extract_external", kind="external"),
    ".vhd": _FormatSpec("external", "extract_external", kind="external"),
    ".udf": _FormatSpec("external", "extract_external", kind="external"),
    ".zpaq": _FormatSpec("external", "extract_external", kind="external"),
    ".cso": _FormatSpec("external", "extract_external", kind="external"),
    ".msi": _FormatSpec("external", "extract_external", kind="external"),
}

_BackendFn = Callable[..., None]


class ArchiveExtractor:
    """Universal archive extractor with zero required third-party dependencies."""

    def __init__(
        self,
        verbose: bool = False,
        *,
        overwrite: bool = False,
        max_total_size: int = DEFAULT_MAX_TOTAL_SIZE,
        max_ratio: float = DEFAULT_MAX_RATIO,
        max_files: int = DEFAULT_MAX_FILES,
        max_depth: int = DEFAULT_MAX_DEPTH,
        keep_partial: bool = False,
        timeout: int = _DEFAULT_TIMEOUT,
        enforce_windows_names: Optional[bool] = None,
    ) -> None:
        self.verbose = verbose
        self.timeout = timeout
        self.policy = SafetyPolicy(
            overwrite=overwrite,
            max_total_size=max_total_size,
            max_ratio=max_ratio,
            max_files=max_files,
            max_depth=max_depth,
            keep_partial=keep_partial,
            enforce_windows_names=(
                (sys.platform == "win32")
                if enforce_windows_names is None
                else enforce_windows_names
            ),
        )
        self.logger = logger
        if verbose:
            self.logger.setLevel(logging.INFO)
            has_active_handler = any(
                not isinstance(h, logging.NullHandler) for h in self.logger.handlers
            ) or any(
                not isinstance(h, logging.NullHandler)
                for h in logging.getLogger().handlers
            )
            if not has_active_handler:
                handler = logging.StreamHandler()
                handler.setFormatter(
                    logging.Formatter(
                        "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
                    )
                )
                setattr(handler, "_unzipall_auto", True)
                self.logger.addHandler(handler)

    def _is_format_available(self, fmt_ext: str, spec: _FormatSpec) -> bool:
        if spec.kind == "builtin":
            return True
        if spec.kind == "zstd":
            stdlib_mod = importlib.import_module(".backends.stdlib", __package__)
            return bool(stdlib_mod.has_stdlib_zstd())
        external_mod = importlib.import_module(".backends.external", __package__)
        return bool(external_mod.has_format_tool(fmt_ext))

    def _resolve_handler(self, spec: _FormatSpec) -> _BackendFn:
        mod = importlib.import_module(f".backends.{spec.module}", __package__)
        handler: _BackendFn = getattr(mod, spec.func)
        return handler

    def _build_policy(
        self,
        *,
        overwrite: Optional[bool] = None,
        max_total_size: Optional[int] = None,
        max_ratio: Optional[float] = None,
        max_files: Optional[int] = None,
        keep_partial: Optional[bool] = None,
    ) -> SafetyPolicy:
        if (
            overwrite is None
            and max_total_size is None
            and max_ratio is None
            and max_files is None
            and keep_partial is None
        ):
            return self.policy
        return SafetyPolicy(
            overwrite=self.policy.overwrite if overwrite is None else overwrite,
            max_total_size=(
                self.policy.max_total_size if max_total_size is None else max_total_size
            ),
            max_ratio=self.policy.max_ratio if max_ratio is None else max_ratio,
            max_files=self.policy.max_files if max_files is None else max_files,
            max_depth=self.policy.max_depth,
            keep_partial=(
                self.policy.keep_partial if keep_partial is None else keep_partial
            ),
            enforce_windows_names=self.policy.enforce_windows_names,
        )

    def extract(
        self,
        archive_path: Union[str, Path],
        extract_to: Union[str, Path],
        password: Optional[str] = None,
        *,
        overwrite: Optional[bool] = None,
        max_total_size: Optional[int] = None,
        max_ratio: Optional[float] = None,
        max_files: Optional[int] = None,
        keep_partial: Optional[bool] = None,
    ) -> bool:
        """Extract an archive to `extract_to`.

        Returns True on success and always raises a typed ArchiveExtractionError
        subclass on failure (never returns False).
        """
        src = Path(archive_path)
        dest = Path(extract_to)

        if not src.exists():
            raise ArchiveExtractionError(f"Archive file not found: {src}")
        if not src.is_file():
            raise ArchiveExtractionError(f"Archive path is not a file: {src}")

        fmt_ext = detect_format(src)
        spec = _FORMAT_REGISTRY.get(fmt_ext)
        if spec is None:
            raise UnsupportedFormatError(f"Unsupported archive format: {fmt_ext!r}")

        policy = self._build_policy(
            overwrite=overwrite,
            max_total_size=max_total_size,
            max_ratio=max_ratio,
            max_files=max_files,
            keep_partial=keep_partial,
        )
        archive_size = src.stat().st_size

        self.logger.info("Extracting %s (%s) to %s", src, fmt_ext, dest)

        handler = self._resolve_handler(spec)
        session = ExtractionSession(dest, archive_size, policy=policy)
        with session:
            if spec.func == "extract_external":
                handler(src, session, password, fmt_ext, timeout=self.timeout)
            elif spec.module == "external":
                handler(src, session, password, timeout=self.timeout)
            else:
                handler(src, session, password)
        return True

    def list_supported_formats(self) -> list[str]:
        """Return sorted archive extensions supported in the current environment."""
        return sorted(
            fmt
            for fmt, spec in _FORMAT_REGISTRY.items()
            if self._is_format_available(fmt, spec)
        )

    def is_supported(self, file_path: Union[str, Path]) -> bool:
        """Return True if `file_path`'s detected format is currently supported."""
        try:
            fmt_ext = detect_format(Path(file_path))
            spec = _FORMAT_REGISTRY.get(fmt_ext)
            if spec is None:
                return False
            return self._is_format_available(fmt_ext, spec)
        except Exception:
            return False

    def get_available_features(self) -> dict[str, bool]:
        """Report available optional extras and external CLI tools."""
        external_mod = importlib.import_module(".backends.external", __package__)
        optional_mod = importlib.import_module(".backends.optional", __package__)
        stdlib_mod = importlib.import_module(".backends.stdlib", __package__)
        return {
            "py7zr": bool(optional_mod.has_py7zr()),
            "7z_command": external_mod.find_7z() is not None,
            "bsdtar_command": external_mod.find_bsdtar() is not None,
            "unrar_command": external_mod.find_unrar() is not None,
            "zpaq_command": external_mod.find_zpaq() is not None,
            "msiexec_command": external_mod.find_msiexec() is not None,
            "stdlib_zstd": bool(stdlib_mod.has_stdlib_zstd()),
        }


__all__ = [
    "ArchiveExtractor",
    "ArchiveExtractionError",
    "UnsupportedFormatError",
    "CorruptedArchiveError",
    "PasswordRequiredError",
    "InvalidPasswordError",
    "ExtractionPermissionError",
    "DiskSpaceError",
    "UnsafeArchiveError",
    "ArchiveTooLargeError",
    "FileConflictError",
]

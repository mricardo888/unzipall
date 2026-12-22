"""Universal Archive Extractor Library."""

from __future__ import annotations

from typing import TYPE_CHECKING, Optional, Union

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

if TYPE_CHECKING:
    from pathlib import Path

    from .core import ArchiveExtractor

    __version__: str

__author__ = "mricardo"
__email__ = "ricardo.lee.cm@gmail.com"

_default_extractor: Optional[ArchiveExtractor] = None


def __getattr__(name: str) -> object:
    if name == "ArchiveExtractor":
        from .core import ArchiveExtractor as _ArchiveExtractor

        return _ArchiveExtractor
    if name == "__version__":
        from importlib.metadata import PackageNotFoundError, version

        try:
            return version("unzipall")
        except PackageNotFoundError:
            return "0.0.0"
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _get_default_extractor(verbose: bool = False) -> ArchiveExtractor:
    global _default_extractor
    if _default_extractor is None or _default_extractor.verbose != verbose:
        from .core import ArchiveExtractor as _ArchiveExtractor

        _default_extractor = _ArchiveExtractor(verbose=verbose)
    return _default_extractor


def _default_output_dir(archive_path: Path) -> Path:
    from .detect import COMPOUND_EXTENSIONS

    name_lower = archive_path.name.lower()
    for ext in COMPOUND_EXTENSIONS:
        if name_lower.endswith(ext) and len(archive_path.name) > len(ext):
            return archive_path.parent / archive_path.name[: -len(ext)]
    return archive_path.parent / archive_path.stem


def extract(
    archive_path: Union[str, Path],
    extract_to: Union[str, Path, None] = None,
    password: Optional[str] = None,
    verbose: bool = False,
    *,
    overwrite: bool = False,
    max_total_size: Optional[int] = None,
    max_ratio: Optional[float] = None,
    max_files: Optional[int] = None,
    keep_partial: bool = False,
) -> bool:
    """Extract an archive to `extract_to` (default: sibling directory named after stem).

    Returns True on success and raises an ArchiveExtractionError subclass on failure.
    """
    from pathlib import Path as _Path

    extractor = _get_default_extractor(verbose=verbose)
    dest = (
        _default_output_dir(_Path(archive_path))
        if extract_to is None
        else _Path(extract_to)
    )
    return extractor.extract(
        archive_path,
        dest,
        password=password,
        overwrite=overwrite,
        max_total_size=max_total_size,
        max_ratio=max_ratio,
        max_files=max_files,
        keep_partial=keep_partial,
    )


def list_supported_formats() -> list[str]:
    """Return sorted archive extensions supported in the current environment."""
    return _get_default_extractor().list_supported_formats()


def is_supported(file_path: Union[str, Path]) -> bool:
    """Return True if the archive format for `file_path` is supported."""
    return _get_default_extractor().is_supported(file_path)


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
    "extract",
    "list_supported_formats",
    "is_supported",
    "__version__",
]

"""Custom exceptions for the unzipall library."""

from __future__ import annotations


class ArchiveExtractionError(Exception):
    """Base exception for archive extraction errors."""


class UnsupportedFormatError(ArchiveExtractionError):
    """Raised when an archive format or required backend is not supported."""


class CorruptedArchiveError(ArchiveExtractionError):
    """Raised when an archive is corrupted, truncated, or invalid."""


class PasswordRequiredError(ArchiveExtractionError):
    """Raised when an archive requires a password but none was provided."""


class InvalidPasswordError(ArchiveExtractionError):
    """Raised when the provided password is incorrect."""


class ExtractionPermissionError(ArchiveExtractionError):
    """Raised when extraction fails due to filesystem permission issues."""


class DiskSpaceError(ArchiveExtractionError):
    """Raised when extraction fails due to insufficient disk space."""


class UnsafeArchiveError(ArchiveExtractionError):
    """Raised when an archive contains unsafe paths, links, or entries."""


class ArchiveTooLargeError(ArchiveExtractionError):
    """Raised when an archive exceeds configured size, ratio, or count limits."""


class FileConflictError(ArchiveExtractionError):
    """Raised when a destination path already exists and overwrite is disabled."""


__all__ = [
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

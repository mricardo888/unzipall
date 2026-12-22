"""Centralized security enforcement for all archive extraction backends."""

from __future__ import annotations

import errno
import os
import posixpath
import shutil
import stat
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Optional

from .exceptions import (
    ArchiveTooLargeError,
    DiskSpaceError,
    ExtractionPermissionError,
    FileConflictError,
    UnsafeArchiveError,
)

DEFAULT_MAX_TOTAL_SIZE = 10 * (1 << 30)  # 10 GiB
DEFAULT_MAX_RATIO = 1000.0
RATIO_MIN_BYTES = 1 << 20  # 1 MiB threshold before ratio checks trigger
DEFAULT_MAX_FILES = 100_000
DEFAULT_MAX_DEPTH = 64
COPY_BUFSIZE = 1 << 20  # 1 MiB for single-file streams
MULTI_COPY_BUFSIZE = 262_144  # 256 KiB for multi-member archives
SAFE_FILE_MODE_MASK = 0o755  # Strip setuid/setgid/sticky/group-write/other-write

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_WINDOWS_INVALID_CHARS = frozenset('<>:"|?*')


@dataclass(frozen=True)
class SafetyPolicy:
    """Limits and policies applied to every extraction session."""

    overwrite: bool = False
    max_total_size: int = DEFAULT_MAX_TOTAL_SIZE
    max_ratio: float = DEFAULT_MAX_RATIO
    max_files: int = DEFAULT_MAX_FILES
    max_depth: int = DEFAULT_MAX_DEPTH
    keep_partial: bool = False
    enforce_windows_names: bool = sys.platform == "win32"


def _is_windows_drive_or_unc(path: str) -> bool:
    if path.startswith("//"):
        return True
    return len(path) >= 2 and path[0].isascii() and path[0].isalpha() and path[1] == ":"


def validate_relative_path(raw_name: str, policy: SafetyPolicy) -> tuple[str, ...]:
    """Validate an archive member path and return safe path components.

    Raises UnsafeArchiveError for NUL bytes, absolute paths, drive/UNC prefixes,
    parent directory ('..') components, excessive depth, or reserved Windows names.
    Legitimate names like '..hidden_config' are permitted.
    """
    if "\x00" in raw_name:
        raise UnsafeArchiveError("Archive entry path contains NUL byte")

    normalized = raw_name.replace("\\", "/")
    if normalized.startswith("/") or _is_windows_drive_or_unc(normalized):
        raise UnsafeArchiveError(f"Unsafe absolute archive path: {raw_name!r}")

    parts = tuple(p for p in normalized.split("/") if p and p != ".")
    for part in parts:
        if part == "..":
            raise UnsafeArchiveError(f"Unsafe parent traversal in path: {raw_name!r}")
        if policy.enforce_windows_names:
            if any(ord(ch) < 32 or ch in _WINDOWS_INVALID_CHARS for ch in part):
                raise UnsafeArchiveError(
                    f"Unsafe Windows characters in path: {raw_name!r}"
                )
            if part.endswith((".", " ")):
                raise UnsafeArchiveError(
                    f"Unsafe Windows trailing dot or space in path: {raw_name!r}"
                )
            stem = part.split(".", 1)[0].upper()
            if stem in _WINDOWS_RESERVED_NAMES:
                raise UnsafeArchiveError(f"Reserved Windows name in path: {raw_name!r}")

    if len(parts) > policy.max_depth:
        raise UnsafeArchiveError(
            f"Archive entry exceeds maximum depth ({policy.max_depth}): {raw_name!r}"
        )

    return parts


def _safe_file_mode(mode: Optional[int]) -> int:
    if mode is None:
        return 0o644
    return (mode & SAFE_FILE_MODE_MASK) or 0o600


def _safe_dir_mode(mode: Optional[int]) -> int:
    if mode is None:
        return 0o755
    return (mode & SAFE_FILE_MODE_MASK) | 0o700


def _is_special_stat_mode(st_mode: int) -> bool:
    return (
        stat.S_ISFIFO(st_mode)
        or stat.S_ISSOCK(st_mode)
        or stat.S_ISCHR(st_mode)
        or stat.S_ISBLK(st_mode)
    )


def _is_within_root(root_real: str, candidate_real: str) -> bool:
    try:
        return os.path.commonpath([root_real, candidate_real]) == root_real
    except ValueError:
        return False


class ExtractionSession:
    """Single choke point managing writes, checks, limits, and rollback."""

    def __init__(
        self,
        extract_to: Path,
        archive_size: int,
        policy: Optional[SafetyPolicy] = None,
    ) -> None:
        self.policy = policy if policy is not None else SafetyPolicy()
        self.archive_size = max(archive_size, 0)
        self.root = extract_to
        self.created_root = not extract_to.exists()
        self.root_real = os.path.realpath(str(extract_to))
        self.total_bytes = 0
        self.file_count = 0
        self.created_files: list[str] = []
        self.created_dirs: list[str] = []
        self.known_dirs: set[str] = set()
        self._committed = False

    def __enter__(self) -> ExtractionSession:
        try:
            self.root.mkdir(parents=True, exist_ok=True)
        except PermissionError as exc:
            raise ExtractionPermissionError(
                f"Permission denied creating directory: {self.root}"
            ) from exc
        except OSError as exc:
            if exc.errno == errno.ENOSPC:
                raise DiskSpaceError(f"Insufficient disk space: {self.root}") from exc
            raise ExtractionPermissionError(
                f"Failed to create directory {self.root}: {exc}"
            ) from exc
        self.root_real = os.path.realpath(str(self.root))
        self.known_dirs.add(self.root_real)
        return self

    def __exit__(
        self,
        exc_type: object,
        exc_val: object,
        exc_tb: object,
    ) -> None:
        if exc_type is not None and not self.policy.keep_partial:
            self.rollback()

    def check_disk_space(self, required_bytes: int) -> None:
        """Raise DiskSpaceError if required_bytes exceeds free space on target."""
        if required_bytes <= 0:
            return
        try:
            free = shutil.disk_usage(self.root_real).free
        except OSError:
            return
        if required_bytes > free:
            raise DiskSpaceError(
                f"Insufficient disk space: need {required_bytes} bytes, "
                f"{free} bytes available"
            )

    def _check_ratio(self, total_bytes: int) -> None:
        if self.policy.max_ratio <= 0 or total_bytes <= RATIO_MIN_BYTES:
            return
        denom = max(self.archive_size, 1)
        ratio = total_bytes / denom
        if ratio > self.policy.max_ratio:
            raise ArchiveTooLargeError(
                f"Archive compression ratio {ratio:.1f}:1 exceeds limit "
                f"{self.policy.max_ratio:.1f}:1"
            )

    def check_declared_totals(self, total_uncompressed: int, entry_count: int) -> None:
        """Validate archive-declared totals before extracting any member."""
        if entry_count > self.policy.max_files:
            raise ArchiveTooLargeError(
                f"Archive contains {entry_count} entries, exceeding limit "
                f"{self.policy.max_files}"
            )
        if total_uncompressed > self.policy.max_total_size:
            raise ArchiveTooLargeError(
                f"Archive uncompressed size ({total_uncompressed} bytes) exceeds "
                f"limit ({self.policy.max_total_size} bytes)"
            )
        self._check_ratio(total_uncompressed)
        self.check_disk_space(total_uncompressed)

    def precheck_conflicts(self, rel_paths: Iterable[str]) -> None:
        """Validate paths and raise FileConflictError if any target exists."""
        for raw in rel_paths:
            parts = validate_relative_path(raw, self.policy)
            if not parts or self.policy.overwrite:
                continue
            dest = os.path.join(self.root_real, *parts)
            if os.path.lexists(dest) and not (
                os.path.isdir(dest) and not os.path.islink(dest)
            ):
                raise FileConflictError(f"Destination already exists: {dest}")

    def record_entry(self) -> None:
        """Increment entry count and enforce max_files."""
        self.file_count += 1
        if self.file_count > self.policy.max_files:
            raise ArchiveTooLargeError(
                f"Archive exceeds maximum entry count ({self.policy.max_files})"
            )

    def record_bytes(self, n: int) -> None:
        """Increment extracted byte count and enforce size and ratio limits."""
        if n <= 0:
            return
        self.total_bytes += n
        if self.total_bytes > self.policy.max_total_size:
            raise ArchiveTooLargeError(
                f"Extracted size exceeds limit ({self.policy.max_total_size} bytes)"
            )
        self._check_ratio(self.total_bytes)

    def _ensure_real_inside_root(self, path_str: str) -> str:
        real = os.path.realpath(path_str)
        if not _is_within_root(self.root_real, real):
            raise UnsafeArchiveError(
                f"Resolved path escapes destination directory: {path_str!r}"
            )
        return real

    def _ensure_dirs_for_parts(
        self, dir_parts: tuple[str, ...], mode: Optional[int] = None
    ) -> str:
        cur = self.root_real
        for idx, part in enumerate(dir_parts):
            nxt = os.path.join(cur, part)
            if nxt in self.known_dirs:
                cur = nxt
                continue
            if os.path.islink(nxt):
                raise UnsafeArchiveError(
                    f"Refusing to traverse symlink directory: {nxt!r}"
                )
            if os.path.lexists(nxt):
                if not os.path.isdir(nxt):
                    if not self.policy.overwrite:
                        raise FileConflictError(
                            f"Non-directory exists at directory path: {nxt}"
                        )
                    os.unlink(nxt)
                    dir_mode = (
                        _safe_dir_mode(mode) if idx == len(dir_parts) - 1 else 0o755
                    )
                    os.mkdir(nxt, dir_mode)
                    self.created_dirs.append(nxt)
            else:
                self._ensure_real_inside_root(cur)
                dir_mode = _safe_dir_mode(mode) if idx == len(dir_parts) - 1 else 0o755
                os.mkdir(nxt, dir_mode)
                self.created_dirs.append(nxt)
            self._ensure_real_inside_root(nxt)
            self.known_dirs.add(nxt)
            cur = nxt
        return cur

    def mkdir(self, raw_name: str, mode: Optional[int] = None) -> Optional[Path]:
        """Safely create a directory inside the extraction root."""
        parts = validate_relative_path(raw_name, self.policy)
        if not parts:
            return None
        self.record_entry()
        target = self._ensure_dirs_for_parts(parts, mode=mode)
        return Path(target)

    def _prepare_dest_path(self, parts: tuple[str, ...]) -> tuple[str, str]:
        parent = self._ensure_dirs_for_parts(parts[:-1])
        if parent not in self.known_dirs:
            self._ensure_real_inside_root(parent)
        dest = os.path.join(parent, parts[-1])
        if self.policy.overwrite and os.path.lexists(dest):
            if os.path.isdir(dest) and not os.path.islink(dest):
                raise FileConflictError(f"Cannot overwrite directory with file: {dest}")
            # Unlink before creating so existing symlinks/hardlinks are never followed.
            os.unlink(dest)
        return parent, dest

    def write_stream(
        self,
        raw_name: str,
        src: BinaryIO,
        mode: Optional[int] = None,
        expected_size: Optional[int] = None,
        chunk_size: int = MULTI_COPY_BUFSIZE,
        _validated_parts: Optional[tuple[str, ...]] = None,
    ) -> str:
        """Stream a regular file safely into the extraction root."""
        parts = (
            _validated_parts
            if _validated_parts is not None
            else validate_relative_path(raw_name, self.policy)
        )
        if not parts:
            raise UnsafeArchiveError(f"Invalid empty file path: {raw_name!r}")
        self.record_entry()
        if expected_size is not None and expected_size > 0:
            if self.total_bytes + expected_size > self.policy.max_total_size:
                raise ArchiveTooLargeError(
                    f"Extracted size exceeds limit ({self.policy.max_total_size} bytes)"
                )
            self._check_ratio(self.total_bytes + expected_size)

        _, dest = self._prepare_dest_path(parts)
        safe_mode = _safe_file_mode(mode)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(dest, flags, safe_mode)
        except FileExistsError as exc:
            raise FileConflictError(f"Destination already exists: {dest}") from exc
        except PermissionError as exc:
            raise ExtractionPermissionError(
                f"Permission denied creating file: {dest}"
            ) from exc
        except OSError as exc:
            if exc.errno == errno.ENOSPC:
                raise DiskSpaceError(
                    f"Insufficient disk space writing: {dest}"
                ) from exc
            raise ExtractionPermissionError(
                f"Failed to create file {dest}: {exc}"
            ) from exc

        self.created_files.append(dest)
        try:
            while True:
                buf = src.read(chunk_size)
                if not buf:
                    break
                self.record_bytes(len(buf))
                view = memoryview(buf)
                written = 0
                total = len(view)
                while written < total:
                    written += os.write(fd, view[written:])
        except OSError as exc:
            if exc.errno == errno.ENOSPC:
                raise DiskSpaceError(
                    f"Insufficient disk space writing: {dest}"
                ) from exc
            if exc.errno in (errno.EACCES, errno.EPERM):
                raise ExtractionPermissionError(
                    f"Permission denied writing file: {dest}"
                ) from exc
            raise
        finally:
            os.close(fd)

        if mode is not None and safe_mode != 0o644:
            try:
                os.chmod(dest, safe_mode)
            except OSError:
                pass
        return dest

    def symlink(self, raw_name: str, link_target: str) -> Path:
        """Create a symbolic link only if it stays within the extraction root."""
        parts = validate_relative_path(raw_name, self.policy)
        if not parts:
            raise UnsafeArchiveError(f"Invalid empty symlink path: {raw_name!r}")
        if "\x00" in link_target:
            raise UnsafeArchiveError("Symlink target contains NUL byte")
        target_posix = link_target.replace("\\", "/")
        if (
            os.path.isabs(link_target)
            or target_posix.startswith("/")
            or _is_windows_drive_or_unc(target_posix)
        ):
            raise UnsafeArchiveError(
                f"Absolute symlink target forbidden: {link_target!r}"
            )

        rel_parent = "/".join(parts[:-1])
        combined = posixpath.normpath(posixpath.join(rel_parent, target_posix))
        if combined == ".." or combined.startswith("../") or combined.startswith("/"):
            raise UnsafeArchiveError(
                f"Symlink escapes destination: {raw_name!r} -> {link_target!r}"
            )

        self.record_entry()
        parent, dest = self._prepare_dest_path(parts)
        parent_real = os.path.realpath(parent)
        self._ensure_real_inside_root(os.path.join(parent_real, link_target))

        try:
            os.symlink(link_target, dest)
        except FileExistsError as exc:
            raise FileConflictError(f"Destination already exists: {dest}") from exc
        except OSError as exc:
            raise ExtractionPermissionError(
                f"Failed to create symlink {dest}: {exc}"
            ) from exc
        self.created_files.append(dest)
        return Path(dest)

    def hardlink(self, raw_name: str, target_raw_name: str) -> Path:
        """Create a hardlink only if both link and target stay inside the root."""
        parts = validate_relative_path(raw_name, self.policy)
        target_parts = validate_relative_path(target_raw_name, self.policy)
        if not parts or not target_parts:
            raise UnsafeArchiveError(
                f"Invalid hardlink path: {raw_name!r} -> {target_raw_name!r}"
            )

        target_path = os.path.join(self.root_real, *target_parts)
        target_real = self._ensure_real_inside_root(target_path)
        if not os.path.lexists(target_path):
            raise UnsafeArchiveError(
                f"Hardlink target does not exist inside archive: {target_raw_name!r}"
            )
        if os.path.islink(target_path) or os.path.isdir(target_real):
            raise UnsafeArchiveError(
                f"Unsafe hardlink target type: {target_raw_name!r}"
            )

        self.record_entry()
        _, dest = self._prepare_dest_path(parts)
        try:
            os.link(target_real, dest)
        except FileExistsError as exc:
            raise FileConflictError(f"Destination already exists: {dest}") from exc
        except OSError:
            # Fallback to copy when filesystem does not support hardlinks
            with open(target_real, "rb") as src, open(dest, "wb") as dst:
                while True:
                    buf = src.read(MULTI_COPY_BUFSIZE)
                    if not buf:
                        break
                    self.record_bytes(len(buf))
                    dst.write(buf)
        self.created_files.append(dest)
        return Path(dest)

    def stage_and_commit(self, stage_dir: Path) -> None:
        """Validate all entries in a private staging directory, then move them in."""
        stage_real = os.path.realpath(str(stage_dir))
        dirs_to_create: list[tuple[tuple[str, ...], int]] = []
        entries_to_move: list[tuple[tuple[str, ...], str, os.stat_result, bool]] = []
        total_uncompressed = 0
        count = 0

        for dirpath, dirnames, filenames in os.walk(stage_real, followlinks=False):
            rel_dir = os.path.relpath(dirpath, stage_real)
            dir_parts: tuple[str, ...] = ()
            if rel_dir != ".":
                dir_parts = validate_relative_path(rel_dir, self.policy)
                st_dir = os.lstat(dirpath)
                count += 1
                dirs_to_create.append((dir_parts, st_dir.st_mode))

            for dname in list(dirnames):
                full = os.path.join(dirpath, dname)
                if os.path.islink(full):
                    # os.walk with followlinks=False places symlinked dirs in dirnames
                    dirnames.remove(dname)
                    filenames.append(dname)

            for fname in filenames:
                full = os.path.join(dirpath, fname)
                rel = fname if not dir_parts else "/".join((*dir_parts, fname))
                parts = validate_relative_path(rel, self.policy)
                st = os.lstat(full)
                if _is_special_stat_mode(st.st_mode):
                    raise UnsafeArchiveError(
                        f"Special file forbidden in archive: {rel!r}"
                    )
                is_link = stat.S_ISLNK(st.st_mode)
                if is_link:
                    target = os.readlink(full)
                    if "\x00" in target:
                        raise UnsafeArchiveError(
                            f"Symlink target contains NUL byte: {rel!r}"
                        )
                    target_posix = target.replace("\\", "/")
                    if (
                        os.path.isabs(target)
                        or target_posix.startswith("/")
                        or _is_windows_drive_or_unc(target_posix)
                    ):
                        raise UnsafeArchiveError(
                            f"Absolute symlink target forbidden: {rel!r} -> {target!r}"
                        )
                    rel_parent = "/".join(parts[:-1])
                    norm = posixpath.normpath(posixpath.join(rel_parent, target_posix))
                    if norm == ".." or norm.startswith("../") or norm.startswith("/"):
                        raise UnsafeArchiveError(
                            f"Symlink escapes destination: {rel!r} -> {target!r}"
                        )
                    resolved = os.path.realpath(
                        os.path.join(os.path.dirname(full), target)
                    )
                    if not _is_within_root(stage_real, resolved):
                        raise UnsafeArchiveError(
                            f"Symlink chain escapes destination: {rel!r} -> {target!r}"
                        )
                else:
                    total_uncompressed += st.st_size
                count += 1
                entries_to_move.append((parts, full, st, is_link))

        self.check_declared_totals(total_uncompressed, count)

        if not self.policy.overwrite:
            for parts, _full, _st, _is_link in entries_to_move:
                dest = os.path.join(self.root_real, *parts)
                if os.path.lexists(dest):
                    raise FileConflictError(f"Destination already exists: {dest}")

        for dir_parts, st_mode in dirs_to_create:
            self.record_entry()
            self._ensure_dirs_for_parts(dir_parts, mode=st_mode)

        for parts, full, st, is_link in entries_to_move:
            self.record_entry()
            _, dest = self._prepare_dest_path(parts)
            if is_link:
                target = os.readlink(full)
                try:
                    os.symlink(target, dest)
                except FileExistsError as exc:
                    raise FileConflictError(
                        f"Destination already exists: {dest}"
                    ) from exc
            else:
                safe_mode = _safe_file_mode(st.st_mode)
                try:
                    os.chmod(full, safe_mode)
                except OSError:
                    pass
                shutil.move(full, dest)
                self.record_bytes(st.st_size)
            self.created_files.append(dest)

    def rollback(self) -> None:
        """Remove files and directories created during this session."""
        for fpath in reversed(self.created_files):
            try:
                os.unlink(fpath)
            except OSError:
                pass
        for dpath in reversed(self.created_dirs):
            try:
                os.rmdir(dpath)
            except OSError:
                pass
        if self.created_root:
            try:
                os.rmdir(self.root)
            except OSError:
                pass
        self.created_files.clear()
        self.created_dirs.clear()

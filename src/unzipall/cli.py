"""Command-line interface for unzipall."""

from __future__ import annotations

import argparse
import getpass
import logging
import sys
from pathlib import Path
from typing import Optional

from . import __version__
from .core import ArchiveExtractor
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
from .safety import DEFAULT_MAX_TOTAL_SIZE

_EXIT_CODES: dict[type[ArchiveExtractionError], int] = {
    UnsupportedFormatError: 2,
    CorruptedArchiveError: 3,
    PasswordRequiredError: 4,
    InvalidPasswordError: 5,
    ExtractionPermissionError: 6,
    DiskSpaceError: 7,
    UnsafeArchiveError: 8,
    ArchiveTooLargeError: 9,
    FileConflictError: 10,
}


def _resolve_password(args: argparse.Namespace) -> Optional[str]:
    if args.password_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    if args.ask_password:
        return getpass.getpass("Archive password: ")
    if args.password is not None:
        print(
            "Warning: passing passwords via -p/--password exposes them to "
            "process listings and shell history; prefer --password-stdin or "
            "--ask-password.",
            file=sys.stderr,
        )
        return str(args.password)
    return None


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="unzipall",
        description="Zero-dependency universal archive extractor with security guards",
    )
    parser.add_argument("archive", nargs="?", help="Path to archive file")
    parser.add_argument(
        "output",
        nargs="?",
        help="Output directory (default: current directory)",
    )
    pw_group = parser.add_mutually_exclusive_group()
    pw_group.add_argument(
        "-p",
        "--password",
        help="Password for encrypted archives (prefer --password-stdin/--ask-password)",
    )
    pw_group.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read archive password from the first line of stdin",
    )
    pw_group.add_argument(
        "--ask-password",
        action="store_true",
        help="Interactively prompt for archive password without echoing",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow overwriting existing files in the destination directory",
    )
    parser.add_argument(
        "--max-size",
        type=int,
        default=DEFAULT_MAX_TOTAL_SIZE,
        metavar="BYTES",
        help="Maximum total uncompressed size in bytes (default: 10 GiB)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose output",
    )
    parser.add_argument(
        "--list-formats",
        action="store_true",
        help="List supported formats",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    """Main CLI entry point."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.verbose:
        logging.basicConfig(
            level=logging.DEBUG,
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        )

    if args.max_size <= 0:
        print("Error: --max-size must be a positive integer", file=sys.stderr)
        return 1

    extractor = ArchiveExtractor(
        verbose=args.verbose,
        overwrite=args.overwrite,
        max_total_size=args.max_size,
    )

    if args.list_formats:
        print("Supported formats:")
        for fmt in extractor.list_supported_formats():
            print(f"  {fmt}")
        return 0

    if not args.archive:
        parser.print_help()
        return 1

    password = _resolve_password(args)
    archive_path = Path(args.archive)
    output_path = Path(args.output) if args.output else Path.cwd()

    try:
        extractor.extract(archive_path, output_path, password=password)
        print(f"Successfully extracted {archive_path} to {output_path}")
        return 0
    except ArchiveExtractionError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return _EXIT_CODES.get(type(exc), 1)


if __name__ == "__main__":
    sys.exit(main())

# UnzipAll - Zero-Dependency Universal Archive Extractor

[![PyPI version](https://badge.fury.io/py/unzipall.svg)](https://badge.fury.io/py/unzipall)
[![Python versions](https://img.shields.io/pypi/pyversions/unzipall.svg)](https://pypi.org/project/unzipall/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A fast, security-hardened Python library for extracting **45+ archive formats** with
**zero required third-party dependencies**. Built on Python 3.9+ standard library
modules, small pure-stdlib readers for common container formats, and a hardened CLI
runner for `7z`, `bsdtar`, and `unrar`.

## Features

- **Zero Required Dependencies**: `pip install unzipall` installs only `unzipall`
  (down from 15 packages in 1.x).
- **Security Hardened**: Centralized path/link containment, hardlink escape blocking,
  special-file rejection, setuid/world-writable bit stripping, decompression-bomb
  limits, disk-space checks, rollback on failure, and no silent overwrites by default.
- **Content-First Detection**: Pure-stdlib magic-byte sniffing replaces
  `python-magic`/`libmagic` and handles misnamed or extensionless archives.
- **Fast Lazy Startup**: Backends import only when used (~22 ms internal import time
  vs. ~210 ms in 1.x).
- **Simple Typed API**: `extract()` returns `True` on success and always raises a
  specific `ArchiveExtractionError` subclass on failure.
- **Hardened CLI**: Supports `--password-stdin`, `--ask-password`, `--overwrite`,
  `--max-size`, `--list-formats`, and typed exit codes.
- **Optional Pure-Python 7z**: Install `unzipall[7z]` (`py7zr>=1.1.3`, Python 3.10+)
  when no `7z`/`bsdtar` executable is available.

## Installation

```bash
# Zero-dependency core (Python 3.9+)
pip install unzipall

# Optional pure-Python 7-Zip support (py7zr>=1.1.3, Python 3.10+)
pip install "unzipall[7z]"
```

For `.7z`, `.rar`, `.cab`, `.chm`, `.arj`, `.lzh`, `.wim`, `.vhd`, `.udf`, `.zpaq`,
`.cso`, `.msi`, and non-ZIP `.exe` files, install `7-Zip` (`7zz`/`7z`) or `bsdtar`
(preinstalled as `tar.exe` on Windows 10+ and macOS). On Python 3.9, `.7z` extraction
uses `7zz`/`7z` or `bsdtar`.

## Quick Start

```python
import unzipall

# Extract to sibling directory named after archive stem
unzipall.extract("archive.zip")

# Extract to an explicit directory
unzipall.extract("data.tar.gz", "output_folder")

# Overwrite existing files explicitly (default raises FileConflictError)
unzipall.extract("update.zip", "output_folder", overwrite=True)

# Extract encrypted archive with custom bomb limit (bytes)
unzipall.extract("encrypted.7z", "out", password="secret", max_total_size=500_000_000)

# Inspect supported formats in this environment
if unzipall.is_supported("mystery_file.bin"):
    unzipall.extract("mystery_file.bin", "out")

print(unzipall.list_supported_formats())
```

### Command Line Usage

```bash
# Extract to current directory or explicit output folder
unzipall archive.zip
unzipall archive.tar.gz /path/to/output

# Allow overwriting existing destination files
unzipall --overwrite archive.zip /path/to/output

# Enforce custom maximum extracted size (bytes)
unzipall --max-size 104857600 archive.zip /path/to/output

# Provide password safely (preferred over -p)
printf '%s\n' "$ARCHIVE_PASSWORD" | unzipall --password-stdin encrypted.7z out
unzipall --ask-password encrypted.7z out

# List supported formats / show version
unzipall --list-formats
unzipall --version
```

## Supported Formats

| Category | Formats | Backend |
|----------|---------|---------|
| **ZIP Family** | `.zip`, `.jar`, `.war`, `.ear`, `.apk`, `.epub`, `.cbz` | Stdlib `zipfile` |
| **TAR Family** | `.tar`, `.cbt`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tbz2`, `.tar.xz`, `.txz`, `.tar.lzma`, `.tlz` | Stdlib `tarfile` (single-pass + `data_filter`) |
| **Streams** | `.gz`, `.bz2`, `.xz`, `.lzma` | Stdlib (1 MiB streaming buffer) |
| **UNIX Compress** | `.z`, `.tar.z`, `.taz` | Pure-Python streaming LZW |
| **Zstandard** | `.zst`, `.tar.zst`, `.tzst` | Stdlib `compression.zstd` (Python 3.14+) |
| **Containers** | `.cpio`, `.ar`, `.deb`, `.rpm`, `.iso`, `.xar`, `.pkg` | Pure-stdlib readers (ISO 9660 PVD, Joliet, Rock Ridge `PX`/`SL`/`NM`/`CE`, Level 3 multi-extent; `zstd`/`dpkg-deb`/`bsdtar` fallback for `data.tar.zst` `.deb` on < 3.14 & `7z`/`bsdtar` fallback for UDF `.iso`) |
| **7-Zip** | `.7z`, `.cb7` | Optional `py7zr>=1.1.3` (Python 3.10+) -> `7zz`/`7z` -> `bsdtar` |
| **RAR** | `.rar`, `.cbr` | `unrar`/`unar` -> `7zz`/`7z` -> `bsdtar` |
| **Other / Windows** | `.cab`, `.lzh`, `.lha`, `.udf`, `.arj`, `.chm`, `.wim`, `.vhd`, `.cso`, `.zpaq`, `.msi`, `.exe` | ZIP-SFX / `py7zr` / `7zz`/`7z` / `bsdtar` / `zpaq` / `msiexec` |

## Performance (Python 3.12, Linux)

| Metric | 1.0.1 | 2.0.0 (zero-dep core) |
|--------|-------|-----------------------|
| `import unzipall` (internal importtime) | ~210 ms | ~22 ms (~9.7x faster) |
| `import unzipall` (full subprocess start) | ~210+ ms | ~44 ms median (min 43 ms) |
| 5,000-file ZIP extraction | ~1.85 s | ~0.63 s (~2.9x faster) |
| 2,000-file TAR.GZ extraction | ~1.43 s | ~0.63 s (~2.3x faster) |
| Installed third-party runtime packages | 15 | **0** |

## Security

Every extraction runs through a centralized `ExtractionSession` enforcing:

- **Path & Link Containment**: Rejects NUL bytes, absolute paths, drive/UNC prefixes,
  `..` components (while allowing names like `..hidden_config`), escaping symlinks,
  symlink-chain writes, and external hardlinks.
- **Special Files & Permissions**: Rejects FIFOs, sockets, and device nodes; strips
  setuid, setgid, sticky, group-write, and world-write bits (`0o755` mask).
- **Decompression-Bomb Limits**: Enforces `max_total_size` (10 GiB), `max_ratio`
  (1000:1 after 1 MiB), `max_files` (100,000), `max_depth` (64), and free-space
  checks via `shutil.disk_usage()`.
- **No Silent Overwrites**: Raises `FileConflictError` before overwriting any existing
  file unless `overwrite=True` (CLI `--overwrite`).
- **Staged Validation & Rollback**: External CLI and `py7zr` outputs are validated in
  a private staging directory before moving into place. Failures roll back newly
  created files/directories unless `keep_partial=True`.

See [SECURITY.md](SECURITY.md) for reporting guidelines and full details.

## Error Handling

`extract()` returns `True` on success and always raises a typed subclass of
`ArchiveExtractionError` on failure:

```
ArchiveExtractionError (base)
├── UnsupportedFormatError      (CLI exit 2)
├── CorruptedArchiveError       (CLI exit 3)
├── PasswordRequiredError       (CLI exit 4)
├── InvalidPasswordError        (CLI exit 5)
├── ExtractionPermissionError   (CLI exit 6)
├── DiskSpaceError              (CLI exit 7)
├── UnsafeArchiveError          (CLI exit 8)
├── ArchiveTooLargeError        (CLI exit 9)
└── FileConflictError           (CLI exit 10)
```

## Programmatic API

```python
from unzipall import ArchiveExtractor, ArchiveExtractionError

extractor = ArchiveExtractor(
    overwrite=False,
    max_total_size=5 * 1024 * 1024 * 1024,
    max_ratio=500.0,
    max_files=50_000,
    keep_partial=False,
)

for name, available in extractor.get_available_features().items():
    print(f"{name}: {available}")

try:
    extractor.extract("archive.7z", "out", password="secret")
except ArchiveExtractionError as exc:
    print(f"Extraction failed: {exc}")
```

## Migrating from 1.x to 2.0

- **Python 3.9+ required** (Python 3.8 support removed).
- **No third-party runtime deps**: `patool`, `rarfile`, `libarchive-c`,
  `python-magic`, `python-magic-bin`, and `pycdlib` are gone. Install
  `unzipall[7z]` only if you need pure-Python 7z extraction without `7z`/`bsdtar`.
- **Exceptions instead of `False`**: Replace `if not unzipall.extract(...):` with
  `try / except ArchiveExtractionError`.
- **Explicit overwrites**: Pass `overwrite=True` (or `--overwrite`) when replacing
  existing files.
- **Safer CLI passwords**: Prefer `--password-stdin` or `--ask-password` over `-p`.

## System Tools (Optional)

- **Windows**: `winget install 7zip.7zip` (`tar.exe` / `bsdtar` is built in)
- **macOS**: `brew install p7zip` (`bsdtar` is built in)
- **Ubuntu/Debian**: `sudo apt install p7zip-full libarchive-tools`
- **Fedora/RHEL**: `sudo dnf install p7zip p7zip-plugins bsdtar`

## Development & Testing

```bash
pip install -e ".[dev,7z]"
pytest --cov=src/unzipall --cov-report=term-missing
mypy src
flake8 src tests --max-line-length=88 --extend-ignore=E203
black --check src tests
bandit -r src -ll
pip-audit
```

## License

MIT License — see [LICENSE](LICENSE).

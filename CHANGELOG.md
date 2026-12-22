# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-22

### Security
- **S1 (Critical) — Tar hardlink overwrite fixed:** `tarfile` extraction now validates
  member paths before `tarfile.data_filter`, enforces relative link containment, and
  blocks hardlinks pointing outside the destination directory.
- **S2 (High) — Tar and ZIP symlink escapes fixed:** Absolute symlinks, escaping
  relative symlinks, and symlink-chain writes outside the target root raise
  `UnsafeArchiveError`.
- **S3 (High) — Vulnerable `py7zr` range removed:** `py7zr` is now an optional extra
  pinned to `py7zr>=1.1.3`, avoiding CVE-2022-44900, CVE-2026-23879, CVE-2026-55195,
  and CVE-2026-55206.
- **S4 (High) — Decompression-bomb limits added:** Centralized `SafetyPolicy` enforces
  `max_total_size` (default 10 GiB), `max_ratio` (default 1000:1 above 1 MiB),
  `max_files` (default 100,000), `max_depth` (default 64), and free-disk checks via
  `shutil.disk_usage()`.
- **S5 (Medium) — Dangerous permission bits stripped:** Extracted files strip setuid,
  setgid, sticky, group-write, and world-write bits (`0o755` mask).
- **S6 (Medium) — Special files rejected:** FIFOs, sockets, and character/block device
  nodes raise `UnsafeArchiveError`.
- **S7 (Medium) — Centralized staging validation:** External CLI and optional `py7zr`
  extractions unpack into a private temporary directory and pass full path, symlink,
  special-file, size, and conflict checks before moving into the destination.
- **S8 (Medium) — Safer CLI password input:** Added `--password-stdin` and
  `--ask-password` (`getpass`). Passing `-p/--password` emits a stderr warning.
- **S9 (Medium) — Hardened subprocess execution:** Resolved absolute executable paths,
  end-of-options `--` separator, `stdin=subprocess.DEVNULL`, `shell=False`, and
  configurable timeouts.
- **S10 (Medium) — Supply-chain CI hardening:** GitHub Actions pinned by full commit
  SHA, automated test and security gates (`bandit`, `pip-audit`, `mypy`, `flake8`,
  `black`), tag-only releases using PyPI Trusted Publishing (OIDC), and Dependabot.
- **S11 (Low) — No silent overwrites by default:** Extraction raises
  `FileConflictError` unless `overwrite=True` (CLI `--overwrite`) is passed.
- **S12 (Low) — Thread safety:** Removed process-global `os.chdir()` calls.
- **S13 (Low) — Fail-closed rollback:** Failures raise typed exceptions and roll back
  files/directories created during the failing extraction session (unless
  `keep_partial=True`) without deleting pre-existing files.
- **S14 (Low) — Fixed `..` prefix false positive:** Path checks compare path
  components instead of string prefixes, so legitimate names like `..hidden_config`
  extract properly.
- **S15 (Info) — Reduced native parser attack surface:** Removed `libarchive-c`,
  `python-magic`, and `python-magic-bin`.
- **S16 (Info) — Hardened pure-stdlib readers:** Bounds-checked headers, ISO extent
  loop detection, recursion depth limits, and strict `xml.parsers.expat` XAR TOC
  parsing that rejects `DOCTYPE` and entity declarations.

### Changed
- **Breaking:** Zero required runtime dependencies (`dependencies = []`). Removed
  `patool`, `rarfile`, `libarchive-c`, `python-magic`, `python-magic-bin`, and
  `pycdlib`. `py7zr>=1.1.3` is optional via `pip install "unzipall[7z]"` (Python 3.10+;
  Python 3.9 uses `7zz`/`7z` or `bsdtar` CLI).
- **Breaking:** Minimum supported Python version raised from 3.8 to **3.9**.
- **Breaking:** `extract()` always returns `True` on success and raises a typed
  `ArchiveExtractionError` subclass on failure (never returns `False`).
- **Breaking:** Existing destination files are overwritten only when `overwrite=True`
  (CLI `--overwrite`); otherwise `FileConflictError` is raised.
- **Breaking:** `get_available_features()` now reports optional extras and CLI tools
  (`py7zr`, `7z_command`, `bsdtar_command`, `unrar_command`, `zpaq_command`,
  `msiexec_command`, `stdlib_zstd`).
- Single-source versioning in `pyproject.toml` with SPDX `license = "MIT"` metadata
  (`setuptools>=77.0`); `__version__` and `--version` read
  `importlib.metadata.version("unzipall")` lazily (fixes 1.0.0 vs 1.0.1 drift).
- Library logging uses `logging.getLogger("unzipall")` with `NullHandler`;
  `ArchiveExtractor(verbose=True)` enables an auto-handler only when no active handler
  exists.

### Added
- Pure-stdlib content-first magic-byte format detector (`src/unzipall/detect.py`),
  including V7 TAR header checksum and classic `.lzma` (`FORMAT_ALONE`) detection.
- Pure-stdlib readers for `.z`/`.tar.z`/`.taz` (LZW), `.cpio` (newc/crc/odc/old-bin),
  `.ar`/`.deb` (with `bsdtar` fallback for `data.tar.zst` on Python < 3.14), `.rpm`,
  `.iso` (ISO 9660 PVD, Joliet UCS-2BE, Rock Ridge `PX`/`SL`/`NM`/`CE`, Level 3
  multi-extent files, ancestor cycle check), and `.xar`/`.pkg` (constant-memory
  streaming zlib/gzip reader + hardened `xml.parsers.expat`).
- Optional Python 3.14+ `compression.zstd` support for `.zst`, `.tar.zst`, and `.tzst`.
- Direct CLI runner (`src/unzipall/backends/external.py`) supporting `7zz`/`7z`,
  `bsdtar`, `unrar`/`unar`, `zpaq`, and `msiexec`.
- New exceptions: `UnsafeArchiveError`, `ArchiveTooLargeError`, `FileConflictError`.
- New CLI options: `--password-stdin`, `--ask-password`, `--overwrite`, `--max-size`,
  and typed non-zero exit codes.
- PEP 561 `py.typed` marker file and `SECURITY.md`.
- Comprehensive test suite including security regressions, real CLI cross-checks,
  Hypothesis fuzz tests, and performance benchmarks.

### Fixed
- ISO extraction (previously broken due to invalid `pycdlib.list_children` keyword).
- Password handling for external CLI formats (previously passed nonexistent
  `program_args` parameter to `patoolib`).
- `.cbt` archives (now handled directly by stdlib `tarfile`).
- `.tar.z` archives (now handled by pure-Python LZW + `tarfile`).
- Single-pass `tarfile` extraction and faster ZIP extraction without repeated
  `Path.resolve()` calls.

### Performance (Python 3.12, Linux)
| Metric | 1.0.1 | 2.0.0 (zero-dep core) |
|---|---|---|
| `import unzipall` (internal importtime) | ~210 ms | ~22 ms (~9.7x faster) |
| `import unzipall` (full subprocess start) | ~210+ ms | ~44 ms median (min 43 ms) |
| 5,000-file ZIP extraction | ~1.85 s | ~0.63 s (~2.9x faster) |
| 2,000-file TAR.GZ extraction | ~1.43 s | ~0.63 s (~2.3x faster) |
| Installed third-party runtime packages | 15 | **0** |

### Migration from 1.x
1. Upgrade to Python 3.9 or newer.
2. If you need pure-Python `.7z` extraction without a `7z`/`bsdtar` CLI installed,
   install `pip install "unzipall[7z]"`.
3. Replace `if not unzipall.extract(...):` checks with `try / except ArchiveExtractionError`.
4. Pass `overwrite=True` (CLI `--overwrite`) where replacing existing files is desired.
5. Switch scripts from `-p PASSWORD` to `--password-stdin` or `--ask-password`.

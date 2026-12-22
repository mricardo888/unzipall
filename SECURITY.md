# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| 2.0.x | Yes |
| < 2.0 | No (vulnerable to S1–S6; upgrade to 2.0.0+) |

## Reporting a Vulnerability

Please report suspected vulnerabilities privately using **GitHub Security Advisories**
on this repository rather than opening a public issue. Include:

- Affected `unzipall` version and Python version
- Archive format and minimal reproduction steps (or PoC script)
- Expected vs. actual behavior

We aim to acknowledge reports within 72 hours and coordinate a fix before public
disclosure.

## Built-In Safety Protections (2.0+)

Every extraction runs through `unzipall.safety.ExtractionSession`, which enforces:

- **Path containment:** Rejects NUL bytes, absolute paths, Windows drive/UNC prefixes,
  parent traversal (`..`) components, and paths exceeding `max_depth` (default `64`).
  Legitimate names such as `..hidden_config` are allowed.
- **Link containment:** Rejects absolute symlinks, symlinks escaping the extraction
  root, symlink-chain directory writes, and hardlinks pointing outside the destination.
- **Special files:** Rejects FIFOs, sockets, and character/block device nodes.
- **Permission sanitization:** Strips setuid, setgid, sticky, group-write, and
  world-write mode bits (`0o755` mask).
- **Decompression-bomb limits:** Enforces `max_total_size` (default 10 GiB),
  `max_ratio` (default 1000:1 after 1 MiB extracted), `max_files` (default 100,000),
  and free disk checks via `shutil.disk_usage()`.
- **Overwrite protection:** Existing files are never overwritten unless
  `overwrite=True` (CLI `--overwrite`); conflicts raise `FileConflictError`.
- **Fail-closed rollback:** Any extraction failure raises a typed exception and rolls
  back files and directories created during that session unless `keep_partial=True`.
- **Staging validation:** External CLI tools and optional `py7zr` extract into a
  private temporary directory and are fully validated before moving into place.
- **Hardened XML parsing:** XAR/PKG TOC parsing uses `xml.parsers.expat` and rejects
  `DOCTYPE` declarations, entities, excessive depth, and excessive element counts.

## Operational Recommendations

- Keep Python updated to a patched release containing `tarfile.data_filter` fixes
  (3.9.23+, 3.10.18+, 3.11.13+, 3.12.11+, 3.13.4+).
- Prefer `--password-stdin` or `--ask-password` instead of `-p/--password` on the CLI.
- For untrusted archives in multi-tenant services, still run extraction inside an
  isolated directory with OS-level resource limits and lower `max_total_size`.

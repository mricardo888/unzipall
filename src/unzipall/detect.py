"""Pure-stdlib content-first archive format detection."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

COMPOUND_EXTENSIONS: tuple[str, ...] = (
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".tar.lzma",
    ".tar.zst",
    ".tar.z",
)

_ZIP_EXTENSIONS = frozenset({".zip", ".jar", ".war", ".ear", ".apk", ".epub", ".cbz"})
_RAR_EXTENSIONS = frozenset({".rar", ".cbr"})
_7Z_EXTENSIONS = frozenset({".7z", ".cb7"})
_TAR_EXTENSIONS = frozenset({".tar", ".cbt"})
_TAR_GZ_EXTENSIONS = frozenset({".tar.gz", ".tgz"})
_TAR_BZ2_EXTENSIONS = frozenset({".tar.bz2", ".tbz2"})
_TAR_XZ_EXTENSIONS = frozenset({".tar.xz", ".txz", ".tar.lzma", ".tlz"})
_TAR_Z_EXTENSIONS = frozenset({".tar.z", ".taz"})
_TAR_ZST_EXTENSIONS = frozenset({".tar.zst", ".tzst"})


def _get_extension(path: Path) -> str:
    name_lower = path.name.lower()
    for ext in COMPOUND_EXTENSIONS:
        if name_lower.endswith(ext):
            return ext
    return path.suffix.lower()


def _looks_like_tar(header: bytes) -> bool:
    if len(header) >= 262 and header[257:262] == b"ustar":
        return True
    if len(header) >= 512 and header[0] != 0:
        chk_raw = header[148:156].rstrip(b"\x00 ")
        if not chk_raw:
            return False
        try:
            stored = int(chk_raw, 8)
        except ValueError:
            return False
        unsigned = sum(header[:148]) + 256 + sum(header[156:512])
        if stored == unsigned:
            return True
        signed = (
            sum(b if b < 128 else b - 256 for b in header[:148])
            + 256
            + sum(b if b < 128 else b - 256 for b in header[156:512])
        )
        return stored == signed
    return False


def _is_valid_lzma_dict_size(dict_size: int) -> bool:
    if dict_size < 4096 or dict_size > (1 << 28):
        return False
    if dict_size & (dict_size - 1) == 0:
        return True
    return dict_size % 3 == 0 and ((dict_size // 3) & ((dict_size // 3) - 1)) == 0


def _peek_compressed_is_tar(archive_path: Path, kind: str) -> bool:
    try:
        if kind == "gz":
            import gzip

            with gzip.open(archive_path, "rb") as fh:
                return _looks_like_tar(fh.read(512))
        if kind == "bz2":
            import bz2

            with bz2.open(archive_path, "rb") as fh:
                return _looks_like_tar(fh.read(512))
        if kind == "xz":
            import lzma

            with lzma.open(archive_path, "rb") as fh:
                return _looks_like_tar(fh.read(512))
        if kind == "z":
            from .backends.lzw import LzwReader

            with open(archive_path, "rb") as raw:
                reader = LzwReader(raw)
                return _looks_like_tar(reader.read(512))
        if kind == "zst":
            import importlib

            zstd_mod = importlib.import_module("compression.zstd")
            with zstd_mod.open(archive_path, "rb") as fh:
                return _looks_like_tar(fh.read(512))
    except Exception:
        return False
    return False


def _detect_from_bytes(header: bytes, archive_path: Path, ext: str) -> Optional[str]:
    if not header:
        return None

    if header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        if ext in _ZIP_EXTENSIONS:
            return ext
        return ".zip"

    if header.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
        return ext if ext in _RAR_EXTENSIONS else ".rar"

    if header.startswith(b"7z\xbc\xaf\x27\x1c"):
        return ext if ext in _7Z_EXTENSIONS else ".7z"

    if _looks_like_tar(header):
        return ext if ext in _TAR_EXTENSIONS else ".tar"

    if header.startswith(b"\x1f\x8b"):
        if ext in _TAR_GZ_EXTENSIONS:
            return ext
        if ext == ".gz":
            return ".gz"
        if _peek_compressed_is_tar(archive_path, "gz"):
            return ".tar.gz"
        return ".gz"

    if len(header) >= 4 and header[:3] == b"BZh" and 49 <= header[3] <= 57:
        if ext in _TAR_BZ2_EXTENSIONS:
            return ext
        if ext == ".bz2":
            return ".bz2"
        if _peek_compressed_is_tar(archive_path, "bz2"):
            return ".tar.bz2"
        return ".bz2"

    if header.startswith(b"\xfd7zXZ\x00"):
        if ext in _TAR_XZ_EXTENSIONS:
            return ext
        if ext in (".xz", ".lzma"):
            return ext
        if _peek_compressed_is_tar(archive_path, "xz"):
            return ".tar.xz"
        return ".xz"

    if len(header) >= 13 and header[0] == 0x5D:
        dict_size = int.from_bytes(header[1:5], "little")
        uncomp_size = int.from_bytes(header[5:13], "little")
        if _is_valid_lzma_dict_size(dict_size) and (
            uncomp_size == 0xFFFFFFFFFFFFFFFF or uncomp_size <= (1 << 40)
        ):
            if ext in (".tar.lzma", ".tlz"):
                return ext
            if ext == ".lzma":
                return ".lzma"
            if _peek_compressed_is_tar(archive_path, "xz"):
                return ".tar.lzma"
            return ".lzma"

    if header.startswith(b"\x1f\x9d"):
        if ext in _TAR_Z_EXTENSIONS:
            return ".tar.z"
        if ext == ".z":
            return ".z"
        if _peek_compressed_is_tar(archive_path, "z"):
            return ".tar.z"
        return ".z"

    if header.startswith(b"\x28\xb5\x2f\xfd"):
        if ext in _TAR_ZST_EXTENSIONS:
            return ".tar.zst"
        if ext == ".zst":
            return ".zst"
        if _peek_compressed_is_tar(archive_path, "zst"):
            return ".tar.zst"
        return ".zst"

    if header.startswith(b"!<arch>\n"):
        return ".ar" if ext == ".ar" else ".deb"

    if header.startswith(b"\xed\xab\xee\xdb"):
        return ".rpm"

    if header.startswith((b"070701", b"070702", b"070707", b"\xc7\x71", b"\x71\xc7")):
        return ".cpio"

    if header.startswith(b"xar!"):
        return ".pkg" if ext == ".pkg" else ".xar"

    if header.startswith(b"MSCF"):
        return ".cab"

    if header.startswith(b"ITSF"):
        return ".chm"

    if header.startswith(b"\x60\xea"):
        return ".arj"

    if len(header) >= 7 and header[2:5] == b"-lh" and header[6:7] == b"-":
        return ".lha" if ext == ".lha" else ".lzh"

    if header.startswith((b"MSWIM\x00\x00\x00", b"WLPWM\x00\x00\x00")):
        return ".wim"

    if header.startswith(b"conectix"):
        return ".vhd"

    if header.startswith(b"CISO"):
        return ".cso"

    if header.startswith((b"7kSt", b"zPQ")):
        return ".zpaq"

    if header.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return ".msi"

    if header.startswith(b"MZ"):
        return ".exe"

    return None


def _detect_disk_image_signature(archive_path: Path) -> Optional[str]:
    try:
        file_size = archive_path.stat().st_size
        if file_size < 0x8006:
            return None
        with open(archive_path, "rb") as fh:
            for offset in (0x8001, 0x8801, 0x9001):
                if file_size < offset + 5:
                    continue
                fh.seek(offset)
                sig = fh.read(5)
                if sig == b"CD001":
                    return ".iso"
                if sig in (b"BEA01", b"NSR02", b"NSR03"):
                    return ".udf"
    except OSError:
        return None
    return None


def detect_format(archive_path: Path) -> str:
    """Detect archive format extension from magic bytes, falling back to filename."""
    ext = _get_extension(archive_path)

    if archive_path.is_file():
        try:
            with open(archive_path, "rb") as fh:
                header = fh.read(512)
        except OSError:
            return ext

        detected = _detect_from_bytes(header, archive_path, ext)
        if detected is not None:
            return detected

        disk_fmt = _detect_disk_image_signature(archive_path)
        if disk_fmt is not None:
            return disk_fmt

    return ext

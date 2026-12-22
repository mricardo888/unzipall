"""Tests for pure-stdlib magic-byte format detection."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import tarfile
import zipfile
from pathlib import Path

import unzipall
from unzipall.backends.lzw import compress_lzw
from unzipall.detect import detect_format

from .conftest import (
    make_cpio_newc,
    make_deb,
    make_iso9660,
    make_rpm,
    make_xar,
)


def test_detect_misnamed_files(tmp_path: Path) -> None:
    # ZIP disguised as .dat
    z = tmp_path / "mystery.dat"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("a.txt", "hello")
    assert detect_format(z) == ".zip"
    assert unzipall.extract(z, tmp_path / "out_zip") is True
    assert (tmp_path / "out_zip" / "a.txt").read_text(encoding="utf-8") == "hello"

    # TAR.GZ disguised as .blob
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = b"tar in gz"
        ti = tarfile.TarInfo("f.txt")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    tgz = tmp_path / "noext"
    tgz.write_bytes(buf.getvalue())
    assert detect_format(tgz) == ".tar.gz"

    # Standalone gzip, bz2, xz, Z
    gz = tmp_path / "raw_gz.bin"
    gz.write_bytes(gzip.compress(b"plain bytes"))
    assert detect_format(gz) == ".gz"

    bz = tmp_path / "raw_bz.bin"
    bz.write_bytes(bz2.compress(b"plain bytes"))
    assert detect_format(bz) == ".bz2"

    xz = tmp_path / "raw_xz.bin"
    xz.write_bytes(lzma.compress(b"plain bytes", format=lzma.FORMAT_XZ))
    assert detect_format(xz) == ".xz"

    lzw = tmp_path / "raw_z.bin"
    lzw.write_bytes(compress_lzw(b"plain bytes"))
    assert detect_format(lzw) == ".z"

    # CPIO, DEB, RPM, ISO, XAR
    c = tmp_path / "f1.bin"
    c.write_bytes(make_cpio_newc([("a", b"1", 0o100644, 1, 1)]))
    assert detect_format(c) == ".cpio"

    d = tmp_path / "f2.bin"
    d.write_bytes(make_deb({"a": b"1"}))
    assert detect_format(d) == ".deb"

    r = tmp_path / "f3.bin"
    r.write_bytes(make_rpm(make_cpio_newc([("a", b"1", 0o100644, 1, 1)])))
    assert detect_format(r) == ".rpm"

    i = tmp_path / "f4.bin"
    i.write_bytes(make_iso9660())
    assert detect_format(i) == ".iso"

    x = tmp_path / "f5.bin"
    x.write_bytes(make_xar([("a", b"1", "application/octet-stream")]))
    assert detect_format(x) == ".xar"


def test_detect_nonexistent_path_and_is_supported(tmp_path: Path) -> None:
    assert detect_format(tmp_path / "archive.tar.gz") == ".tar.gz"
    assert detect_format(tmp_path / "comic.cbz") == ".cbz"
    assert unzipall.is_supported(tmp_path / "future.zip") is True
    assert unzipall.is_supported(tmp_path / "future.tar.bz2") is True
    assert unzipall.is_supported(tmp_path / "future.cpio") is True
    assert unzipall.is_supported(tmp_path / "future.nope") is False

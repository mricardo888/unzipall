"""Tests for pure-stdlib ZIP, TAR, CBT, GZ, BZ2, XZ, LZMA, and ZIP-SFX formats."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

import unzipall
from unzipall import (
    CorruptedArchiveError,
    InvalidPasswordError,
    PasswordRequiredError,
    UnsupportedFormatError,
)
from unzipall.backends.external import find_7z


@pytest.mark.parametrize(
    "ext", [".zip", ".jar", ".war", ".ear", ".apk", ".epub", ".cbz"]
)
def test_zip_family_extraction(tmp_path: Path, ext: str) -> None:
    arc = tmp_path / f"sample{ext}"
    with zipfile.ZipFile(arc, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("dir/hello.txt", "world")
        zf.writestr("root.bin", b"\x00\x01\x02\x03")
    out = tmp_path / f"out_{ext.lstrip('.')}"
    assert unzipall.extract(arc, out) is True
    assert (out / "dir" / "hello.txt").read_text(encoding="utf-8") == "world"
    assert (out / "root.bin").read_bytes() == b"\x00\x01\x02\x03"


def test_zip_password_errors_and_success(tmp_path: Path) -> None:
    if find_7z() is None:
        pytest.skip("7z CLI required to create ZipCrypto-encrypted fixture")
    src = tmp_path / "note.txt"
    src.write_text("classified", encoding="utf-8")
    arc = tmp_path / "locked.zip"
    subprocess.run(
        [
            find_7z() or "7z",
            "a",
            "-tzip",
            "-mem=ZipCrypto",
            "-pSecret42",
            str(arc),
            str(src),
        ],
        check=True,
        capture_output=True,
    )
    with pytest.raises(PasswordRequiredError):
        unzipall.extract(arc, tmp_path / "out_none")
    with pytest.raises(InvalidPasswordError):
        unzipall.extract(arc, tmp_path / "out_bad", password="Wrong")
    out_ok = tmp_path / "out_ok"
    assert unzipall.extract(arc, out_ok, password="Secret42") is True
    assert (out_ok / "note.txt").read_text(encoding="utf-8") == "classified"


def test_zip_sfx_exe(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("payload.txt", "from sfx")
    sfx = tmp_path / "installer.exe"
    sfx.write_bytes(b"MZ" + b"\x00" * 62 + buf.getvalue())
    out = tmp_path / "out"
    assert unzipall.extract(sfx, out) is True
    assert (out / "payload.txt").read_text(encoding="utf-8") == "from sfx"


@pytest.mark.parametrize(
    ("ext", "mode"),
    [
        (".tar", "w"),
        (".cbt", "w"),
        (".tar.gz", "w:gz"),
        (".tgz", "w:gz"),
        (".tar.bz2", "w:bz2"),
        (".tbz2", "w:bz2"),
        (".tar.xz", "w:xz"),
        (".txz", "w:xz"),
    ],
)
def test_tar_family_extraction(tmp_path: Path, ext: str, mode: str) -> None:
    arc = tmp_path / f"sample{ext}"
    with tarfile.open(arc, mode) as tf:
        data = b"tar payload bytes"
        ti = tarfile.TarInfo("sub/file.txt")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    out = tmp_path / "out"
    assert unzipall.extract(arc, out) is True
    assert (out / "sub" / "file.txt").read_bytes() == b"tar payload bytes"


def test_tar_lzma_extraction(tmp_path: Path) -> None:
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w") as tf:
        data = b"lzma tar payload"
        ti = tarfile.TarInfo("hello.txt")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    arc = tmp_path / "sample.tar.lzma"
    arc.write_bytes(lzma.compress(raw_tar.getvalue(), format=lzma.FORMAT_ALONE))
    out = tmp_path / "out"
    assert unzipall.extract(arc, out) is True
    assert (out / "hello.txt").read_bytes() == b"lzma tar payload"


@pytest.mark.parametrize(
    ("ext", "compressor"),
    [
        (".gz", gzip.compress),
        (".bz2", bz2.compress),
        (".xz", lambda d: lzma.compress(d, format=lzma.FORMAT_XZ)),
        (".lzma", lambda d: lzma.compress(d, format=lzma.FORMAT_ALONE)),
    ],
)
def test_single_file_compression(tmp_path: Path, ext: str, compressor: object) -> None:
    payload = b"stream content " * 100
    arc = tmp_path / f"report.txt{ext}"
    arc.write_bytes(compressor(payload))  # type: ignore[operator]
    out = tmp_path / "out"
    assert unzipall.extract(arc, out) is True
    assert (out / "report.txt").read_bytes() == payload


def test_default_extract_dir_strips_compound_extension(tmp_path: Path) -> None:
    arc = tmp_path / "bundle.tar.gz"
    with tarfile.open(arc, "w:gz") as tf:
        data = b"hi"
        ti = tarfile.TarInfo("a.txt")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    assert unzipall.extract(arc) is True
    assert (tmp_path / "bundle" / "a.txt").read_bytes() == b"hi"


@pytest.mark.parametrize("ext", [".zip", ".tar", ".gz", ".bz2", ".xz", ".lzma"])
def test_corrupted_archives_raise_typed_error(tmp_path: Path, ext: str) -> None:
    bad = tmp_path / f"broken{ext}"
    bad.write_bytes(b"not a valid archive at all")
    with pytest.raises(CorruptedArchiveError):
        unzipall.extract(bad, tmp_path / "out")


def test_unsupported_format_raises(tmp_path: Path) -> None:
    f = tmp_path / "data.unknownext"
    f.write_bytes(b"random plain text data")
    with pytest.raises(UnsupportedFormatError):
        unzipall.extract(f, tmp_path / "out")

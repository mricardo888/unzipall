"""Regression tests for security findings S1-S16."""

from __future__ import annotations

import gzip
import io
import os
import stat
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

import unzipall
from unzipall import (
    ArchiveExtractor,
    ArchiveTooLargeError,
    FileConflictError,
    UnsafeArchiveError,
)
from unzipall.backends.external import find_7z
from unzipall.backends.lzw import compress_lzw
from unzipall.safety import ExtractionSession, SafetyPolicy, validate_relative_path

from .conftest import make_cpio_newc, make_iso9660, make_xar


def _add_tar_entry(
    tf: tarfile.TarFile, name: str, data: bytes | None = None, **kwargs: object
) -> None:
    ti = tarfile.TarInfo(name)
    for k, v in kwargs.items():
        setattr(ti, k, v)
    if data is not None:
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    else:
        tf.addfile(ti)


def test_s1_tar_hardlink_overwrite_blocked(tmp_path: Path) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("ORIGINAL", encoding="utf-8")
    evil = tmp_path / "hl.tar"
    with tarfile.open(evil, "w") as tf:
        _add_tar_entry(tf, "h", type=tarfile.LNKTYPE, linkname=str(victim))
        _add_tar_entry(tf, "h", b"PWNED")

    out = tmp_path / "out"
    with pytest.raises(UnsafeArchiveError):
        unzipall.extract(evil, out)
    assert victim.read_text(encoding="utf-8") == "ORIGINAL"


def test_s2_tar_symlink_escape_blocked(tmp_path: Path) -> None:
    evil_rel = tmp_path / "sl_rel.tar"
    with tarfile.open(evil_rel, "w") as tf:
        _add_tar_entry(tf, "up", type=tarfile.SYMTYPE, linkname="../../../../../../tmp")
    with pytest.raises(UnsafeArchiveError):
        unzipall.extract(evil_rel, tmp_path / "out_rel")
    assert not (tmp_path / "out_rel" / "up").exists()

    evil_abs = tmp_path / "sl_abs.tar"
    with tarfile.open(evil_abs, "w") as tf:
        _add_tar_entry(tf, "abs", type=tarfile.SYMTYPE, linkname="/etc/passwd")
    with pytest.raises(UnsafeArchiveError):
        unzipall.extract(evil_abs, tmp_path / "out_abs")
    assert not (tmp_path / "out_abs" / "abs").exists()


def test_s2_tar_symlink_chain_write_blocked(tmp_path: Path) -> None:
    evil = tmp_path / "chain.tar"
    with tarfile.open(evil, "w") as tf:
        _add_tar_entry(tf, "sub/link", type=tarfile.SYMTYPE, linkname="../../outside")
        _add_tar_entry(tf, "sub/link/pwn.txt", b"boom")
    with pytest.raises(UnsafeArchiveError):
        unzipall.extract(evil, tmp_path / "out")
    assert not (tmp_path / "outside" / "pwn.txt").exists()


def test_s4_zip_bomb_and_limits(tmp_path: Path) -> None:
    zb = tmp_path / "bomb.zip"
    with zipfile.ZipFile(zb, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * (3 * (1 << 20)))

    with pytest.raises(ArchiveTooLargeError):
        unzipall.extract(zb, tmp_path / "out1", max_total_size=1 << 20)
    assert not (tmp_path / "out1" / "zeros.bin").exists()

    with pytest.raises(ArchiveTooLargeError):
        unzipall.extract(zb, tmp_path / "out2", max_ratio=10.0)
    assert not (tmp_path / "out2" / "zeros.bin").exists()

    many = tmp_path / "many.zip"
    with zipfile.ZipFile(many, "w") as zf:
        for i in range(10):
            zf.writestr(f"f{i}.txt", b"x")
    with pytest.raises(ArchiveTooLargeError):
        unzipall.extract(many, tmp_path / "out3", max_files=5)


def test_s4_gzip_and_lzw_bomb_stopped_midstream(tmp_path: Path) -> None:
    gz = tmp_path / "bomb.gz"
    with gzip.open(gz, "wb") as gf:
        gf.write(b"\x00" * (3 * (1 << 20)))

    with pytest.raises(ArchiveTooLargeError):
        unzipall.extract(gz, tmp_path / "out_gz", max_total_size=1 << 20)
    assert not (tmp_path / "out_gz" / "bomb").exists()

    z_path = tmp_path / "bomb.z"
    z_path.write_bytes(compress_lzw(b"A" * (2 * (1 << 20))))
    with pytest.raises(ArchiveTooLargeError):
        unzipall.extract(z_path, tmp_path / "out_z", max_total_size=512 * 1024)
    assert not (tmp_path / "out_z" / "bomb").exists()


def test_s5_tar_strips_setuid_and_world_writable(tmp_path: Path) -> None:
    arc = tmp_path / "suid.tar"
    with tarfile.open(arc, "w") as tf:
        _add_tar_entry(tf, "run.sh", b"#!/bin/sh\n", mode=0o4777)
    out = tmp_path / "out"
    assert unzipall.extract(arc, out) is True
    assert (out / "run.sh").read_bytes() == b"#!/bin/sh\n"
    if sys.platform != "win32":
        mode = os.stat(out / "run.sh").st_mode
        assert not (mode & stat.S_ISUID)
        assert not (mode & stat.S_ISGID)
        assert not (mode & 0o022)


def test_s6_special_files_rejected_in_tar_and_cpio(tmp_path: Path) -> None:
    fifo_tar = tmp_path / "fifo.tar"
    with tarfile.open(fifo_tar, "w") as tf:
        _add_tar_entry(tf, "pipe", type=tarfile.FIFOTYPE)
    with pytest.raises(UnsafeArchiveError):
        unzipall.extract(fifo_tar, tmp_path / "out_tar")

    fifo_cpio = tmp_path / "fifo.cpio"
    fifo_cpio.write_bytes(make_cpio_newc([("pipe", b"", stat.S_IFIFO | 0o644, 1, 1)]))
    with pytest.raises(UnsafeArchiveError):
        unzipall.extract(fifo_cpio, tmp_path / "out_cpio")


def test_s7_zip_slip_and_tar_slip_rejected(tmp_path: Path) -> None:
    slip_zip = tmp_path / "slip.zip"
    with zipfile.ZipFile(slip_zip, "w") as zf:
        zf.writestr("../../evil.txt", "x")
    with pytest.raises(UnsafeArchiveError):
        unzipall.extract(slip_zip, tmp_path / "out_z")
    assert not (tmp_path / "evil.txt").exists()

    slip_tar = tmp_path / "slip.tar"
    with tarfile.open(slip_tar, "w") as tf:
        _add_tar_entry(tf, "../evil_tar.txt", b"x")
    with pytest.raises(UnsafeArchiveError):
        unzipall.extract(slip_tar, tmp_path / "out_t")
    assert not (tmp_path / "evil_tar.txt").exists()

    abs_tar = tmp_path / "abs.tar"
    with tarfile.open(abs_tar, "w") as tf:
        _add_tar_entry(tf, "/tmp/should_not_exist.txt", b"x")
    with pytest.raises(UnsafeArchiveError):
        unzipall.extract(abs_tar, tmp_path / "out_a")


def test_s8_cli_password_stdin_and_ask_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if find_7z() is None:
        pytest.skip("7z CLI not available to build encrypted fixture")
    src = tmp_path / "secret.txt"
    src.write_text("top-secret", encoding="utf-8")
    arc = tmp_path / "enc.7z"
    subprocess.run(
        [find_7z() or "7z", "a", "-pMyPass123", "-mhe=on", str(arc), str(src)],
        check=True,
        capture_output=True,
    )
    out = tmp_path / "out_stdin"
    proc = subprocess.run(
        [sys.executable, "-m", "unzipall.cli", "--password-stdin", str(arc), str(out)],
        input="MyPass123\n",
        text=True,
        capture_output=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert (out / "secret.txt").read_text(encoding="utf-8") == "top-secret"


def test_s9_dash_prefixed_archive_filename(tmp_path: Path) -> None:
    arc = tmp_path / "-evil.zip"
    with zipfile.ZipFile(arc, "w") as zf:
        zf.writestr("hello.txt", "safe")
    out = tmp_path / "out"
    assert unzipall.extract(arc, out) is True
    assert (out / "hello.txt").read_text(encoding="utf-8") == "safe"

    if find_7z() is not None:
        arc7 = tmp_path / "-evil.7z"
        subprocess.run(
            [find_7z() or "7z", "a", str(arc7), str(out / "hello.txt")],
            check=True,
            capture_output=True,
        )
        out7 = tmp_path / "out7"
        assert unzipall.extract(arc7, out7) is True
        assert (out7 / "hello.txt").read_text(encoding="utf-8") == "safe"


def test_s11_no_overwrite_by_default_and_rollback(tmp_path: Path) -> None:
    out = tmp_path / "dest"
    out.mkdir()
    existing = out / "data.txt"
    existing.write_text("KEEP ME", encoding="utf-8")

    # GZ conflict
    gz = tmp_path / "data.txt.gz"
    gz.write_bytes(gzip.compress(b"OVERWRITTEN"))
    with pytest.raises(FileConflictError):
        unzipall.extract(gz, out)
    assert existing.read_text(encoding="utf-8") == "KEEP ME"

    # Explicit overwrite=True replaces it
    assert unzipall.extract(gz, out, overwrite=True) is True
    assert existing.read_text(encoding="utf-8") == "OVERWRITTEN"

    # TAR mid-archive conflict rolls back newly created files without touching existing
    existing.write_text("ORIGINAL", encoding="utf-8")
    tar_path = tmp_path / "mix.tar"
    with tarfile.open(tar_path, "w") as tf:
        _add_tar_entry(tf, "new_before.txt", b"temp")
        _add_tar_entry(tf, "data.txt", b"replaced")
    with pytest.raises(FileConflictError):
        unzipall.extract(tar_path, out)
    assert existing.read_text(encoding="utf-8") == "ORIGINAL"
    assert not (out / "new_before.txt").exists()


def test_s13_staging_rejects_escaping_symlink(tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "good.txt").write_text("ok", encoding="utf-8")
    os.symlink("/etc/passwd", stage / "bad_link")

    dest = tmp_path / "dest"
    with pytest.raises(UnsafeArchiveError):
        with ExtractionSession(dest, 100) as session:
            session.stage_and_commit(stage)
    assert not (dest / "good.txt").exists()


def test_s14_double_dot_prefix_filename_allowed(tmp_path: Path) -> None:
    arc = tmp_path / "dots.tar"
    with tarfile.open(arc, "w") as tf:
        _add_tar_entry(tf, "..hidden_config", b"ok")
    out = tmp_path / "out"
    assert unzipall.extract(arc, out) is True
    assert (out / "..hidden_config").read_text(encoding="utf-8") == "ok"


def test_s16_iso_loop_and_xar_dtd_and_windows_names(tmp_path: Path) -> None:
    loop_iso = tmp_path / "loop.iso"
    loop_iso.write_bytes(make_iso9660(loop=True))
    with pytest.raises(UnsafeArchiveError):
        unzipall.extract(loop_iso, tmp_path / "out_iso")

    dtd_xar = tmp_path / "dtd.xar"
    xml_dtd = (
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE xar [<!ENTITY xxe "boom">]>'
        b"<xar><toc/></xar>"
    )
    dtd_xar.write_bytes(make_xar(toc_xml_override=xml_dtd))
    with pytest.raises(UnsafeArchiveError):
        unzipall.extract(dtd_xar, tmp_path / "out_xar")

    win_policy = SafetyPolicy(enforce_windows_names=True)
    for bad in ("CON.txt", "sub/NUL", "file.", "dir /x", "a:stream", "a*b"):
        with pytest.raises(UnsafeArchiveError):
            validate_relative_path(bad, win_policy)
    assert validate_relative_path("..hidden", win_policy) == ("..hidden",)


def test_archive_extractor_rejects_missing_and_directory(tmp_path: Path) -> None:
    ext = ArchiveExtractor()
    with pytest.raises(unzipall.ArchiveExtractionError):
        ext.extract(tmp_path / "missing.zip", tmp_path / "out")
    d = tmp_path / "adir"
    d.mkdir()
    with pytest.raises(unzipall.ArchiveExtractionError):
        ext.extract(d, tmp_path / "out")

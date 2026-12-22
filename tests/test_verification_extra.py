"""Additional interoperability, concurrency, edge-case, and error-branch tests."""

from __future__ import annotations

import errno
import io
import lzma
import os
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

import unzipall
from unzipall import (
    ArchiveExtractor,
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
from unzipall.backends import ar as ar_mod
from unzipall.backends import cpio as cpio_mod
from unzipall.backends import external as ext_mod
from unzipall.backends import lzw as lzw_mod
from unzipall.backends import optional as opt_mod
from unzipall.backends import rpm as rpm_mod
from unzipall.backends import stdlib as stdlib_mod
from unzipall.backends.external import find_7z, find_bsdtar
from unzipall.cli import main as cli_main
from unzipall.detect import detect_format
from unzipall.safety import ExtractionSession, SafetyPolicy

from .conftest import (
    _iso_dir_record,
    make_cpio_newc,
    make_deb,
    make_rpm,
    make_xar,
)


@pytest.mark.requires_system_tools
def test_bsdtar_iso_rock_ridge_safe_symlink_ce_and_multi_empty_dirs(
    tmp_path: Path,
) -> None:
    if find_bsdtar() is None:
        pytest.skip("bsdtar not available")
    src = tmp_path / "src"
    long_dir = "very_long_rock_ridge_directory_name_here_spanning_ce"
    long_file = "very_long_filename_with_mixed_Case_1234567890.dat"
    (src / "empty_dir_1").mkdir(parents=True)
    (src / "empty_dir_2").mkdir(parents=True)
    (src / long_dir).mkdir(parents=True)
    payload = os.urandom(70_000)
    (src / long_dir / long_file).write_bytes(payload)
    (src / "target.txt").write_text("hello target", encoding="utf-8")
    os.symlink("target.txt", src / "sym.txt")

    iso = tmp_path / "real_rr.iso"
    subprocess.run(
        [
            find_bsdtar() or "bsdtar",
            "-cf",
            str(iso),
            "--format",
            "iso9660",
            "-C",
            str(src),
            ".",
        ],
        check=True,
    )
    out = tmp_path / "out_iso"
    assert unzipall.extract(iso, out) is True
    assert (out / "empty_dir_1").is_dir()
    assert (out / "empty_dir_2").is_dir()
    assert (out / long_dir / long_file).read_bytes() == payload
    assert (out / "target.txt").read_text(encoding="utf-8") == "hello target"
    assert os.path.islink(out / "sym.txt")
    assert os.readlink(out / "sym.txt") == "target.txt"


@pytest.mark.requires_system_tools
@pytest.mark.parametrize("bad_target", ["../escape", "/etc/passwd"])
def test_bsdtar_iso_rock_ridge_unsafe_symlinks_blocked(
    tmp_path: Path, bad_target: str
) -> None:
    if find_bsdtar() is None:
        pytest.skip("bsdtar not available")
    src = tmp_path / "src"
    src.mkdir()
    os.symlink(bad_target, src / "bad.txt")
    iso = tmp_path / "bad.iso"
    subprocess.run(
        [
            find_bsdtar() or "bsdtar",
            "-cf",
            str(iso),
            "--format",
            "iso9660",
            "-C",
            str(src),
            ".",
        ],
        check=True,
    )
    with pytest.raises(UnsafeArchiveError):
        unzipall.extract(iso, tmp_path / "out")


def test_iso_level3_multi_extent_and_rock_ridge_fifo_rejected(tmp_path: Path) -> None:
    bs = 2048
    root_lba, ext1_lba, ext2_lba = 18, 19, 20
    part1 = b"A" * 2048
    part2 = b"B" * 512

    pvd = bytearray(bs)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    struct.pack_into("<H", pvd, 128, bs)
    struct.pack_into(">H", pvd, 130, bs)
    rrec = _iso_dir_record(root_lba, bs, 0x02, b"\x00")
    pvd[156 : 156 + len(rrec)] = rrec
    term = bytearray(bs)
    term[0] = 255
    term[1:6] = b"CD001"
    term[6] = 1

    # Multi-extent file
    rdir = bytearray(bs)
    pos = 0
    for rec in (
        _iso_dir_record(root_lba, bs, 0x02, b"\x00"),
        _iso_dir_record(root_lba, bs, 0x02, b"\x01"),
        _iso_dir_record(ext1_lba, len(part1), 0x80, b"MULTI.BIN;1"),
        _iso_dir_record(ext2_lba, len(part2), 0x00, b"MULTI.BIN;1"),
    ):
        rdir[pos : pos + len(rec)] = rec
        pos += len(rec)
    img = bytearray(21 * bs)
    img[16 * bs : 17 * bs] = pvd
    img[17 * bs : 18 * bs] = term
    img[root_lba * bs : (root_lba + 1) * bs] = rdir
    img[ext1_lba * bs : ext1_lba * bs + len(part1)] = part1
    img[ext2_lba * bs : ext2_lba * bs + len(part2)] = part2
    iso_multi = tmp_path / "multi.iso"
    iso_multi.write_bytes(bytes(img))
    out_m = tmp_path / "out_multi"
    assert unzipall.extract(iso_multi, out_m) is True
    assert (out_m / "MULTI.BIN").read_bytes() == part1 + part2

    # Rock Ridge PX FIFO special file
    px_mode = stat.S_IFIFO | 0o644
    px_entry = b"PX" + bytes([12, 1]) + struct.pack("<II", px_mode, px_mode)
    fdir = bytearray(bs)
    pos = 0
    for rec in (
        _iso_dir_record(root_lba, bs, 0x02, b"\x00"),
        _iso_dir_record(root_lba, bs, 0x02, b"\x01"),
        _iso_dir_record(ext1_lba, 0, 0x00, b"PIPE;1", px_entry),
    ):
        fdir[pos : pos + len(rec)] = rec
        pos += len(rec)
    img_fifo = bytearray(20 * bs)
    img_fifo[16 * bs : 17 * bs] = pvd
    img_fifo[17 * bs : 18 * bs] = term
    img_fifo[root_lba * bs : (root_lba + 1) * bs] = fdir
    iso_fifo = tmp_path / "fifo.iso"
    iso_fifo.write_bytes(bytes(img_fifo))
    with pytest.raises(UnsafeArchiveError):
        unzipall.extract(iso_fifo, tmp_path / "out_fifo")


@pytest.mark.requires_system_tools
@pytest.mark.parametrize("comp", ["gzip", "bzip2", "xz", "none"])
def test_bsdtar_real_xar_variants(tmp_path: Path, comp: str) -> None:
    if find_bsdtar() is None:
        pytest.skip("bsdtar not available")
    src = tmp_path / "src"
    (src / "sub").mkdir(parents=True)
    script = src / "run.sh"
    script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    os.chmod(script, 0o755)
    (src / "empty.txt").write_bytes(b"")
    data = os.urandom(50_000)
    (src / "sub" / "data.bin").write_bytes(data)
    os.symlink("sub/data.bin", src / "link.bin")

    arc = tmp_path / f"real_{comp}.xar"
    subprocess.run(
        [
            find_bsdtar() or "bsdtar",
            "-cf",
            str(arc),
            "--format",
            "xar",
            "--options",
            f"xar:compression={comp}",
            "-C",
            str(src),
            ".",
        ],
        check=True,
    )
    out = tmp_path / f"out_{comp}"
    assert unzipall.extract(arc, out) is True
    assert (out / "sub" / "data.bin").read_bytes() == data
    assert (out / "empty.txt").read_bytes() == b""
    assert os.path.islink(out / "link.bin")
    if sys.platform != "win32":
        assert os.stat(out / "run.sh").st_mode & stat.S_IXUSR


@pytest.mark.requires_system_tools
def test_bsdtar_cpio_tar_wim_and_misnamed_detection(tmp_path: Path) -> None:
    if find_bsdtar() is None:
        pytest.skip("bsdtar not available")
    src = tmp_path / "src"
    (src / "dir").mkdir(parents=True)
    (src / "dir" / "hello.txt").write_text("interop ok", encoding="utf-8")

    for fmt, ext in [
        ("odc", ".cpio"),
        ("newc", ".cpio"),
        ("pax", ".tar"),
        ("v7tar", ".tar"),
    ]:
        arc = tmp_path / f"real_{fmt}{ext}"
        subprocess.run(
            [
                find_bsdtar() or "bsdtar",
                "-cf",
                str(arc),
                "--format",
                fmt,
                "-C",
                str(src),
                "dir",
            ],
            check=True,
        )
        out = tmp_path / f"out_{fmt}"
        assert unzipall.extract(arc, out) is True
        assert (out / "dir" / "hello.txt").read_text(encoding="utf-8") == "interop ok"

    # Misnamed V7 tar detected via header checksum
    v7_blob = tmp_path / "mystery_v7.blob"
    subprocess.run(
        [
            find_bsdtar() or "bsdtar",
            "-cf",
            str(v7_blob),
            "--format",
            "v7tar",
            "-C",
            str(src),
            "dir",
        ],
        check=True,
    )
    assert detect_format(v7_blob) == ".tar"

    # Misnamed classic .lzma and .tar.lzma (FORMAT_ALONE)
    lz_blob = tmp_path / "mystery_lz.blob"
    lz_blob.write_bytes(lzma.compress(b"plain alone lzma", format=lzma.FORMAT_ALONE))
    assert detect_format(lz_blob) == ".lzma"

    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w") as tf:
        body = b"tar in alone lzma"
        ti = tarfile.TarInfo("t.txt")
        ti.size = len(body)
        tf.addfile(ti, io.BytesIO(body))
    tlz_blob = tmp_path / "mystery_tlz.blob"
    tlz_blob.write_bytes(lzma.compress(raw_tar.getvalue(), format=lzma.FORMAT_ALONE))
    assert detect_format(tlz_blob) == ".tar.lzma"

    # Real WIM via 7z
    if find_7z() is not None:
        wim = tmp_path / "real.wim"
        subprocess.run(
            [find_7z() or "7z", "a", "-twim", str(wim), str(src / "dir")],
            check=True,
            capture_output=True,
        )
        out_wim = tmp_path / "out_wim"
        assert unzipall.extract(wim, out_wim) is True
        assert (out_wim / "dir" / "hello.txt").read_text(
            encoding="utf-8"
        ) == "interop ok"


def test_multithreaded_concurrent_extraction(tmp_path: Path) -> None:
    fixtures: list[tuple[Path, str, bytes]] = []
    payload = b"thread-safe extraction payload!"

    z_arc = tmp_path / "t.zip"
    with zipfile.ZipFile(z_arc, "w") as zf:
        zf.writestr("f.txt", payload)
    fixtures.append((z_arc, "f.txt", payload))

    tgz_arc = tmp_path / "t.tar.gz"
    with tarfile.open(tgz_arc, "w:gz") as tf:
        ti = tarfile.TarInfo("f.txt")
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
    fixtures.append((tgz_arc, "f.txt", payload))

    lzw_arc = tmp_path / "t.txt.Z"
    lzw_arc.write_bytes(lzw_mod.compress_lzw(payload))
    fixtures.append((lzw_arc, "t.txt", payload))

    cpio_arc = tmp_path / "t.cpio"
    cpio_arc.write_bytes(
        make_cpio_newc([("f.txt", payload, stat.S_IFREG | 0o644, 1, 1)])
    )
    fixtures.append((cpio_arc, "f.txt", payload))

    deb_arc = tmp_path / "t.deb"
    deb_arc.write_bytes(make_deb({"f.txt": payload}, compression="gz"))
    fixtures.append((deb_arc, "f.txt", payload))

    rpm_arc = tmp_path / "t.rpm"
    rpm_arc.write_bytes(make_rpm(cpio_arc.read_bytes(), compression="xz"))
    fixtures.append((rpm_arc, "f.txt", payload))

    xar_arc = tmp_path / "t.xar"
    xar_arc.write_bytes(make_xar([("f.txt", payload, "application/x-gzip")]))
    fixtures.append((xar_arc, "f.txt", payload))

    if find_7z() is not None:
        src_f = tmp_path / "f.txt"
        src_f.write_bytes(payload)
        s7 = tmp_path / "t.7z"
        subprocess.run(
            [find_7z() or "7z", "a", str(s7), str(src_f)],
            check=True,
            capture_output=True,
        )
        fixtures.append((s7, "f.txt", payload))

    cwd_before = os.getcwd()
    jobs = [(idx, *fixtures[idx % len(fixtures)]) for idx in range(32)]

    def worker(item: tuple[int, Path, str, bytes]) -> None:
        idx, arc, expected_name, expected_data = item
        out = tmp_path / f"concurrent_{idx}"
        assert unzipall.extract(arc, out) is True
        assert (out / expected_name).read_bytes() == expected_data

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, jobs))
    assert os.getcwd() == cwd_before


def test_keep_partial_and_disk_space_and_permission_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # keep_partial=True preserves created file on conflict
    out = tmp_path / "dest"
    out.mkdir()
    existing = out / "conflict.txt"
    existing.write_text("KEEP", encoding="utf-8")
    arc = tmp_path / "partial.tar"
    with tarfile.open(arc, "w") as tf:
        for name, data in [("first.txt", b"1"), ("conflict.txt", b"2")]:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    with pytest.raises(FileConflictError):
        unzipall.extract(arc, out, keep_partial=True)
    assert (out / "first.txt").exists()
    assert existing.read_text(encoding="utf-8") == "KEEP"

    # DiskSpaceError via shutil.disk_usage
    fake_usage = shutil._ntuple_diskusage(total=100, used=99, free=1)
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: fake_usage)
    with ExtractionSession(tmp_path / "d1", 10) as sess:
        with pytest.raises(DiskSpaceError):
            sess.check_disk_space(1024)
    monkeypatch.undo()

    # ENOSPC and EACCES in write_stream
    def fake_open_enospc(*_a: Any, **_kw: Any) -> int:
        raise OSError(errno.ENOSPC, "no space")

    with pytest.raises(DiskSpaceError):
        with ExtractionSession(tmp_path / "d2", 10) as sess:
            monkeypatch.setattr(os, "open", fake_open_enospc)
            sess.write_stream("a.txt", io.BytesIO(b"x"))
    monkeypatch.undo()

    def fake_open_eacces(*_a: Any, **_kw: Any) -> int:
        raise PermissionError(errno.EACCES, "denied")

    with pytest.raises(ExtractionPermissionError):
        with ExtractionSession(tmp_path / "d3", 10) as sess:
            monkeypatch.setattr(os, "open", fake_open_eacces)
            sess.write_stream("a.txt", io.BytesIO(b"x"))
    monkeypatch.undo()


def test_file_dir_conflicts_and_zip_symlinks_and_specials(tmp_path: Path) -> None:
    out = tmp_path / "dest"
    (out / "existing_dir").mkdir(parents=True)
    (out / "existing_file").write_text("hi", encoding="utf-8")

    # Cannot overwrite directory with file even when overwrite=True
    with pytest.raises(FileConflictError):
        with ExtractionSession(out, 10, SafetyPolicy(overwrite=True)) as sess:
            sess.write_stream("existing_dir", io.BytesIO(b"x"))

    # Cannot create dir over existing file when overwrite=False; replaces when True
    with pytest.raises(FileConflictError):
        with ExtractionSession(out, 10, SafetyPolicy(overwrite=False)) as sess:
            sess.mkdir("existing_file")
    with ExtractionSession(out, 10, SafetyPolicy(overwrite=True)) as sess:
        sess.mkdir("existing_file")
    assert (out / "existing_file").is_dir()

    # ZIP with valid symlink, escaping symlink, and FIFO
    z_ok = tmp_path / "sym_ok.zip"
    with zipfile.ZipFile(z_ok, "w") as zf:
        zf.writestr("target.txt", b"data")
        zi = zipfile.ZipInfo("link.txt")
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "target.txt")
    out_z = tmp_path / "out_z"
    assert unzipall.extract(z_ok, out_z) is True
    assert os.path.islink(out_z / "link.txt")

    z_bad = tmp_path / "sym_bad.zip"
    with zipfile.ZipFile(z_bad, "w") as zf:
        zi = zipfile.ZipInfo("evil.txt")
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "../../etc/passwd")
    with pytest.raises(UnsafeArchiveError):
        unzipall.extract(z_bad, tmp_path / "out_zbad")

    z_fifo = tmp_path / "fifo.zip"
    with zipfile.ZipFile(z_fifo, "w") as zf:
        zi = zipfile.ZipInfo("pipe")
        zi.external_attr = (stat.S_IFIFO | 0o644) << 16
        zf.writestr(zi, b"")
    with pytest.raises(UnsafeArchiveError):
        unzipall.extract(z_fifo, tmp_path / "out_zfifo")


def test_ar_bsd_and_gnu_names_and_malformed_containers(tmp_path: Path) -> None:
    # BSD #1/<len> extended name
    bsd_name = b"very_long_bsd_member_name.txt\x00\x00\x00"
    bsd_data = b"bsd payload"
    bsd_total = len(bsd_name) + len(bsd_data)
    bsd_hdr = (
        f"#1/{len(bsd_name)}".ljust(16).encode("ascii")
        + b"0".ljust(12)
        + b"0".ljust(6)
        + b"0".ljust(6)
        + b"100644".ljust(8)
        + str(bsd_total).ljust(10).encode("ascii")
        + b"`\n"
    )
    ar_bsd = tmp_path / "bsd.ar"
    ar_bsd.write_bytes(b"!<arch>\n" + bsd_hdr + bsd_name + bsd_data + b"\n")
    out_bsd = tmp_path / "out_bsd"
    assert unzipall.extract(ar_bsd, out_bsd) is True
    assert (out_bsd / "very_long_bsd_member_name.txt").read_bytes() == bsd_data

    # GNU // string table
    strtab = b"long_gnu_member_filename.txt/\n"
    gnu_data = b"gnu payload"
    strtab_hdr = (
        b"//".ljust(16)
        + b"0".ljust(12)
        + b"0".ljust(6)
        + b"0".ljust(6)
        + b"0".ljust(8)
        + str(len(strtab)).ljust(10).encode("ascii")
        + b"`\n"
    )
    mem_hdr = (
        b"/0".ljust(16)
        + b"0".ljust(12)
        + b"0".ljust(6)
        + b"0".ljust(6)
        + b"100644".ljust(8)
        + str(len(gnu_data)).ljust(10).encode("ascii")
        + b"`\n"
    )
    ar_gnu = tmp_path / "gnu.ar"
    ar_gnu.write_bytes(b"!<arch>\n" + strtab_hdr + strtab + mem_hdr + gnu_data + b"\n")
    out_gnu = tmp_path / "out_gnu"
    assert unzipall.extract(ar_gnu, out_gnu) is True
    assert (out_gnu / "long_gnu_member_filename.txt").read_bytes() == gnu_data

    # BSD __.SYMDEF SORTED symbol table skipped and NUL-terminated #1/12 name parsed
    sym_name = b"__.SYMDEF SORTED\x00\x00\x00\x00"[:20]
    sym_data = b"\x00" * 8
    sym_hdr = (
        b"#1/20".ljust(16)
        + b"0".ljust(12)
        + b"0".ljust(6)
        + b"0".ljust(6)
        + b"100644".ljust(8)
        + str(len(sym_name) + len(sym_data)).ljust(10).encode("ascii")
        + b"`\n"
    )
    real_name = b"real.txt\x00pad"
    real_data = b"payload"
    real_hdr = (
        b"#1/12".ljust(16)
        + b"0".ljust(12)
        + b"0".ljust(6)
        + b"0".ljust(6)
        + b"100644".ljust(8)
        + str(len(real_name) + len(real_data)).ljust(10).encode("ascii")
        + b"`\n"
    )
    ar_sym = tmp_path / "bsd_sym.ar"
    ar_sym.write_bytes(
        b"!<arch>\n"
        + sym_hdr
        + sym_name
        + sym_data
        + real_hdr
        + real_name
        + real_data
        + b"\n"
    )
    out_sym = tmp_path / "out_sym"
    assert unzipall.extract(ar_sym, out_sym) is True
    assert not (out_sym / "__.SYMDEF SORTED").exists()
    assert (out_sym / "real.txt").read_bytes() == b"payload"

    # dpkg-deb --fsys-tarfile fallback when stdlib zstd and zstd CLI are unavailable
    real_dpkg_deb = shutil.which("dpkg-deb")
    if real_dpkg_deb is not None:
        pkg = tmp_path / "zstd_pkg"
        (pkg / "DEBIAN").mkdir(parents=True)
        (pkg / "DEBIAN" / "control").write_text(
            "Package: zstdtest\nVersion: 1.0\nArchitecture: all\n"
            "Maintainer: t@example.com\nDescription: test\n",
            encoding="utf-8",
        )
        (pkg / "usr" / "share").mkdir(parents=True)
        (pkg / "usr" / "share" / "hello.txt").write_text(
            "via dpkg-deb fallback", encoding="utf-8"
        )
        deb_zst = tmp_path / "fallback.deb"
        subprocess.run(["dpkg-deb", "--build", str(pkg), str(deb_zst)], check=True)
        orig_which = shutil.which

        def fake_which(cmd: str, *args: Any, **kwargs: Any) -> str | None:
            if cmd == "zstd":
                return None
            return orig_which(cmd, *args, **kwargs)

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(ar_mod, "has_stdlib_zstd", lambda: False)
            mp.setattr(shutil, "which", fake_which)
            out_fb = tmp_path / "out_dpkg_fb"
            assert unzipall.extract(deb_zst, out_fb) is True
            assert (out_fb / "usr" / "share" / "hello.txt").read_text(
                encoding="utf-8"
            ) == "via dpkg-deb fallback"

    # Malformed .deb missing data.tar
    bad_deb = tmp_path / "bad.deb"
    bad_deb.write_bytes(b"!<arch>\n" + b"debian-binary/  " + b"0" * 42 + b"`\n2.0\n")
    with pytest.raises(CorruptedArchiveError):
        ar_mod.extract_ar(bad_deb, ExtractionSession(tmp_path / "ob", 10))

    # LZW reserved flag bits rejected
    bad_z = tmp_path / "bad.z"
    bad_z.write_bytes(b"\x1f\x9d\xf0\x00")
    with pytest.raises(CorruptedArchiveError):
        with ExtractionSession(tmp_path / "oz", 10) as sess:
            lzw_mod.extract_z(bad_z, sess)

    # CPIO bad magic
    bad_cpio = tmp_path / "bad.cpio"
    bad_cpio.write_bytes(b"123456" + b"\x00" * 100)
    with pytest.raises(CorruptedArchiveError):
        with ExtractionSession(tmp_path / "oc", 10) as sess:
            cpio_mod.extract_cpio(bad_cpio, sess)

    # RPM bad magic & unsupported major version
    bad_rpm = tmp_path / "bad.rpm"
    bad_rpm.write_bytes(b"NOPE" + b"\x00" * 100)
    with pytest.raises(CorruptedArchiveError):
        with ExtractionSession(tmp_path / "or1", 10) as sess:
            rpm_mod.extract_rpm(bad_rpm, sess)
    old_rpm = tmp_path / "old.rpm"
    old_rpm.write_bytes(b"\xed\xab\xee\xdb\x02" + b"\x00" * 91)
    with pytest.raises(UnsupportedFormatError):
        with ExtractionSession(tmp_path / "or2", 10) as sess:
            rpm_mod.extract_rpm(old_rpm, sess)

    # XAR oversized TOC declaration rejected
    bad_xar = tmp_path / "bad.xar"
    bad_xar.write_bytes(
        struct.pack(">4sHHQQI", b"xar!", 28, 1, 10, 200 * (1 << 20), 1) + b"\x00" * 20
    )
    with pytest.raises(ArchiveTooLargeError):
        unzipall.extract(bad_xar, tmp_path / "ox")


def test_external_dispatchers_timeouts_and_verbose_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    dummy = tmp_path / "dummy.bin"
    dummy.write_bytes(b"x")

    # unar vs unrar command builders
    _, cmd_unar = ext_mod._unrar_command(
        "/usr/bin/unar", str(dummy), "pw", tmp_path / "st"
    )
    assert "-password" in cmd_unar and "pw" in cmd_unar

    _, cmd_msi = ext_mod._msiexec_command(
        "C:\\Windows\\System32\\msiexec.exe", str(dummy), tmp_path / "st"
    )
    assert "/a" in cmd_msi and "/qn" in cmd_msi

    _, cmd_zpaq = ext_mod._zpaq_command("/usr/bin/zpaq", str(dummy), tmp_path / "st")
    assert "x" in cmd_zpaq and "-to" in cmd_zpaq

    # TimeoutExpired mapped to CorruptedArchiveError
    def fake_timeout(*_a: Any, **_kw: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd=["7z"], timeout=1)

    monkeypatch.setattr(subprocess, "run", fake_timeout)
    with pytest.raises(CorruptedArchiveError, match="timed out"):
        ext_mod._run_tool(["/usr/bin/7z", "x"], "7z", dummy, None, timeout=1)
    monkeypatch.undo()

    # Missing tool errors across external formats
    monkeypatch.setattr(ext_mod, "find_7z", lambda: None)
    monkeypatch.setattr(ext_mod, "find_bsdtar", lambda: None)
    monkeypatch.setattr(ext_mod, "find_unrar", lambda: None)
    monkeypatch.setattr(ext_mod, "find_zpaq", lambda: None)
    monkeypatch.setattr(ext_mod, "find_msiexec", lambda: None)
    for fmt in (".rar", ".msi", ".zpaq", ".cab", ".arj", ".unknown"):
        with pytest.raises(UnsupportedFormatError):
            with ExtractionSession(tmp_path / f"e_{fmt.lstrip('.')}", 1) as sess:
                ext_mod.extract_external(dummy, sess, None, fmt)

    # exe missing tools
    monkeypatch.setattr(opt_mod, "has_py7zr", lambda: False)
    with pytest.raises(UnsupportedFormatError):
        with ExtractionSession(tmp_path / "e_exe", 1) as sess:
            ext_mod.extract_exe(dummy, sess)
    monkeypatch.undo()

    # has_py7zr / is_7z_file / features / verbose logging
    ext = ArchiveExtractor(verbose=True)
    features = ext.get_available_features()
    assert "py7zr" in features and "7z_command" in features
    assert stdlib_mod.has_stdlib_zstd() in (True, False)
    assert opt_mod.is_7z_file(dummy) is False

    # CLI verbose + typed exit codes
    assert cli_main(["-v", str(tmp_path / "missing.zip")]) == 1
    assert cli_main([str(dummy)]) == 2
    bad_zip = tmp_path / "corrupt.zip"
    bad_zip.write_bytes(b"not a zip")
    assert cli_main([str(bad_zip), str(tmp_path / "oc")]) == 3
    capsys.readouterr()

    # Confirm InvalidPasswordError / PasswordRequiredError classes are wired
    assert issubclass(InvalidPasswordError, unzipall.ArchiveExtractionError)
    assert issubclass(PasswordRequiredError, unzipall.ArchiveExtractionError)

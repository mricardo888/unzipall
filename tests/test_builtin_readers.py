"""Tests for pure-stdlib readers: LZW (.Z/.tar.Z), CPIO, AR/DEB, RPM, ISO, XAR/PKG."""

from __future__ import annotations

import io
import os
import shutil
import stat
import subprocess
import tarfile
from pathlib import Path

import pytest

import unzipall
from unzipall.backends.lzw import compress_lzw

from .conftest import (
    make_ar,
    make_cpio_newc,
    make_cpio_odc,
    make_cpio_old_bin,
    make_deb,
    make_iso9660,
    make_rpm,
    make_xar,
)


def test_lzw_z_and_tar_z_cross_checked_with_gzip(tmp_path: Path) -> None:
    # Span 9 -> 16 bit code width transitions
    sample = (b"Hello LZW world 1234567890! " * 5000) + bytes(range(256)) * 500
    compressed = compress_lzw(sample)
    if shutil.which("gzip"):
        proc = subprocess.run(
            ["gzip", "-dc"], input=compressed, capture_output=True, check=True
        )
        assert proc.stdout == sample

    z_file = tmp_path / "big.txt.Z"
    z_file.write_bytes(compressed)
    out_z = tmp_path / "out_z"
    assert unzipall.extract(z_file, out_z) is True
    assert (out_z / "big.txt").read_bytes() == sample

    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w") as tf:
        for name, data in [("a/one.txt", b"first"), ("b/two.txt", sample[:20_000])]:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    tar_z = tmp_path / "archive.tar.Z"
    tar_z.write_bytes(compress_lzw(raw_tar.getvalue()))
    out_tz = tmp_path / "out_tz"
    assert unzipall.extract(tar_z, out_tz) is True
    assert (out_tz / "a" / "one.txt").read_bytes() == b"first"
    assert (out_tz / "b" / "two.txt").read_bytes() == sample[:20_000]


def test_cpio_newc_crc_odc_and_old_bin(tmp_path: Path) -> None:
    # newc with deferred hardlink
    newc = tmp_path / "test_newc.cpio"
    newc.write_bytes(
        make_cpio_newc(
            [
                ("dir", b"", stat.S_IFDIR | 0o755, 1, 2),
                ("dir/link_a.txt", b"", stat.S_IFREG | 0o644, 42, 2),
                ("dir/link_b.txt", b"shared body", stat.S_IFREG | 0o644, 42, 2),
                ("sym.txt", b"dir/link_b.txt", stat.S_IFLNK | 0o777, 43, 1),
            ]
        )
    )
    out = tmp_path / "out_newc"
    assert unzipall.extract(newc, out) is True
    assert (out / "dir" / "link_a.txt").read_bytes() == b"shared body"
    assert (out / "dir" / "link_b.txt").read_bytes() == b"shared body"
    assert os.path.islink(out / "sym.txt")

    # odc
    odc = tmp_path / "test_odc.cpio"
    odc.write_bytes(make_cpio_odc([("hello.txt", b"odc data", stat.S_IFREG | 0o644)]))
    out_odc = tmp_path / "out_odc"
    assert unzipall.extract(odc, out_odc) is True
    assert (out_odc / "hello.txt").read_bytes() == b"odc data"

    # old binary LE & BE
    for label, endian in [("le", "<"), ("be", ">")]:
        arc = tmp_path / f"old_{label}.cpio"
        arc.write_bytes(
            make_cpio_old_bin(
                [("f.txt", f"bin-{label}".encode(), stat.S_IFREG | 0o644)],
                endian=endian,
            )
        )
        out_bin = tmp_path / f"out_{label}"
        assert unzipall.extract(arc, out_bin) is True
        assert (out_bin / "f.txt").read_bytes() == f"bin-{label}".encode()


@pytest.mark.requires_system_tools
def test_cpio_real_gnu_cpio_tool(tmp_path: Path) -> None:
    if not shutil.which("cpio"):
        pytest.skip("cpio CLI not installed")
    src = tmp_path / "src"
    (src / "sub").mkdir(parents=True)
    (src / "sub" / "real.txt").write_text("from gnu cpio", encoding="utf-8")
    arc = tmp_path / "real.cpio"
    proc = (
        subprocess.run(
            ["cpio", "-o", "-H", "newc"],
            input="sub\nsub/real.txt\n",
            cwd=src,
            text=False,
            capture_output=True,
        )
        if False
        else subprocess.run(
            ["cpio", "-o", "-H", "newc"],
            input=b"sub\nsub/real.txt\n",
            cwd=src,
            capture_output=True,
            check=True,
        )
    )
    arc.write_bytes(proc.stdout)
    out = tmp_path / "out"
    assert unzipall.extract(arc, out) is True
    assert (out / "sub" / "real.txt").read_text(encoding="utf-8") == "from gnu cpio"


@pytest.mark.parametrize("comp", ["gz", "xz", "bz2", ""])
def test_deb_synthetic_extraction(tmp_path: Path, comp: str) -> None:
    deb = tmp_path / f"pkg_{comp or 'raw'}.deb"
    deb.write_bytes(
        make_deb({"usr/bin/hello": b"#!/bin/sh\necho hi\n"}, compression=comp)
    )
    out = tmp_path / f"out_{comp or 'raw'}"
    assert unzipall.extract(deb, out) is True
    assert (out / "usr" / "bin" / "hello").read_bytes() == b"#!/bin/sh\necho hi\n"


@pytest.mark.requires_system_tools
def test_ar_and_dpkg_deb_real_tools(tmp_path: Path) -> None:
    if shutil.which("ar"):
        f = tmp_path / "item.txt"
        f.write_bytes(b"ar member content")
        ar_path = tmp_path / "sample.ar"
        subprocess.run(
            ["ar", "rcS", str(ar_path), "item.txt"], cwd=tmp_path, check=True
        )
        out_ar = tmp_path / "out_ar"
        assert unzipall.extract(ar_path, out_ar) is True
        assert (out_ar / "item.txt").read_bytes() == b"ar member content"

        if shutil.which("cc"):
            c_src = tmp_path / "sym.c"
            c_obj = tmp_path / "sym.o"
            c_src.write_text("int unzipall_sym(void) { return 7; }\n", encoding="utf-8")
            if (
                subprocess.run(
                    ["cc", "-c", str(c_src), "-o", str(c_obj)],
                    capture_output=True,
                ).returncode
                == 0
            ):
                lib_path = tmp_path / "libsym.ar"
                subprocess.run(
                    ["ar", "rcs", str(lib_path), "sym.o"],
                    cwd=tmp_path,
                    check=True,
                )
                out_lib = tmp_path / "out_lib"
                assert unzipall.extract(lib_path, out_lib) is True
                assert (out_lib / "sym.o").read_bytes() == c_obj.read_bytes()

    if shutil.which("dpkg-deb"):
        pkg = tmp_path / "pkg"
        (pkg / "DEBIAN").mkdir(parents=True)
        (pkg / "DEBIAN" / "control").write_text(
            "Package: testpkg\nVersion: 1.0\nArchitecture: all\n"
            "Maintainer: t@example.com\nDescription: test\n",
            encoding="utf-8",
        )
        (pkg / "usr" / "share" / "doc").mkdir(parents=True)
        (pkg / "usr" / "share" / "doc" / "readme.txt").write_text(
            "from dpkg-deb", encoding="utf-8"
        )
        deb = tmp_path / "real.deb"
        subprocess.run(["dpkg-deb", "--build", str(pkg), str(deb)], check=True)
        out_deb = tmp_path / "out_deb"
        assert unzipall.extract(deb, out_deb) is True
        assert (out_deb / "usr" / "share" / "doc" / "readme.txt").read_text(
            encoding="utf-8"
        ) == "from dpkg-deb"


def test_generic_ar_synthetic(tmp_path: Path) -> None:
    ar_path = tmp_path / "lib.ar"
    ar_path.write_bytes(make_ar([("first.txt", b"111"), ("second.txt", b"2222")]))
    out = tmp_path / "out"
    assert unzipall.extract(ar_path, out) is True
    assert (out / "first.txt").read_bytes() == b"111"
    assert (out / "second.txt").read_bytes() == b"2222"


@pytest.mark.parametrize("comp", ["gz", "xz", "bz2", "raw"])
def test_rpm_extraction(tmp_path: Path, comp: str) -> None:
    cpio_bytes = make_cpio_newc(
        [("etc/app.conf", b"enabled=true\n", stat.S_IFREG | 0o644, 1, 1)]
    )
    rpm = tmp_path / f"sample_{comp}.rpm"
    rpm.write_bytes(make_rpm(cpio_bytes, compression=comp))
    out = tmp_path / f"out_{comp}"
    assert unzipall.extract(rpm, out) is True
    assert (out / "etc" / "app.conf").read_bytes() == b"enabled=true\n"


def test_iso9660_pvd_joliet_and_rock_ridge(tmp_path: Path) -> None:
    # Plain PVD
    iso_pvd = tmp_path / "plain.iso"
    iso_pvd.write_bytes(make_iso9660())
    out_pvd = tmp_path / "out_pvd"
    assert unzipall.extract(iso_pvd, out_pvd) is True
    assert (out_pvd / "HELLO.TXT").read_bytes() == b"hello from iso root\n"
    assert (out_pvd / "SUBDIR" / "NESTED.TXT").read_bytes() == b"nested file content\n"

    # Joliet UCS-2BE
    iso_joliet = tmp_path / "joliet.iso"
    iso_joliet.write_bytes(make_iso9660(joliet=True))
    out_j = tmp_path / "out_joliet"
    assert unzipall.extract(iso_joliet, out_j) is True
    assert (out_j / "Hello World.txt").read_bytes() == b"hello from iso root\n"
    assert (
        out_j / "Sub Folder" / "Nested File.txt"
    ).read_bytes() == b"nested file content\n"

    # Rock Ridge NM
    iso_rr = tmp_path / "rr.iso"
    iso_rr.write_bytes(make_iso9660(rock_ridge=True))
    out_rr = tmp_path / "out_rr"
    assert unzipall.extract(iso_rr, out_rr) is True
    assert (out_rr / "hello_rr.txt").read_bytes() == b"hello from iso root\n"


@pytest.mark.parametrize("ext", [".xar", ".pkg"])
def test_xar_and_pkg_extraction(tmp_path: Path, ext: str) -> None:
    arc = tmp_path / f"sample{ext}"
    arc.write_bytes(
        make_xar(
            [
                ("raw.txt", b"raw bytes", "application/octet-stream"),
                ("gz.txt", b"zlib bytes", "application/x-gzip"),
                ("bz2.txt", b"bz2 bytes", "application/x-bzip2"),
                ("xz.txt", b"xz bytes", "application/x-xz"),
                ("link.txt", b"raw.txt", "symlink"),
            ]
        )
    )
    out = tmp_path / f"out_{ext.lstrip('.')}"
    assert unzipall.extract(arc, out) is True
    assert (out / "raw.txt").read_bytes() == b"raw bytes"
    assert (out / "gz.txt").read_bytes() == b"zlib bytes"
    assert (out / "bz2.txt").read_bytes() == b"bz2 bytes"
    assert (out / "xz.txt").read_bytes() == b"xz bytes"
    assert os.path.islink(out / "link.txt")

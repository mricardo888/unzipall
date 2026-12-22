"""Shared pure-Python archive builders for unzipall tests."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import struct
import tarfile
import zlib
from pathlib import Path
from typing import Optional

from unzipall.backends.lzw import compress_lzw


def make_cpio_newc(
    entries: list[tuple[str, bytes, int, int, int]],
    *,
    magic: bytes = b"070701",
) -> bytes:
    """Build SVR4 newc/crc CPIO archive.

    Each entry is (name, data, mode, ino, nlink).
    """
    out = bytearray()
    for name, data, mode, ino, nlink in [*entries, ("TRAILER!!!", b"", 0, 0, 1)]:
        name_bytes = name.encode("utf-8") + b"\x00"
        hdr = (
            magic
            + f"{ino:08x}".encode("ascii")
            + f"{mode:08x}".encode("ascii")
            + b"00000000"  # uid
            + b"00000000"  # gid
            + f"{nlink:08x}".encode("ascii")
            + b"00000000"  # mtime
            + f"{len(data):08x}".encode("ascii")
            + b"00000000"  # devmajor
            + b"00000000"  # devminor
            + b"00000000"  # rdevmajor
            + b"00000000"  # rdevminor
            + f"{len(name_bytes):08x}".encode("ascii")
            + b"00000000"  # check
        )
        out.extend(hdr)
        out.extend(name_bytes)
        while len(out) % 4:
            out.append(0)
        out.extend(data)
        while len(out) % 4:
            out.append(0)
    return bytes(out)


def make_cpio_odc(entries: list[tuple[str, bytes, int]]) -> bytes:
    """Build POSIX odc (070707) CPIO archive."""
    out = bytearray()
    for ino, (name, data, mode) in enumerate(
        [*entries, ("TRAILER!!!", b"", 0)], start=1
    ):
        name_bytes = name.encode("utf-8") + b"\x00"
        hdr = (
            b"070707"
            + b"000000"  # dev
            + f"{ino:06o}".encode("ascii")
            + f"{mode:06o}".encode("ascii")
            + b"000000"  # uid
            + b"000000"  # gid
            + b"000001"  # nlink
            + b"000000"  # rdev
            + b"00000000000"  # mtime
            + f"{len(name_bytes):06o}".encode("ascii")
            + f"{len(data):011o}".encode("ascii")
        )
        out.extend(hdr)
        out.extend(name_bytes)
        out.extend(data)
    return bytes(out)


def make_cpio_old_bin(
    entries: list[tuple[str, bytes, int]], *, endian: str = "<"
) -> bytes:
    """Build old 16-bit binary CPIO archive (LE or BE)."""
    out = bytearray()
    magic = 0o070707
    for ino, (name, data, mode) in enumerate(
        [*entries, ("TRAILER!!!", b"", 0)], start=1
    ):
        name_bytes = name.encode("utf-8") + b"\x00"
        size_hi = (len(data) >> 16) & 0xFFFF
        size_lo = len(data) & 0xFFFF
        hdr = struct.pack(
            f"{endian}13H",
            magic,
            0,  # dev
            ino,
            mode,
            0,  # uid
            0,  # gid
            1,  # nlink
            0,  # rdev
            0,  # mtime_hi
            0,  # mtime_lo
            len(name_bytes),
            size_hi,
            size_lo,
        )
        out.extend(hdr)
        out.extend(name_bytes)
        if len(name_bytes) % 2:
            out.append(0)
        out.extend(data)
        if len(data) % 2:
            out.append(0)
    return bytes(out)


def make_ar(members: list[tuple[str, bytes]]) -> bytes:
    """Build a minimal UNIX AR archive (usable for .ar and .deb fixtures)."""
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        name_field = f"{name}/".ljust(16).encode("ascii")
        header = (
            name_field
            + b"0".ljust(12)
            + b"0".ljust(6)
            + b"0".ljust(6)
            + b"100644".ljust(8)
            + f"{len(data)}".ljust(10).encode("ascii")
            + b"`\n"
        )
        out.extend(header)
        out.extend(data)
        if len(data) % 2:
            out.extend(b"\n")
    return bytes(out)


def make_deb(files: dict[str, bytes], *, compression: str = "gz") -> bytes:
    """Build a minimal valid .deb archive containing debian-binary, control, data."""
    tar_buf = io.BytesIO()
    mode = f"w:{compression}" if compression else "w"
    with tarfile.open(fileobj=tar_buf, mode=mode) as tf:
        for rel_path, content in files.items():
            ti = tarfile.TarInfo(rel_path)
            ti.size = len(content)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(content))
    suffix = f".{compression}" if compression else ""
    return make_ar(
        [
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", b""),
            (f"data.tar{suffix}", tar_buf.getvalue()),
        ]
    )


def make_rpm(cpio_bytes: bytes, *, compression: str = "gz") -> bytes:
    """Build a minimal synthetic RPM v4 package wrapping a CPIO payload."""
    lead = bytearray(96)
    lead[0:4] = b"\xed\xab\xee\xdb"
    lead[4] = 4  # major version 4
    lead[5] = 0

    sig_data = b"SIG12"  # length 5 -> requires 3 bytes 8-byte alignment padding
    sig_hdr = b"\x8e\xad\xe8\x01\x00\x00\x00\x00" + struct.pack(">II", 0, len(sig_data))
    sig_pad = b"\x00" * ((8 - (len(sig_data) % 8)) % 8)

    main_data = b"META"
    main_hdr = b"\x8e\xad\xe8\x01\x00\x00\x00\x00" + struct.pack(
        ">II", 0, len(main_data)
    )

    if compression == "gz":
        payload = gzip.compress(cpio_bytes)
    elif compression == "xz":
        payload = lzma.compress(cpio_bytes, format=lzma.FORMAT_XZ)
    elif compression == "bz2":
        payload = bz2.compress(cpio_bytes)
    elif compression == "raw":
        payload = cpio_bytes
    else:
        raise ValueError(f"Unknown RPM compression: {compression}")

    return bytes(lead) + sig_hdr + sig_data + sig_pad + main_hdr + main_data + payload


def _iso_dir_record(
    lba: int,
    size: int,
    flags: int,
    ident: bytes,
    system_use: bytes = b"",
) -> bytes:
    pad = b"\x00" if len(ident) % 2 == 0 else b""
    body = (
        struct.pack("<I", lba)
        + struct.pack(">I", lba)
        + struct.pack("<I", size)
        + struct.pack(">I", size)
        + b"\x00" * 7  # recording date/time
        + bytes([flags, 0, 0])  # flags, unit size, interleave gap
        + struct.pack("<H", 1)
        + struct.pack(">H", 1)
        + bytes([len(ident)])
        + ident
        + pad
        + system_use
    )
    dr_len = 2 + len(body)
    return bytes([dr_len, 0]) + body


def make_iso9660(
    *,
    joliet: bool = False,
    rock_ridge: bool = False,
    loop: bool = False,
) -> bytes:
    """Build a minimal 2048-byte-sector ISO 9660 image for testing."""
    bs = 2048
    # Layout: 0..15 system area, 16 PVD, 17 SVD (if joliet) or term, 18 root, 19 sub,
    # 20 file1, 21 file2.
    next_vd = 17
    root_lba = 18
    sub_lba = 19
    file1_lba = 20
    file2_lba = 21

    file1_data = b"hello from iso root\n"
    file2_data = b"nested file content\n"

    def build_vd(vd_type: int, use_joliet: bool) -> bytes:
        vd = bytearray(bs)
        vd[0] = vd_type
        vd[1:6] = b"CD001"
        vd[6] = 1
        if use_joliet:
            vd[88:91] = b"%/E"  # UCS-2 Level 3
        struct.pack_into("<H", vd, 128, bs)
        struct.pack_into(">H", vd, 130, bs)
        root_rec = _iso_dir_record(root_lba, bs, 0x02, b"\x00")
        vd[156 : 156 + len(root_rec)] = root_rec
        return bytes(vd)

    pvd = build_vd(1, False)
    svd = build_vd(2, True) if joliet else None
    term = bytearray(bs)
    term[0] = 255
    term[1:6] = b"CD001"
    term[6] = 1

    # Root directory sector
    root_dir = bytearray(bs)
    pos = 0
    for rec in (
        _iso_dir_record(root_lba, bs, 0x02, b"\x00"),
        _iso_dir_record(root_lba, bs, 0x02, b"\x01"),
        _iso_dir_record(
            file1_lba,
            len(file1_data),
            0x00,
            ("Hello.txt;1".encode("utf-16-be") if joliet else b"HELLO.TXT;1"),
            (
                b"NM" + bytes([5 + len(b"hello_rr.txt"), 1, 0]) + b"hello_rr.txt"
                if rock_ridge
                else b""
            ),
        ),
        _iso_dir_record(
            root_lba if loop else sub_lba,
            bs,
            0x02,
            ("SubDir".encode("utf-16-be") if joliet else b"SUBDIR"),
        ),
    ):
        root_dir[pos : pos + len(rec)] = rec
        pos += len(rec)

    # Subdirectory sector
    sub_dir = bytearray(bs)
    pos = 0
    for rec in (
        _iso_dir_record(sub_lba, bs, 0x02, b"\x00"),
        _iso_dir_record(root_lba, bs, 0x02, b"\x01"),
        _iso_dir_record(
            file2_lba,
            len(file2_data),
            0x00,
            ("Nested.txt;1".encode("utf-16-be") if joliet else b"NESTED.TXT;1"),
        ),
    ):
        sub_dir[pos : pos + len(rec)] = rec
        pos += len(rec)

    sectors: dict[int, bytes] = {
        16: pvd,
        root_lba: bytes(root_dir),
        sub_lba: bytes(sub_dir),
        file1_lba: file1_data.ljust(bs, b"\x00"),
        file2_lba: file2_data.ljust(bs, b"\x00"),
    }
    if svd is not None:
        sectors[17] = svd
        sectors[18] = bytes(root_dir)
        # Move directory/file LBAs? Better keep fixed by placing term after 17 only if
        # we shift LBAs:
        return _make_iso_with_joliet(file1_data, file2_data, loop=loop)
    sectors[next_vd] = bytes(term)

    image = bytearray(22 * bs)
    for lba, sec in sectors.items():
        image[lba * bs : (lba + 1) * bs] = sec
    return bytes(image)


def _make_iso_with_joliet(
    file1_data: bytes, file2_data: bytes, *, loop: bool = False
) -> bytes:
    bs = 2048
    root_lba, sub_lba, f1_lba, f2_lba = 19, 20, 21, 22
    pvd = bytearray(bs)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    struct.pack_into("<H", pvd, 128, bs)
    struct.pack_into(">H", pvd, 130, bs)
    rrec = _iso_dir_record(root_lba, bs, 0x02, b"\x00")
    pvd[156 : 156 + len(rrec)] = rrec

    svd = bytearray(pvd)
    svd[0] = 2
    svd[88:91] = b"%/E"

    term = bytearray(bs)
    term[0] = 255
    term[1:6] = b"CD001"
    term[6] = 1

    root_dir = bytearray(bs)
    pos = 0
    for rec in (
        _iso_dir_record(root_lba, bs, 0x02, b"\x00"),
        _iso_dir_record(root_lba, bs, 0x02, b"\x01"),
        _iso_dir_record(
            f1_lba, len(file1_data), 0x00, "Hello World.txt;1".encode("utf-16-be")
        ),
        _iso_dir_record(
            root_lba if loop else sub_lba, bs, 0x02, "Sub Folder".encode("utf-16-be")
        ),
    ):
        root_dir[pos : pos + len(rec)] = rec
        pos += len(rec)

    sub_dir = bytearray(bs)
    pos = 0
    for rec in (
        _iso_dir_record(sub_lba, bs, 0x02, b"\x00"),
        _iso_dir_record(root_lba, bs, 0x02, b"\x01"),
        _iso_dir_record(
            f2_lba, len(file2_data), 0x00, "Nested File.txt;1".encode("utf-16-be")
        ),
    ):
        sub_dir[pos : pos + len(rec)] = rec
        pos += len(rec)

    image = bytearray(23 * bs)
    image[16 * bs : 17 * bs] = pvd
    image[17 * bs : 18 * bs] = svd
    image[18 * bs : 19 * bs] = term
    image[root_lba * bs : (root_lba + 1) * bs] = root_dir
    image[sub_lba * bs : (sub_lba + 1) * bs] = sub_dir
    image[f1_lba * bs : f1_lba * bs + len(file1_data)] = file1_data
    image[f2_lba * bs : f2_lba * bs + len(file2_data)] = file2_data
    return bytes(image)


def make_xar(
    entries: Optional[list[tuple[str, bytes, str]]] = None,
    *,
    toc_xml_override: Optional[bytes] = None,
) -> bytes:
    """Build a synthetic XAR/PKG archive.

    entries: list of (name, data, encoding_style) or ("dir/name", data, style).
    """
    heap = bytearray()
    file_nodes: list[str] = []
    if entries:
        for name, data, style in entries:
            if style == "application/x-gzip":
                payload = zlib.compress(data)
            elif style == "application/x-bzip2":
                payload = bz2.compress(data)
            elif style == "application/x-xz":
                payload = lzma.compress(data, format=lzma.FORMAT_XZ)
            elif style == "symlink":
                file_nodes.append(
                    f"<file><name>{name}</name><type>symlink</type>"
                    f'<link>{data.decode("utf-8")}</link></file>'
                )
                continue
            else:
                payload = data
            offset = len(heap)
            heap.extend(payload)
            file_nodes.append(
                f"<file><name>{name}</name><type>file</type><mode>0644</mode>"
                f"<data><offset>{offset}</offset><length>{len(payload)}</length>"
                f"<size>{len(data)}</size>"
                f'<encoding style="{style}"/></data></file>'
            )

    xml_bytes = (
        toc_xml_override
        if toc_xml_override is not None
        else (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<xar><toc>{"".join(file_nodes)}</toc></xar>'
        ).encode("utf-8")
    )
    comp_toc = zlib.compress(xml_bytes)
    header = struct.pack(">4sHHQQI", b"xar!", 28, 1, len(comp_toc), len(xml_bytes), 1)
    return header + comp_toc + bytes(heap)


def write_lzw_file(path: Path, data: bytes) -> Path:
    path.write_bytes(compress_lzw(data))
    return path

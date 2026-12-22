"""Performance regression tests comparing against same-host stdlib baselines."""

from __future__ import annotations

import gzip
import os
import shutil
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path

import pytest

import unzipall


@pytest.mark.benchmark
def test_import_time_much_faster_than_baseline() -> None:
    times: list[float] = []
    for _ in range(3):
        t0 = time.perf_counter()
        subprocess.run(
            [sys.executable, "-c", "import unzipall"],
            check=True,
            capture_output=True,
        )
        times.append(time.perf_counter() - t0)
    best = min(times)
    # 1.0.1 baseline was ~0.21s; zero-dep lazy core must stay well under 0.12s
    assert best < 0.12, f"import unzipall took {best:.3f}s (expected < 0.12s)"


@pytest.mark.benchmark
def test_zip_tar_gzip_throughput(tmp_path: Path) -> None:
    # 5,000-member ZIP compared against raw zipfile.ZipFile.extractall
    zpath = tmp_path / "many.zip"
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
        for i in range(5000):
            zf.writestr(f"d{i % 50}/f{i}.txt", b"x" * 2000)
    raw_zip = tmp_path / "raw_zip"
    t0 = time.perf_counter()
    with zipfile.ZipFile(zpath, "r") as zf:
        zf.extractall(raw_zip)
    raw_zip_s = time.perf_counter() - t0
    t0 = time.perf_counter()
    assert unzipall.extract(zpath, tmp_path / "out_zip") is True
    zip_s = time.perf_counter() - t0
    assert zip_s <= max(
        raw_zip_s * 2.5, 2.5
    ), f"5k ZIP took {zip_s:.3f}s vs raw {raw_zip_s:.3f}s"

    # 2,000-member TAR.GZ compared against raw tarfile.TarFile.extractall
    src = tmp_path / "src"
    src.mkdir()
    payload = os.urandom(512) + b"a" * 20_000
    for i in range(2000):
        (src / f"f{i}.bin").write_bytes(payload)
    tpath = tmp_path / "big.tar.gz"
    with tarfile.open(tpath, "w:gz") as tf:
        tf.add(src, arcname="src")
    raw_tar = tmp_path / "raw_tar"
    t0 = time.perf_counter()
    with tarfile.open(tpath, "r:*") as tf:
        if hasattr(tarfile, "data_filter"):
            tf.extractall(raw_tar, filter="data")
        else:
            tf.extractall(raw_tar)
    raw_tar_s = time.perf_counter() - t0
    t0 = time.perf_counter()
    assert unzipall.extract(tpath, tmp_path / "out_tar") is True
    tar_s = time.perf_counter() - t0
    assert tar_s <= max(
        raw_tar_s * 2.5, 2.5
    ), f"2k TAR.GZ took {tar_s:.3f}s vs raw {raw_tar_s:.3f}s"

    # 40 MiB GZ compared against raw gzip + shutil.copyfileobj
    gpath = tmp_path / "big.gz"
    chunk = os.urandom(1 << 19) + b"z" * (1 << 19)
    with gzip.open(gpath, "wb", compresslevel=6) as gf:
        for _ in range(40):
            gf.write(chunk)
    raw_out = tmp_path / "raw_gz"
    raw_out.mkdir()
    t0 = time.perf_counter()
    with gzip.open(gpath, "rb") as src_f, open(raw_out / "big", "wb") as dst_f:
        shutil.copyfileobj(src_f, dst_f, 1 << 20)
    raw_s = time.perf_counter() - t0
    t0 = time.perf_counter()
    assert unzipall.extract(gpath, tmp_path / "out_gz") is True
    gz_s = time.perf_counter() - t0
    assert gz_s <= max(
        raw_s * 1.4, 0.50
    ), f"40 MiB GZ took {gz_s:.3f}s vs raw {raw_s:.3f}s"

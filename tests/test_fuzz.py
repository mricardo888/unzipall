"""Fuzz tests ensuring custom readers only raise ArchiveExtractionError."""

from __future__ import annotations

from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from unzipall.backends.ar import extract_ar
from unzipall.backends.cpio import extract_cpio
from unzipall.backends.iso9660 import extract_iso
from unzipall.backends.lzw import extract_tar_z, extract_z
from unzipall.backends.rpm import extract_rpm
from unzipall.backends.xar import extract_xar
from unzipall.detect import detect_format
from unzipall.exceptions import ArchiveExtractionError
from unzipall.safety import ExtractionSession, SafetyPolicy

_POLICY = SafetyPolicy(max_total_size=2 * (1 << 20), max_files=200, max_depth=16)


def _run_reader(fn: object, path: Path, dest: Path) -> None:
    with ExtractionSession(dest, max(path.stat().st_size, 1), policy=_POLICY) as sess:
        try:
            fn(path, sess, None)  # type: ignore[operator]
        except ArchiveExtractionError:
            pass


@settings(max_examples=40, deadline=None)
@given(payload=st.binary(min_size=0, max_size=2048))
def test_fuzz_detect_and_all_custom_readers(
    tmp_path_factory: object, payload: bytes
) -> None:
    root: Path = tmp_path_factory.mktemp("fuzz")  # type: ignore[attr-defined]
    sample = root / "blob.bin"
    sample.write_bytes(payload)

    # detect_format must never raise
    assert isinstance(detect_format(sample), str)

    for idx, (ext, reader) in enumerate(
        (
            (".z", extract_z),
            (".tar.z", extract_tar_z),
            (".cpio", extract_cpio),
            (".deb", extract_ar),
            (".rpm", extract_rpm),
            (".iso", extract_iso),
            (".xar", extract_xar),
        )
    ):
        arc = root / f"fuzz_{idx}{ext}"
        arc.write_bytes(payload)
        _run_reader(reader, arc, root / f"out_{idx}")

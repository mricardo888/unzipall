"""Tests for 7z (py7zr, 7z CLI, bsdtar CLI) and external CLI runner hardening."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

import unzipall
from unzipall import (
    InvalidPasswordError,
    PasswordRequiredError,
    UnsupportedFormatError,
)
from unzipall.backends import external, optional
from unzipall.backends.external import _classify_cli_error, find_7z, find_bsdtar


def _make_7z_cli(tmp_path: Path, name: str, password: str | None = None) -> Path:
    tool = find_7z()
    if tool is None:
        pytest.skip("7z CLI not available")
    src = tmp_path / "payload_7z.txt"
    src.write_text("seven-zip payload", encoding="utf-8")
    arc = tmp_path / name
    cmd = [tool, "a"]
    if password:
        cmd.extend([f"-p{password}", "-mhe=on"])
    cmd.extend([str(arc), str(src)])
    subprocess.run(cmd, check=True, capture_output=True)
    return arc


def test_7z_via_optional_py7zr(tmp_path: Path) -> None:
    if not optional.has_py7zr():
        pytest.skip("optional py7zr extra not installed")
    arc = _make_7z_cli(tmp_path, "plain.7z")
    out = tmp_path / "out_py7zr"
    assert unzipall.extract(arc, out) is True
    assert (out / "payload_7z.txt").read_text(encoding="utf-8") == "seven-zip payload"

    enc = _make_7z_cli(tmp_path, "enc.7z", password="pw99")
    with pytest.raises(PasswordRequiredError):
        unzipall.extract(enc, tmp_path / "out_none")
    with pytest.raises(InvalidPasswordError):
        unzipall.extract(enc, tmp_path / "out_bad", password="wrong")
    out_ok = tmp_path / "out_ok"
    assert unzipall.extract(enc, out_ok, password="pw99") is True
    assert (out_ok / "payload_7z.txt").read_text(
        encoding="utf-8"
    ) == "seven-zip payload"


def test_7z_via_7z_cli_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if find_7z() is None:
        pytest.skip("7z CLI not available")
    monkeypatch.setattr(external, "has_py7zr", lambda: False)
    arc = _make_7z_cli(tmp_path, "cli.7z")
    out = tmp_path / "out_cli"
    assert unzipall.extract(arc, out) is True
    assert (out / "payload_7z.txt").read_text(encoding="utf-8") == "seven-zip payload"

    enc = _make_7z_cli(tmp_path, "cli_enc.7z", password="Pass!")
    with pytest.raises(PasswordRequiredError):
        unzipall.extract(enc, tmp_path / "out_none")
    with pytest.raises(InvalidPasswordError):
        unzipall.extract(enc, tmp_path / "out_bad", password="Wrong!")
    out_ok = tmp_path / "out_ok"
    assert unzipall.extract(enc, out_ok, password="Pass!") is True
    assert (out_ok / "payload_7z.txt").read_text(
        encoding="utf-8"
    ) == "seven-zip payload"


def test_7z_via_bsdtar_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if find_bsdtar() is None or find_7z() is None:
        pytest.skip("bsdtar or 7z CLI not available")
    arc = _make_7z_cli(tmp_path, "bsdtar.7z")
    monkeypatch.setattr(external, "has_py7zr", lambda: False)
    monkeypatch.setattr(external, "find_7z", lambda: None)
    out = tmp_path / "out_bsdtar"
    assert unzipall.extract(arc, out) is True
    assert (out / "payload_7z.txt").read_text(encoding="utf-8") == "seven-zip payload"


def test_7z_missing_all_backends_mentions_both_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    arc = tmp_path / "fake.7z"
    arc.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 32)
    monkeypatch.setattr(external, "has_py7zr", lambda: False)
    monkeypatch.setattr(external, "find_7z", lambda: None)
    monkeypatch.setattr(external, "find_bsdtar", lambda: None)
    with pytest.raises(UnsupportedFormatError) as exc_info:
        unzipall.extract(arc, tmp_path / "out")
    msg = str(exc_info.value)
    assert "7-Zip" in msg and "unzipall[7z]" in msg


def test_classify_cli_error_and_command_hardening(tmp_path: Path) -> None:
    p = tmp_path / "-dash.rar"
    assert isinstance(
        _classify_cli_error("7z", 2, "", "Wrong password", p, "bad"),
        InvalidPasswordError,
    )
    assert isinstance(
        _classify_cli_error("7z", 2, "", "Enter password:", p, None),
        PasswordRequiredError,
    )
    assert isinstance(
        _classify_cli_error("7z", 2, "", "No space left on device", p, None),
        unzipall.DiskSpaceError,
    )
    assert isinstance(
        _classify_cli_error("7z", 2, "", "Permission denied", p, None),
        unzipall.ExtractionPermissionError,
    )
    assert isinstance(
        _classify_cli_error("7z", 2, "", "Cannot open the file as archive", p, None),
        unzipall.CorruptedArchiveError,
    )

    _, cmd_7z = external._7z_command("/usr/bin/7z", str(p), None, tmp_path / "st")
    assert "--" in cmd_7z
    assert cmd_7z.index("--") < cmd_7z.index(str(p))

    _, cmd_unrar = external._unrar_command(
        "/usr/bin/unrar", str(p), None, tmp_path / "st"
    )
    assert "-p-" in cmd_unrar and "--" in cmd_unrar

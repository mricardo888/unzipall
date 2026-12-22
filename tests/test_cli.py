"""Tests for the unzipall command-line interface."""

from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

import pytest

import unzipall
from unzipall.cli import main


def test_cli_version_and_list_formats(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert unzipall.__version__ in captured.out

    assert main(["--list-formats"]) == 0
    listed = capsys.readouterr().out
    assert ".zip" in listed and ".cpio" in listed and ".iso" in listed


def test_cli_extract_overwrite_and_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    arc = tmp_path / "sample.zip"
    with zipfile.ZipFile(arc, "w") as zf:
        zf.writestr("hello.txt", "first")
    out = tmp_path / "out"

    assert main([str(arc), str(out)]) == 0
    assert (out / "hello.txt").read_text(encoding="utf-8") == "first"

    # Without --overwrite -> exit code 10 (FileConflictError)
    assert main([str(arc), str(out)]) == 10
    # With --overwrite -> succeeds
    assert main(["--overwrite", str(arc), str(out)]) == 0
    # --max-size violation -> exit code 9 (ArchiveTooLargeError)
    large = tmp_path / "big.zip"
    with zipfile.ZipFile(large, "w") as zf:
        zf.writestr("big.bin", b"x" * 2048)
    assert main(["--max-size", "100", str(large), str(tmp_path / "out2")]) == 9
    # Invalid --max-size -> 1
    assert main(["--max-size", "0", str(arc), str(out)]) == 1
    # Missing archive arg -> 1
    assert main([]) == 1
    capsys.readouterr()


def test_cli_ask_password_and_password_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    arc = tmp_path / "plain.zip"
    with zipfile.ZipFile(arc, "w") as zf:
        zf.writestr("ok.txt", "yes")
    monkeypatch.setattr("getpass.getpass", lambda _prompt: "secret")
    assert main(["--ask-password", str(arc), str(tmp_path / "o1")]) == 0

    monkeypatch.setattr(sys, "stdin", io.StringIO("secret\n"))
    assert main(["--password-stdin", str(arc), str(tmp_path / "o2")]) == 0

    assert main(["-p", "secret", str(arc), str(tmp_path / "o3")]) == 0
    err = capsys.readouterr().err
    assert "Warning:" in err

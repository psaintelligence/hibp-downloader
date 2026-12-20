import os
from pathlib import Path
from uuid import uuid4

import pytest

from ..helpers.content_inspect import is_match_error_warn
from ..helpers.exec_helpers import exec_command

pytestmark = pytest.mark.live


def test_exec_generate(tmp_path: Path) -> None:
    prefix = str(uuid4().hex)[0:4]
    data_path = str(tmp_path / prefix)
    filename = str(tmp_path / f"{prefix}.output")

    # fmt: off
    args = [
        "--data-path", data_path,
        "download",
        "--first-hash", f"{prefix}0",
        "--last-hash", f"{prefix}4",
    ]
    # fmt: on
    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "hibp-downloader | HIBP Downloader" in stderr.decode()
    if is_match_error_warn(content=stderr.decode(), match_excludes=["does not exist, creating it now"]):
        raise AssertionError("ERROR/WARN detected in hibp response")

    assert "hibp-downloader | Finished in " in stderr.decode()
    assert "hibp-downloader | Done" in stderr.decode()

    # fmt: off
    args = [
        "--data-path", data_path,
        "generate",
        "--first-hash", f"{prefix}0",
        "--last-hash", f"{prefix}4",
        "--filename", filename,
    ]
    # fmt: on
    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "hibp-downloader | HIBP Downloader" in stderr.decode()
    if is_match_error_warn(content=stderr.decode(), match_excludes=[]):
        raise AssertionError("ERROR/WARN detected in hibp response")

    if not os.path.isfile(filename):
        raise FileNotFoundError(f"Unable to locate output file {filename}")

    content = Path(filename).read_text(encoding="utf8")
    assert not content.startswith("\n")
    lines = content.splitlines()
    assert len(lines) > 500
    for line in lines:
        assert ":" in line
        assert ".gz" not in line


def test_exec_generate_sha1(tmp_path: Path) -> None:
    prefix = str(uuid4().hex)[0:4]
    data_path = str(tmp_path / prefix)
    filename = str(tmp_path / f"{prefix}.output")
    hash_type = "sha1"

    # fmt: off
    args = [
        "--data-path", data_path,
        "download",
        "--first-hash", f"{prefix}0",
        "--last-hash", f"{prefix}4",
        "--hash-type", hash_type,
    ]
    # fmt: on
    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "hibp-downloader | HIBP Downloader" in stderr.decode()
    if is_match_error_warn(content=stderr.decode(), match_excludes=["does not exist, creating it now"]):
        raise AssertionError("ERROR/WARN detected in hibp response")

    assert "hibp-downloader | Finished in " in stderr.decode()
    assert "hibp-downloader | Done" in stderr.decode()

    # fmt: off
    args = [
        "--data-path", data_path,
        "generate",
        "--first-hash", f"{prefix}0",
        "--last-hash", f"{prefix}4",
        "--hash-type", hash_type,
        "--filename", filename,
    ]
    # fmt: on
    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "hibp-downloader | HIBP Downloader" in stderr.decode()
    if is_match_error_warn(content=stderr.decode(), match_excludes=[]):
        raise AssertionError("ERROR/WARN detected in hibp response")

    lines = Path(filename).read_text(encoding="utf8").splitlines()
    assert len(lines) > 500


def test_exec_generate_ntlm(tmp_path: Path) -> None:
    prefix = str(uuid4().hex)[0:4]
    data_path = str(tmp_path / prefix)
    filename = str(tmp_path / f"{prefix}.output")
    hash_type = "ntlm"

    # fmt: off
    args = [
        "--data-path", data_path,
        "download",
        "--first-hash", f"{prefix}0",
        "--last-hash", f"{prefix}4",
        "--hash-type", hash_type,
    ]
    # fmt: on
    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "hibp-downloader | HIBP Downloader" in stderr.decode()
    if is_match_error_warn(content=stderr.decode(), match_excludes=["does not exist, creating it now"]):
        raise AssertionError("ERROR/WARN detected in hibp response")

    assert "hibp-downloader | Finished in " in stderr.decode()
    assert "hibp-downloader | Done" in stderr.decode()

    # fmt: off
    args = [
        "--data-path", data_path,
        "generate",
        "--first-hash", f"{prefix}0",
        "--last-hash", f"{prefix}4",
        "--hash-type", hash_type,
        "--filename", filename,
    ]
    # fmt: on
    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "hibp-downloader | HIBP Downloader" in stderr.decode()
    if is_match_error_warn(content=stderr.decode(), match_excludes=[]):
        raise AssertionError("ERROR/WARN detected in hibp response")

    lines = Path(filename).read_text(encoding="utf8").splitlines()
    assert len(lines) > 500


def test_exec_generate_w_metadata_path(tmp_path: Path) -> None:
    prefix = str(uuid4().hex)[0:4]
    data_path = str(tmp_path / "data" / prefix)
    metadata_path = str(tmp_path / "metadata" / prefix)
    filename = str(tmp_path / f"{prefix}.output")

    # fmt: off
    args = [
        "--data-path", data_path,
        "--metadata-path", metadata_path,
        "download",
        "--first-hash", f"{prefix}0",
        "--last-hash", f"{prefix}4",
    ]
    # fmt: on
    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "hibp-downloader | HIBP Downloader" in stderr.decode()
    if is_match_error_warn(content=stderr.decode(), match_excludes=["does not exist, creating it now"]):
        raise AssertionError("ERROR/WARN detected in hibp response")

    assert "hibp-downloader | Finished in " in stderr.decode()
    assert "hibp-downloader | Done" in stderr.decode()

    # fmt: off
    args = [
        "--data-path", data_path,
        "--metadata-path", metadata_path,
        "generate",
        "--first-hash", f"{prefix}0",
        "--last-hash", f"{prefix}4",
        "--filename", filename,
    ]
    # fmt: on
    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "hibp-downloader | HIBP Downloader" in stderr.decode()
    if is_match_error_warn(content=stderr.decode(), match_excludes=[]):
        raise AssertionError("ERROR/WARN detected in hibp response")

    lines = Path(filename).read_text(encoding="utf8").splitlines()
    assert len(lines) > 500

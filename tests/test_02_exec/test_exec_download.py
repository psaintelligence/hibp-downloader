from pathlib import Path
from uuid import uuid4

import pytest

from ..helpers.content_inspect import is_match_error_warn
from ..helpers.exec_helpers import exec_command

pytestmark = pytest.mark.live


def test_exec_download(tmp_path: Path) -> None:
    prefix = str(uuid4().hex)[0:4]
    data_path = str(tmp_path / prefix)

    # fmt: off
    args = [
        "--debug",
        "--data-path", data_path,
        "download",
        "--first-hash", f"{prefix}0",
        "--last-hash", f"{prefix}f"
    ]
    # fmt: on
    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "hibp-downloader | HIBP Downloader" in stderr.decode()
    if is_match_error_warn(content=stderr.decode(), match_excludes=["does not exist, creating it now"]):
        raise AssertionError("ERROR/WARN detected in hibp response")

    assert "hibp-downloader | Queue worker process 0 finished" in stderr.decode()
    assert "hibp-downloader | Finished in " in stderr.decode()
    assert "hibp-downloader | Done" in stderr.decode()


def test_exec_download_sha1(tmp_path: Path) -> None:
    prefix = str(uuid4().hex)[0:4]
    data_path = str(tmp_path / prefix)
    hash_type = "sha1"

    # fmt: off
    args = [
        "--debug",
        "--data-path", data_path,
        "download",
        "--first-hash", f"{prefix}0",
        "--last-hash", f"{prefix}f",
        "--hash-type", hash_type,
    ]
    # fmt: on
    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "hibp-downloader | HIBP Downloader" in stderr.decode()
    if is_match_error_warn(content=stderr.decode(), match_excludes=["does not exist, creating it now"]):
        raise AssertionError("ERROR/WARN detected in hibp response")

    assert "hibp-downloader | Queue worker process 0 finished" in stderr.decode()
    assert "hibp-downloader | Finished in " in stderr.decode()
    assert "hibp-downloader | Done" in stderr.decode()


def test_exec_download_ntlm(tmp_path: Path) -> None:
    prefix = str(uuid4().hex)[0:4]
    data_path = str(tmp_path / prefix)
    hash_type = "ntlm"

    # fmt: off
    args = [
        "--debug",
        "--data-path", data_path,
        "download",
        "--first-hash", f"{prefix}0",
        "--last-hash", f"{prefix}f",
        "--hash-type", hash_type,
    ]
    # fmt: on
    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "hibp-downloader | HIBP Downloader" in stderr.decode()
    if is_match_error_warn(content=stderr.decode(), match_excludes=["does not exist, creating it now"]):
        raise AssertionError("ERROR/WARN detected in hibp response")

    assert "hibp-downloader | Queue worker process 0 finished" in stderr.decode()
    assert "hibp-downloader | Finished in " in stderr.decode()
    assert "hibp-downloader | Done" in stderr.decode()


def test_exec_download_w_metadata_path(tmp_path: Path) -> None:
    prefix = str(uuid4().hex)[0:4]
    data_path = str(tmp_path / "data" / prefix)
    metadata_path = str(tmp_path / "metadata" / prefix)

    # fmt: off
    args = [
        "--debug",
        "--data-path", data_path,
        "--metadata-path", metadata_path,
        "download",
        "--first-hash", f"{prefix}0",
        "--last-hash", f"{prefix}f"
    ]
    # fmt: on
    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "hibp-downloader | HIBP Downloader" in stderr.decode()
    if is_match_error_warn(content=stderr.decode(), match_excludes=["does not exist, creating it now"]):
        raise AssertionError("ERROR/WARN detected in hibp response")

    assert "hibp-downloader | Queue worker process 0 finished" in stderr.decode()
    assert "hibp-downloader | Finished in " in stderr.decode()
    assert "hibp-downloader | Done" in stderr.decode()

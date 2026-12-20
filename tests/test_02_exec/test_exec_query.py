import json
from pathlib import Path

import pytest

from ..helpers.content_inspect import is_match_error_warn
from ..helpers.exec_helpers import exec_command

pytestmark = pytest.mark.live


def test_exec_query_w_metadata(tmp_path: Path) -> None:
    password = "foobar"
    password_hash = "8843D7F92416211DE9EBB963FF4CE28125932878"
    prefix = password_hash[0:5]
    data_path = str(tmp_path / "data" / prefix)
    metadata_path = str(tmp_path / "metadata" / prefix)

    # fmt: off
    args = [
        "--data-path", data_path,
        "--metadata-path", metadata_path,
        "download",
        "--first-hash", prefix,
        "--last-hash", prefix,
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
        "query",
        "--password", password,
    ]
    # fmt: on
    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "hibp-downloader | HIBP Downloader" in stderr.decode()
    if is_match_error_warn(content=stderr.decode(), match_excludes=["Password supplied via --password CLI option"]):
        raise AssertionError("ERROR/WARN detected in hibp response")

    data = json.loads(stdout)
    assert data.get("status") == "Found"


def test_exec_query_sha1(tmp_path: Path) -> None:
    password = "foobar"
    password_hash = "8843D7F92416211DE9EBB963FF4CE28125932878"
    hash_type = "sha1"
    prefix = password_hash[0:5]
    data_path = str(tmp_path / prefix)

    # fmt: off
    args = [
        "--data-path", data_path,
        "download",
        "--first-hash", prefix,
        "--last-hash", prefix,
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
        "query",
        "--password", password,
        "--hash-type", hash_type,
    ]
    # fmt: on
    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "hibp-downloader | HIBP Downloader" in stderr.decode()
    if is_match_error_warn(content=stderr.decode(), match_excludes=["Password supplied via --password CLI option"]):
        raise AssertionError("ERROR/WARN detected in hibp response")

    data = json.loads(stdout)
    assert data.get("status") == "Found"


def test_exec_query_ntlm(tmp_path: Path) -> None:
    password = "foobar"
    password_hash = "BAAC3929FABC9E6DCD32421BA94A84D4"
    hash_type = "ntlm"
    prefix = password_hash[0:5]
    data_path = str(tmp_path / prefix)

    # fmt: off
    args = [
        "--data-path", data_path,
        "download",
        "--first-hash", prefix,
        "--last-hash", prefix,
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
        "query",
        "--password", password,
        "--hash-type", hash_type,
    ]
    # fmt: on
    stdout, stderr, rc = exec_command("hibp-downloader", args=args)

    assert rc == 0
    assert "hibp-downloader | HIBP Downloader" in stderr.decode()
    if is_match_error_warn(content=stderr.decode(), match_excludes=["Password supplied via --password CLI option"]):
        raise AssertionError("ERROR/WARN detected in hibp response")

    data = json.loads(stdout)
    assert data.get("status") == "Found"

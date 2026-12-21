import asyncio
import gzip
import json
from pathlib import Path

import pytest

from hibp_downloader.commands.hibp_generate import pwnedpasswords_datastore_sorted_gather
from hibp_downloader.commands.hibp_query import _has_cli_password_arg, pwnedpasswords_query_datastore
from hibp_downloader.commands.hibp_validate import verify_local_datafile
from hibp_downloader.exceptions import HibpDownloaderException
from hibp_downloader.lib.filedata import (
    generate_filepath,
    load_datafile,
    load_metadata,
    save_bytesfile,
    save_datafile,
    save_metadatafile,
)
from hibp_downloader.lib.hashing import hashed_sha1, hashed_sha256
from hibp_downloader.models import HashType, PrefixMetadata, PrefixMetadataDataSource

from ..helpers.exec_helpers import exec_command


def _make_gz(lines: list[str], trailing_newline: bool = True) -> bytes:
    payload = "\r\n".join(lines) + ("\r\n" if trailing_newline else "")
    return gzip.compress(payload.encode("utf8"))


def test_save_bytesfile_is_atomic_and_leaves_no_tmp_files(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "sample.bin"

    async def run() -> None:
        await save_bytesfile(target, b"first-version")
        assert target.read_bytes() == b"first-version"
        await save_bytesfile(target, b"second-version")
        assert target.read_bytes() == b"second-version"

    asyncio.run(run())
    leftover_tmp = list(target.parent.glob("*.tmp"))
    assert leftover_tmp == []


def test_load_datafile_handles_corrupt_gzip_and_trailing_newline(tmp_path: Path) -> None:
    prefix = "0000a"
    gz_bytes = _make_gz(
        [
            "00000000000000000000000000000000001:5",
            "00000000000000000000000000000000002:9",
        ],
        trailing_newline=True,
    )

    async def run() -> None:
        await save_datafile(tmp_path, "sha1", prefix, "gz", gz_bytes)
        content, _ = await load_datafile(tmp_path, "sha1", prefix, "gz", decompression_type="gzip", prepend_prefix=True)
        lines = content.split("\n")
        assert lines == [
            "0000A00000000000000000000000000000000001:5",
            "0000A00000000000000000000000000000000002:9",
        ]

        # Corrupt gzip must raise HibpDownloaderException cleanly
        bad_path = generate_filepath(tmp_path, "sha1", "0000b", "gz")
        await save_bytesfile(bad_path, b"not-a-gzip-stream")
        with pytest.raises(HibpDownloaderException, match="Failed to decompress"):
            await load_datafile(tmp_path, "sha1", "0000b", "gz", decompression_type="gzip", prepend_prefix=True)

    asyncio.run(run())


def test_load_metadata_handles_invalid_and_non_dict_json(tmp_path: Path) -> None:
    prefix = "0000c"

    async def run() -> None:
        await save_datafile(tmp_path, "sha1", prefix, "gz", _make_gz(["00000000000000000000000000000000001:1"]))
        meta_path = generate_filepath(tmp_path, "sha1", prefix, "meta")

        # Non-dict JSON (list) -> TypeError previously uncaught
        await save_bytesfile(meta_path, b"[1, 2, 3]")
        meta = await load_metadata(tmp_path, tmp_path, "sha1", prefix)
        assert meta.prefix == prefix
        assert meta.etag is None

        # Unknown key in JSON dict -> TypeError previously uncaught
        await save_bytesfile(meta_path, b'{"unexpected_field": 123}')
        meta2 = await load_metadata(tmp_path, tmp_path, "sha1", prefix)
        assert meta2.prefix == prefix
        assert meta2.etag is None

    asyncio.run(run())


def test_generate_no_leading_blank_line_and_no_bogus_prefix_line(tmp_path: Path) -> None:
    data_path = tmp_path / "data"
    out_file = tmp_path / "generated.txt"

    async def run() -> None:
        await save_datafile(
            data_path,
            "sha1",
            "00000",
            "gz",
            _make_gz(["00000000000000000000000000000000001:1", "00000000000000000000000000000000002:2"]),
        )
        await save_datafile(
            data_path,
            "sha1",
            "00001",
            "gz",
            _make_gz(["00000000000000000000000000000000003:3"]),
        )
        await pwnedpasswords_datastore_sorted_gather(
            filename=out_file,
            hash_type=HashType.sha1,
            first_hash="00000",
            last_hash="00001",
            chunk_size=1,
            data_path=data_path,
        )

    asyncio.run(run())

    raw = out_file.read_text(encoding="utf8")
    assert not raw.startswith("\n")
    assert raw.endswith("\n")
    lines = raw.splitlines()
    assert lines == [
        "0000000000000000000000000000000000000001:1",
        "0000000000000000000000000000000000000002:2",
        "0000100000000000000000000000000000000003:3",
    ]


def test_generate_and_query_do_not_require_metadata_dir(tmp_path: Path) -> None:
    data_path = tmp_path / "data"
    nonexistent_meta = tmp_path / "does-not-exist-meta"
    out_file = tmp_path / "out.txt"

    pw_hash = hashed_sha1("foobar").upper()
    prefix = pw_hash[:5].lower()
    suffix = pw_hash[5:]

    async def seed() -> None:
        await save_datafile(data_path, "sha1", prefix, "gz", _make_gz([f"{suffix}:42"]))

    asyncio.run(seed())

    # query succeeds even though --metadata-path does not exist
    stdout, stderr, rc = exec_command(
        "hibp-downloader",
        ["--data-path", str(data_path), "--metadata-path", str(nonexistent_meta), "query"],
        env={"HIBPDL_PASSWORD": "foobar"},
    )
    assert rc == 0, stderr.decode()
    parsed = json.loads(stdout.decode())
    assert parsed["status"] == "Found"
    assert parsed["hibp_count"] == 42

    # generate succeeds even though --metadata-path does not exist
    _, stderr_g, rc_g = exec_command(
        "hibp-downloader",
        [
            "--data-path",
            str(data_path),
            "--metadata-path",
            str(nonexistent_meta),
            "generate",
            "--first-hash",
            prefix,
            "--last-hash",
            prefix,
            "--filename",
            str(out_file),
        ],
    )
    assert rc_g == 0, stderr_g.decode()
    assert out_file.read_text(encoding="utf8").splitlines() == [f"{pw_hash}:42"]


def test_query_exact_hash_match_malformed_count_and_password_equals_warning(tmp_path: Path) -> None:
    assert _has_cli_password_arg(["query", "--password", "secret"]) is True
    assert _has_cli_password_arg(["query", "--password=secret"]) is True
    assert _has_cli_password_arg(["query", "--hash-type", "sha1"]) is False

    data_path = tmp_path / "data"
    pw_hash = hashed_sha1("foobar").upper()
    prefix = pw_hash[:5].lower()
    suffix = pw_hash[5:]

    async def run() -> None:
        # 1. File contains a line where target hash only appears in a malformed/longer token — must NOT match!
        await save_datafile(data_path, "sha1", prefix, "gz", _make_gz([f"{suffix}EXTRA:99"]))
        res_str = await pwnedpasswords_query_datastore(pw_hash.lower(), HashType.sha1, data_path=data_path)
        assert json.loads(res_str)["status"] == "Not Found"

        # 2. Exact match with non-integer count — must not crash with ValueError
        await save_datafile(data_path, "sha1", prefix, "gz", _make_gz([f"{suffix}:notanint"]))
        res_str2 = await pwnedpasswords_query_datastore(pw_hash.lower(), HashType.sha1, data_path=data_path)
        parsed2 = json.loads(res_str2)
        assert parsed2["status"] == "Found"
        assert parsed2["hibp_count"] is None

    asyncio.run(run())

    # 3. CLI --password=secret triggers warning
    _, stderr, rc = exec_command(
        "hibp-downloader",
        ["--data-path", str(data_path), "query", "--password=foobar"],
    )
    assert rc == 0
    assert "Password supplied via --password CLI option" in stderr.decode()


def test_validate_corruption_checksum_dry_run_and_oserror_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_path = tmp_path / "data"
    valid_gz = _make_gz(["00000000000000000000000000000000001:5"])
    html_gz = gzip.compress(b"<html>502 Bad Gateway</html>")

    async def run() -> None:
        # 00000: valid gzip + matching checksum
        await save_datafile(data_path, "sha1", "00000", "gz", valid_gz)
        await save_metadatafile(
            data_path,
            "sha1",
            "00000",
            PrefixMetadata(
                prefix="00000",
                hash_type=HashType.sha1,
                content_checksum=hashed_sha256(valid_gz),
                data_source=PrefixMetadataDataSource.remote_source_remote_cache,
            ),
        )
        assert await verify_local_datafile("00000", HashType.sha1, data_path, data_path, "gzip") == "valid"

        # 00001: valid gzip containing HTML error page (NOT valid HIBP format)
        await save_datafile(data_path, "sha1", "00001", "gz", html_gz)
        # dry-run detects corruption without deleting
        assert (
            await verify_local_datafile("00001", HashType.sha1, data_path, data_path, "gzip", dry_run=True)
            == "corrupted"
        )
        assert generate_filepath(data_path, "sha1", "00001", "gz").exists()
        # non-dry-run deletes confirmed corrupt file
        assert (
            await verify_local_datafile("00001", HashType.sha1, data_path, data_path, "gzip", dry_run=False)
            == "corrupted"
        )
        assert not generate_filepath(data_path, "sha1", "00001", "gz").exists()

        # 00002: valid gzip & valid HIBP format, but SHA-256 checksum mismatches metadata
        await save_datafile(data_path, "sha1", "00002", "gz", valid_gz)
        await save_metadatafile(
            data_path,
            "sha1",
            "00002",
            PrefixMetadata(
                prefix="00002",
                hash_type=HashType.sha1,
                content_checksum="0" * 64,
                data_source=PrefixMetadataDataSource.remote_source_remote_cache,
            ),
        )
        assert (
            await verify_local_datafile("00002", HashType.sha1, data_path, data_path, "gzip", dry_run=True)
            == "corrupted"
        )
        assert generate_filepath(data_path, "sha1", "00002", "gz").exists()
        assert (
            await verify_local_datafile("00002", HashType.sha1, data_path, data_path, "gzip", dry_run=False)
            == "corrupted"
        )
        assert not generate_filepath(data_path, "sha1", "00002", "gz").exists()
        assert not generate_filepath(data_path, "sha1", "00002", "meta").exists()

        # 00003: transient OSError / PermissionError during read MUST NOT delete data or metadata!
        await save_datafile(data_path, "sha1", "00003", "gz", valid_gz)
        await save_metadatafile(
            data_path,
            "sha1",
            "00003",
            PrefixMetadata(
                prefix="00003",
                hash_type=HashType.sha1,
                content_checksum=hashed_sha256(valid_gz),
                data_source=PrefixMetadataDataSource.remote_source_remote_cache,
            ),
        )

        def failing_open(*args, **kwargs):
            raise PermissionError("Simulated transient permission error")

        monkeypatch.setattr("hibp_downloader.commands.hibp_validate.aiofiles.open", failing_open)
        assert await verify_local_datafile("00003", HashType.sha1, data_path, data_path, "gzip") == "error"
        assert generate_filepath(data_path, "sha1", "00003", "gz").exists()
        assert generate_filepath(data_path, "sha1", "00003", "meta").exists()

    asyncio.run(run())


def test_validate_cli_exit_codes_and_tilde_expansion(tmp_path: Path) -> None:
    fake_home = tmp_path / "fakehome"
    data_dir = fake_home / "hibp-data"
    valid_gz = _make_gz(["00000000000000000000000000000000001:5"])

    async def seed() -> None:
        await save_datafile(data_dir, "sha1", "00000", "gz", valid_gz)
        await save_metadatafile(
            data_dir,
            "sha1",
            "00000",
            PrefixMetadata(
                prefix="00000",
                hash_type=HashType.sha1,
                content_checksum=hashed_sha256(valid_gz),
                data_source=PrefixMetadataDataSource.remote_source_remote_cache,
            ),
        )

    asyncio.run(seed())

    home_env = {
        "HOME": str(fake_home),
        "USERPROFILE": str(fake_home),
        "HOMEDRIVE": "",
        "HOMEPATH": "",
    }

    # Valid range using ~/ expansion -> exit 0
    _, stderr, rc = exec_command(
        "hibp-downloader",
        ["--data-path", "~/hibp-data", "validate", "--first-hash", "00000", "--last-hash", "00000"],
        env=home_env,
    )
    assert rc == 0, stderr.decode()
    assert "Valid datafiles:    1" in stderr.decode()

    # Range with missing file -> exit 1
    _, stderr2, rc2 = exec_command(
        "hibp-downloader",
        ["--data-path", "~/hibp-data", "validate", "--first-hash", "00000", "--last-hash", "00001", "--dry-run"],
        env=home_env,
    )
    assert rc2 == 1
    assert "Missing datafiles:  1" in stderr2.decode()

    # query with ~/ expansion works
    stdout_q, stderr_q, rc_q = exec_command(
        "hibp-downloader",
        ["--data-path", "~/hibp-data", "query"],
        env={**home_env, "HIBPDL_PASSWORD": "not-in-00000"},
    )
    assert rc_q == 0, stderr_q.decode()
    assert Path(json.loads(stdout_q.decode())["data_path"]) == data_dir

    # generate with ~/ expansion works
    _, stderr_g, rc_g = exec_command(
        "hibp-downloader",
        [
            "--data-path",
            "~/hibp-data",
            "generate",
            "--first-hash",
            "00000",
            "--last-hash",
            "00000",
            "--filename",
            "~/out.txt",
        ],
        env=home_env,
    )
    assert rc_g == 0, stderr_g.decode()
    assert (fake_home / "out.txt").read_text(encoding="utf8").splitlines() == [
        "0000000000000000000000000000000000000001:5"
    ]

import asyncio
import gzip
import logging
import ssl
import warnings
from datetime import datetime, timezone
from multiprocessing import Queue
from pathlib import Path
from typing import Any

import httpx
import pytest

from hibp_downloader import __version__
from hibp_downloader.commands.hibp_download import (
    QUEUE_WORKER_EXIT_SENTINEL,
    pwnedpasswords_get,
    pwnedpasswords_get_and_store_async,
    results_queue_processor,
    to_mbytes,
)
from hibp_downloader.commands.hibp_generate import pwnedpasswords_datastore_sorted_gather
from hibp_downloader.commands.hibp_validate import verify_local_datafile
from hibp_downloader.exceptions import HibpDownloaderException
from hibp_downloader.lib import app as app_module
from hibp_downloader.lib.filedata import (
    generate_filepath,
    is_valid_gzip,
    load_datafile,
    save_bytesfile,
    save_datafile,
)
from hibp_downloader.lib.hashing import hashed_ntlm, hashed_sha1
from hibp_downloader.lib.http import _parse_retry_after, httpx_binary_response, httpx_client_options, redact_proxy_url
from hibp_downloader.models import (
    HashType,
    PrefixMetadata,
    PrefixMetadataDataSource,
    QueueItemStatsCompute,
)

from ..helpers.content_inspect import is_match_error_warn
from ..helpers.exec_helpers import exec_command

VALID_HIBP_GZ = gzip.compress(b"00000000000000000000000000000000001:5\r\n")


def test_download_rejects_invalid_cert_and_proxy_with_nonzero_exit(tmp_path: Path) -> None:
    data_path = str(tmp_path / "data")

    _, stderr_cert, rc_cert = exec_command(
        "hibp-downloader",
        [
            "--data-path",
            data_path,
            "download",
            "--first-hash",
            "00000",
            "--last-hash",
            "00000",
            "--http-certificates",
            str(tmp_path / "missing-ca.pem"),
        ],
    )
    assert rc_cert != 0
    assert "Certificate path does not exist" in stderr_cert.decode()

    _, stderr_proxy, rc_proxy = exec_command(
        "hibp-downloader",
        [
            "--data-path",
            data_path,
            "download",
            "--first-hash",
            "00000",
            "--last-hash",
            "00000",
            "--http-proxy",
            "ftp://user:secret@proxy.example:21",
        ],
    )
    assert rc_proxy != 0
    assert "Invalid HTTP proxy URL" in stderr_proxy.decode()
    assert "secret" not in stderr_proxy.decode()


def test_httpx_client_options_uses_ssl_context_without_deprecation(tmp_path: Path) -> None:
    import certifi

    ca_file = certifi.where()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        opts = httpx_client_options(verify=ca_file)
    assert isinstance(opts["verify"], ssl.SSLContext)
    assert opts["headers"]["User-Agent"] == f"hibp-downloader/{__version__}"
    assert not any(issubclass(w.category, DeprecationWarning) for w in caught)

    capath_opts = httpx_client_options(verify=str(tmp_path))
    assert isinstance(capath_opts["verify"], ssl.SSLContext)


def test_redact_proxy_url_and_download_debug_log(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    assert redact_proxy_url("") == ""
    assert redact_proxy_url("http://proxy.local:8080") == "http://proxy.local:8080"
    assert redact_proxy_url("http://alice:s3cr3t@proxy.local:8080") == "http://***:***@proxy.local:8080"
    assert redact_proxy_url("http://alice:s3cr3t@[::1]:8080") == "http://***:***@[::1]:8080"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=httpx.ByteStream(VALID_HIBP_GZ))

    async def run() -> None:
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            await pwnedpasswords_get_and_store_async(
                prefix="00000",
                hash_type=HashType.sha1,
                data_path=tmp_path,
                metadata_path=tmp_path,
                encoding_type="gzip",
                http_timeout=5,
                http_max_retries=1,
                http_proxy="http://alice:s3cr3t@proxy.local:8080",
                http_certificates="",
                http_debug=False,
                ignore_etag=False,
                local_cache_ttl=0,
                worker_index=0,
                http_client=client,
            )

    with caplog.at_level(logging.DEBUG, logger="hibp-downloader"):
        asyncio.run(run())

    combined = "\n".join(rec.getMessage() for rec in caplog.records)
    assert "s3cr3t" not in combined
    assert "***:***@proxy.local:8080" in combined


def test_query_debug_does_not_log_full_hash(tmp_path: Path) -> None:
    pw = "super-secret-audit-password"
    for hash_type, full_hash in (
        ("sha1", hashed_sha1(pw)),
        ("ntlm", hashed_ntlm(pw)),
    ):
        _, stderr, rc = exec_command(
            "hibp-downloader",
            ["--debug", "--data-path", str(tmp_path), "query", "--hash-type", hash_type],
            env={"HIBPDL_PASSWORD": pw},
        )
        assert rc == 0
        stderr_text = stderr.decode().lower()
        assert full_hash.lower() not in stderr_text
        assert full_hash[:5].lower() in stderr_text


def test_parse_retry_after_rejects_non_finite() -> None:
    assert _parse_retry_after("nan") is None
    assert _parse_retry_after("NaN") is None
    assert _parse_retry_after("inf") is None
    assert _parse_retry_after("-inf") is None
    assert _parse_retry_after("Infinity") is None


def test_http_content_length_cap_rejected_before_streaming() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-length": "999999999"}, stream=httpx.ByteStream(b"x"))

    async def run() -> None:
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            with pytest.raises(HibpDownloaderException, match="Content-Length"):
                await httpx_binary_response(
                    url="https://api.pwnedpasswords.com/range/00001",
                    client=client,
                    max_retries=1,
                    max_response_bytes=1024,
                    backoff_base=0.0,
                )

    asyncio.run(run())


def test_gzip_decompression_bomb_cap(tmp_path: Path) -> None:
    payload = b"00000000000000000000000000000000001:5\r\n" * 100
    compressed = gzip.compress(payload)
    assert is_valid_gzip(compressed, max_decompressed_bytes=len(payload)) is True
    assert is_valid_gzip(compressed, max_decompressed_bytes=64) is False

    async def run() -> None:
        await save_datafile(tmp_path, "sha1", "00000", "gz", compressed)
        import hibp_downloader.lib.filedata as filedata_mod

        orig = filedata_mod.MAX_DECOMPRESSED_BYTES
        filedata_mod.MAX_DECOMPRESSED_BYTES = 64
        try:
            with pytest.raises(HibpDownloaderException, match="exceeded maximum allowed size"):
                await load_datafile(tmp_path, "sha1", "00000", "gz", decompression_type="gzip")
        finally:
            filedata_mod.MAX_DECOMPRESSED_BYTES = orig

    asyncio.run(run())


def test_prefix_metadata_normalizes_naive_timestamps_and_survives_bad_headers() -> None:
    meta_iso = PrefixMetadata(prefix="00000", server_timestamp="2026-01-02T03:04:05")
    assert isinstance(meta_iso.server_timestamp, datetime)
    assert meta_iso.server_timestamp.tzinfo == timezone.utc

    meta_rfc = PrefixMetadata(prefix="00000", last_modified="Fri, 02 Jan 2026 03:04:05")
    assert isinstance(meta_rfc.last_modified, datetime)
    assert meta_rfc.last_modified.tzinfo == timezone.utc

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            stream=httpx.ByteStream(VALID_HIBP_GZ),
            headers={"date": "not-a-valid-date", "last-modified": "garbage"},
        )

    async def run() -> None:
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            binary, meta = await pwnedpasswords_get(
                prefix="00000",
                hash_type=HashType.sha1,
                etag=None,
                encoding="gzip",
                http_timeout=5,
                http_max_retries=1,
                http_proxy="",
                http_certificates="",
                http_debug=False,
                http_client=client,
            )
        assert binary == VALID_HIBP_GZ
        assert isinstance(meta.server_timestamp, datetime)
        assert meta.server_timestamp.tzinfo == timezone.utc
        assert meta.last_modified is None

    asyncio.run(run())


def test_validate_handles_corrupt_json_and_non_utf8_metadata(tmp_path: Path) -> None:
    async def run() -> None:
        # 00001: corrupt JSON metadata with valid datafile
        await save_datafile(tmp_path, "sha1", "00001", "gz", VALID_HIBP_GZ)
        meta1 = generate_filepath(tmp_path, "sha1", "00001", "meta")
        await save_bytesfile(meta1, b"{not json")

        assert await verify_local_datafile("00001", HashType.sha1, tmp_path, tmp_path, "gzip", dry_run=True) == (
            "corrupted"
        )
        assert meta1.exists()
        assert generate_filepath(tmp_path, "sha1", "00001", "gz").exists()

        assert await verify_local_datafile("00001", HashType.sha1, tmp_path, tmp_path, "gzip", dry_run=False) == (
            "corrupted"
        )
        assert not meta1.exists()
        assert generate_filepath(tmp_path, "sha1", "00001", "gz").exists()

        # 00002: non-UTF-8 metadata with valid datafile
        await save_datafile(tmp_path, "sha1", "00002", "gz", VALID_HIBP_GZ)
        meta2 = generate_filepath(tmp_path, "sha1", "00002", "meta")
        await save_bytesfile(meta2, b"\xff\xfe\x00\x01")

        assert await verify_local_datafile("00002", HashType.sha1, tmp_path, tmp_path, "gzip", dry_run=False) == (
            "corrupted"
        )
        assert not meta2.exists()
        assert generate_filepath(tmp_path, "sha1", "00002", "gz").exists()

    asyncio.run(run())


def test_generate_atomic_cleanup_and_rejects_existing_dir(tmp_path: Path) -> None:
    data_path = tmp_path / "data"
    out_file = tmp_path / "out.txt"

    async def run() -> None:
        await save_datafile(data_path, "sha1", "00000", "gz", VALID_HIBP_GZ)
        with pytest.raises(HibpDownloaderException, match="File not found"):
            await pwnedpasswords_datastore_sorted_gather(
                filename=out_file,
                hash_type=HashType.sha1,
                first_hash="00000",
                last_hash="00001",
                chunk_size=1,
                data_path=data_path,
            )

    asyncio.run(run())
    assert not out_file.exists()
    assert list(tmp_path.glob("*.tmp")) == []

    existing_dir = tmp_path / "existing-dir"
    existing_dir.mkdir()
    _, stderr, rc = exec_command(
        "hibp-downloader",
        ["--data-path", str(data_path), "generate", "--filename", str(existing_dir)],
    )
    assert rc == 1
    assert "Output path already exists" in stderr.decode()


def test_generate_filepath_rejects_path_traversal(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        generate_filepath(tmp_path, "../sha1", "00000", "gz")
    with pytest.raises(ValueError):
        generate_filepath(tmp_path, "sha1", "../../x", "gz")
    with pytest.raises(ValueError):
        generate_filepath(tmp_path, "sha1", "00", "gz")
    with pytest.raises(ValueError):
        generate_filepath(tmp_path, "sha1", "zzzzz", "gz")
    with pytest.raises(ValueError):
        generate_filepath(tmp_path, "sha1", "00000", "gz/../../evil")


def test_results_processor_summary_and_to_mbytes_and_empty_stats(caplog: pytest.LogCaptureFixture) -> None:
    assert to_mbytes(1024 * 1024 * 2.4, 0) == 2.0

    with pytest.raises(ValueError, match="must not be empty"):
        QueueItemStatsCompute([])

    q: Queue[Any] = Queue()
    summary_q: Queue[Any] = Queue()
    q.put([PrefixMetadata(prefix="00000", bytes=1024, data_source=PrefixMetadataDataSource.local_source_ttl_cache)])
    q.put(QUEUE_WORKER_EXIT_SENTINEL)

    with caplog.at_level(logging.INFO, logger="hibp-downloader"):
        results_queue_processor(q, summary_q, log_level="info")

    summary = summary_q.get(timeout=2)
    assert summary["failed_prefix_count"] == 0
    assert summary["processed_prefix_count"] == 1
    assert summary["bytes_processed"] == 1024
    assert summary["bytes_received"] == 0
    assert summary["sources"] == {"lc": 1, "et": 0, "rc": 0, "ro": 0, "xx": 0}
    assert isinstance(summary["runtime_seconds"], float)
    assert any("prefix=00000" in rec.getMessage() for rec in caplog.records)


def test_version_flag_and_idempotent_load_commands() -> None:
    stdout, _, rc = exec_command("hibp-downloader", ["--version"])
    assert rc == 0
    assert __version__ in stdout.decode()

    app_module.load_commands()
    count_first = len(app_module.app.registered_groups)
    app_module.load_commands()
    assert len(app_module.app.registered_groups) == count_first


def test_content_inspect_catches_error_after_excluded_warning() -> None:
    log_text = "WARNING: does not exist, creating it now\nERROR: boom failed\n"
    assert is_match_error_warn(log_text, match_excludes=["does not exist, creating it now"]) is True
    only_excluded = "WARNING: does not exist, creating it now\nINFO: all good\n"
    assert is_match_error_warn(only_excluded, match_excludes=["does not exist, creating it now"]) is False

import asyncio
import gzip
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from hibp_downloader.commands.hibp_download import (
    pwnedpasswords_get,
    pwnedpasswords_get_and_store_async,
)
from hibp_downloader.exceptions import HibpDownloaderException
from hibp_downloader.lib.filedata import generate_filepath, save_datafile, save_metadatafile
from hibp_downloader.lib.generators import normalize_hash_prefix, validate_hash_range
from hibp_downloader.lib.hashing import hashed_sha256
from hibp_downloader.lib.http import _parse_retry_after, httpx_binary_response
from hibp_downloader.models import HashType, PrefixMetadata, PrefixMetadataDataSource

from ..helpers.exec_helpers import exec_command

VALID_RANGE_BODY = b"00180800000000000000000000000000000:3\r\n00180800000000000000000000000000001:17\r\n"
VALID_GZIP_BODY = gzip.compress(VALID_RANGE_BODY)


def test_http_500_and_429_never_overwrite_existing_datafile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Critical safety test: HTTP 500/429/403 HTML error bodies MUST NEVER overwrite valid .gz datafiles."""
    prefix = "00001"
    data_path = tmp_path / "data"
    metadata_path = tmp_path / "meta"

    # Seed an existing valid datafile and metadata with expired TTL
    expired_ts = datetime.now(timezone.utc) - timedelta(hours=24)
    original_checksum = hashed_sha256(VALID_GZIP_BODY)

    async def run() -> None:
        await save_datafile(data_path, "sha1", prefix, "gz", VALID_GZIP_BODY)
        await save_metadatafile(
            metadata_path,
            "sha1",
            prefix,
            PrefixMetadata(
                prefix=prefix,
                hash_type=HashType.sha1,
                etag='"original-etag"',
                bytes=len(VALID_GZIP_BODY),
                server_timestamp=expired_ts,
                content_encoding="gzip",
                content_checksum=original_checksum,
                data_source=PrefixMetadataDataSource.remote_source_remote_cache,
            ),
        )

        # Avoid sleep delays during retry tests
        monkeypatch.setattr("hibp_downloader.lib.http.RETRY_BACKOFF_BASE", 0.0)

        for status_code in (429, 500, 502, 503, 403):

            def make_handler(code: int):
                def handler(request: httpx.Request) -> httpx.Response:
                    return httpx.Response(
                        code,
                        content=b"<html><body>Error page</body></html>",
                        headers={"content-type": "text/html"},
                    )

                return handler

            transport = httpx.MockTransport(make_handler(status_code))
            async with httpx.AsyncClient(transport=transport) as client:
                meta = await pwnedpasswords_get_and_store_async(
                    prefix=prefix,
                    hash_type=HashType.sha1,
                    data_path=data_path,
                    metadata_path=metadata_path,
                    encoding_type="gzip",
                    http_timeout=5,
                    http_max_retries=2,
                    http_proxy="",
                    http_certificates="",
                    http_debug=False,
                    ignore_etag=False,
                    local_cache_ttl=3600,
                    worker_index=0,
                    http_client=client,
                )

            assert meta.data_source == PrefixMetadataDataSource.unknown_source_status
            datafile = generate_filepath(data_path, "sha1", prefix, "gz")
            assert datafile.read_bytes() == VALID_GZIP_BODY
            metafile = generate_filepath(metadata_path, "sha1", prefix, "meta")
            saved_meta = json.loads(metafile.read_text(encoding="utf8"))
            assert saved_meta["content_checksum"] == original_checksum
            assert saved_meta["bytes"] == len(VALID_GZIP_BODY)

    asyncio.run(run())


def test_http_retries_on_429_and_5xx_with_retry_after(monkeypatch: pytest.MonkeyPatch) -> None:
    """HTTP 429 with Retry-After and HTTP 503 are retried and succeed on a later 200."""
    attempts = 0
    sleep_calls: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleep_calls.append(delay)

    monkeypatch.setattr("hibp_downloader.lib.http.asyncio.sleep", fake_sleep)

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "2"}, content=b"Too Many Requests")
        if attempts == 2:
            return httpx.Response(503, content=b"Service Unavailable")
        return httpx.Response(
            200,
            stream=httpx.ByteStream(VALID_GZIP_BODY),
            headers={"etag": '"abc"', "cf-cache-status": "HIT", "content-encoding": "gzip"},
        )

    async def run() -> None:
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            binary, meta = await pwnedpasswords_get(
                prefix="00001",
                hash_type=HashType.sha1,
                etag=None,
                encoding="gzip",
                http_timeout=5,
                http_max_retries=4,
                http_proxy="",
                http_certificates="",
                http_debug=False,
                http_client=client,
            )
        assert attempts == 3
        assert len(sleep_calls) == 2
        assert sleep_calls[0] == 2.0  # Retry-After respected
        assert sleep_calls[1] > 0.0  # Exponential backoff with jitter
        assert binary == VALID_GZIP_BODY
        assert meta.data_source == PrefixMetadataDataSource.remote_source_remote_cache
        assert meta.bytes == len(VALID_GZIP_BODY)

    asyncio.run(run())


def test_http_max_response_size_cap() -> None:
    """Streaming responses exceeding max_response_bytes raise HibpDownloaderException."""
    oversized = b"A" * 2048

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=httpx.ByteStream(oversized))

    async def run() -> None:
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            with pytest.raises(HibpDownloaderException, match="exceeded maximum allowed size"):
                await httpx_binary_response(
                    url="https://api.pwnedpasswords.com/range/00001",
                    client=client,
                    max_retries=1,
                    max_response_bytes=1024,
                    backoff_base=0.0,
                )

    asyncio.run(run())


def test_parse_retry_after_delta_and_http_date() -> None:
    assert _parse_retry_after("5") == 5.0
    assert _parse_retry_after("999", backoff_max=30.0) == 30.0
    assert _parse_retry_after("-3") == 0.0
    assert _parse_retry_after("not-a-date") is None
    assert _parse_retry_after(None) is None


def test_http_304_preserves_bytes_and_refreshes_ttl(tmp_path: Path) -> None:
    """HTTP 304 must NOT overwrite metadata.bytes with 0, must keep datafile untouched, and must refresh TTL."""
    prefix = "0000a"
    data_path = tmp_path / "data"
    expired_ts = datetime.now(timezone.utc) - timedelta(hours=24)
    original_checksum = hashed_sha256(VALID_GZIP_BODY)
    seen_etags: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_etags.append(request.headers.get("if-none-match"))
        return httpx.Response(
            304,
            headers={
                "etag": '"etag-v1"',
                "date": datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT"),
            },
        )

    async def run() -> None:
        await save_datafile(data_path, "sha1", prefix, "gz", VALID_GZIP_BODY)
        await save_metadatafile(
            data_path,
            "sha1",
            prefix,
            PrefixMetadata(
                prefix=prefix,
                hash_type=HashType.sha1,
                etag='"etag-v1"',
                bytes=len(VALID_GZIP_BODY),
                server_timestamp=expired_ts,
                content_encoding="gzip",
                content_checksum=original_checksum,
                data_source=PrefixMetadataDataSource.remote_source_remote_cache,
            ),
        )

        datafile = generate_filepath(data_path, "sha1", prefix, "gz")
        mtime_before = datafile.stat().st_mtime

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            meta1 = await pwnedpasswords_get_and_store_async(
                prefix=prefix,
                hash_type=HashType.sha1,
                data_path=data_path,
                metadata_path=data_path,
                encoding_type="gzip",
                http_timeout=5,
                http_max_retries=2,
                http_proxy="",
                http_certificates="",
                http_debug=False,
                ignore_etag=False,
                local_cache_ttl=3600,
                worker_index=0,
                http_client=client,
            )

            assert seen_etags == ['"etag-v1"']
            assert meta1.data_source == PrefixMetadataDataSource.local_source_etag_match
            assert meta1.bytes == len(VALID_GZIP_BODY)
            assert meta1.content_checksum == original_checksum
            assert datafile.stat().st_mtime == mtime_before

            # Second call within TTL must now be served from local TTL cache without hitting HTTP
            meta2 = await pwnedpasswords_get_and_store_async(
                prefix=prefix,
                hash_type=HashType.sha1,
                data_path=data_path,
                metadata_path=data_path,
                encoding_type="gzip",
                http_timeout=5,
                http_max_retries=2,
                http_proxy="",
                http_certificates="",
                http_debug=False,
                ignore_etag=False,
                local_cache_ttl=3600,
                worker_index=0,
                http_client=client,
            )
            assert meta2.data_source == PrefixMetadataDataSource.local_source_ttl_cache
            assert len(seen_etags) == 1  # No second HTTP request made

    asyncio.run(run())


def test_hash_prefix_normalization_and_validation() -> None:
    # Strips 0x BEFORE slicing to 5 chars
    assert normalize_hash_prefix("0x0000a") == "0000a"
    assert normalize_hash_prefix("0XABCDE12345") == "abcde"
    assert normalize_hash_prefix("0018a") == "0018a"

    assert validate_hash_range("0x00000", "0x0000f") == ("00000", "0000f")

    with pytest.raises(ValueError):
        normalize_hash_prefix("zzzzz")
    with pytest.raises(ValueError):
        normalize_hash_prefix("000")
    with pytest.raises(ValueError):
        validate_hash_range("0000f", "00000")


def test_download_cli_rejects_invalid_options(tmp_path: Path) -> None:
    data_path = str(tmp_path / "data")

    _, stderr, rc = exec_command(
        "hibp-downloader",
        ["--data-path", data_path, "download", "--chunk-size", "0"],
    )
    assert rc != 0

    _, stderr, rc = exec_command(
        "hibp-downloader",
        ["--data-path", data_path, "download", "--http-max-retries", "0"],
    )
    assert rc != 0

    _, stderr, rc = exec_command(
        "hibp-downloader",
        ["--data-path", data_path, "download", "--first-hash", "zzzzz", "--last-hash", "fffff"],
    )
    assert rc != 0

    _, stderr, rc = exec_command(
        "hibp-downloader",
        ["--data-path", data_path, "download", "--first-hash", "000ff", "--last-hash", "00000"],
    )
    assert rc != 0

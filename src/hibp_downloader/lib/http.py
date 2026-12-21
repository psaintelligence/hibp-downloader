import asyncio
import math
import os
import random
import ssl
from collections.abc import Callable
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from hibp_downloader import LOGGER_NAME, __version__
from hibp_downloader.exceptions import HibpDownloaderException
from hibp_downloader.lib.logger import logger_get

logger = logger_get(LOGGER_NAME)

MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB safety cap per prefix response
RETRY_BACKOFF_BASE = 0.5  # seconds
RETRY_BACKOFF_MAX = 30.0  # seconds


def redact_proxy_url(proxy: str) -> str:
    if not proxy:
        return ""
    parsed = urlsplit(proxy)
    if parsed.username is None and parsed.password is None:
        return proxy
    hostname = parsed.hostname or ""
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    netloc = f"***:***@{hostname}"
    if parsed.port is not None:
        netloc = f"{netloc}:{parsed.port}"
    return urlunsplit((parsed.scheme, netloc, parsed.path, parsed.query, parsed.fragment))


def _is_retryable_status(status_code: int) -> bool:
    return status_code == 429 or 500 <= status_code < 600


def _parse_retry_after(header_value: str | None, backoff_max: float = RETRY_BACKOFF_MAX) -> float | None:
    if not header_value:
        return None
    stripped = header_value.strip()
    if not stripped:
        return None
    try:
        seconds = float(stripped)
        if not math.isfinite(seconds):
            return None
        if seconds < 0:
            return 0.0
        return min(seconds, backoff_max)
    except ValueError:
        pass
    try:
        retry_dt = parsedate_to_datetime(stripped)
        if retry_dt.tzinfo is None:
            retry_dt = retry_dt.replace(tzinfo=timezone.utc)
        delta = (retry_dt - datetime.now(timezone.utc)).total_seconds()
        return min(max(delta, 0.0), backoff_max)
    except (TypeError, ValueError, OverflowError):
        return None


def _compute_retry_delay(
    attempt: int,
    retry_after: str | None = None,
    backoff_base: float = RETRY_BACKOFF_BASE,
    backoff_max: float = RETRY_BACKOFF_MAX,
) -> float:
    parsed_retry_after = _parse_retry_after(retry_after, backoff_max=backoff_max)
    if parsed_retry_after is not None:
        return parsed_retry_after
    if backoff_base <= 0:
        return 0.0
    exp_delay = min(backoff_base * (2 ** (attempt - 1)), backoff_max)
    return random.uniform(exp_delay * 0.5, exp_delay)


async def httpx_debug_request(request: httpx.Request) -> None:
    logger.debug(f"request: {request.method} {request.url}")
    if "_content" in vars(request) and request._content:  # noqa: SLF001
        logger.debug(f"request-data: {request._content!r}")  # noqa: SLF001


async def httpx_debug_response(response: httpx.Response) -> None:
    logger.debug(
        f"response: {response.request.method} {response.request.url} "
        f"{response.status_code=} {response.http_version=} {response.headers=}"
    )


async def httpx_binary_response(
    url: str,
    etag: str | None = None,
    method: str = "GET",
    encoding: str | None = "gzip",
    timeout: int | float = 10,
    max_retries: int = 3,
    proxy: str = "",
    verify: str | bool = "",
    debug: bool = False,
    client: httpx.AsyncClient | None = None,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
    backoff_base: float = RETRY_BACKOFF_BASE,
) -> Any:
    if client is not None:
        return await _httpx_binary_response_with_client(
            client=client,
            url=url,
            method=method,
            max_retries=max_retries,
            etag=etag,
            max_response_bytes=max_response_bytes,
            backoff_base=backoff_base,
        )

    httpx_client = httpx_client_options(
        etag=etag,
        encoding=encoding,
        timeout=timeout,
        proxy=proxy,
        verify=verify,
        debug=debug,
    )
    async with httpx.AsyncClient(**httpx_client) as http_client:
        return await _httpx_binary_response_with_client(
            client=http_client,
            url=url,
            method=method,
            max_retries=max_retries,
            etag=etag,
            max_response_bytes=max_response_bytes,
            backoff_base=backoff_base,
        )


def httpx_async_client(
    etag: str | None = None,
    encoding: str | None = "gzip",
    timeout: int | float = 10,
    proxy: str = "",
    verify: str | bool = "",
    debug: bool = False,
) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        **httpx_client_options(
            etag=etag,
            encoding=encoding,
            timeout=timeout,
            proxy=proxy,
            verify=verify,
            debug=debug,
        )
    )


def httpx_client_options(
    etag: str | None = None,
    encoding: str | None = "gzip",
    timeout: int | float = 10,
    proxy: str = "",
    verify: str | bool = "",
    debug: bool = False,
) -> dict[str, Any]:
    event_hooks: dict[str, list[Callable[..., Any]]] = {}
    if debug:
        event_hooks["request"] = [httpx_debug_request]
        event_hooks["response"] = [httpx_debug_response]

    headers = {"User-Agent": f"hibp-downloader/{__version__}"}

    if encoding:
        headers["Accept-Encoding"] = encoding
    else:
        headers["Accept-Encoding"] = "identity"

    if etag:
        headers["If-None-Match"] = etag

    client_options: dict[str, Any] = {
        "headers": headers,
        "http2": True,
        "timeout": timeout,
        "follow_redirects": False,
        "trust_env": False,
    }

    if proxy != "":
        client_options["proxy"] = proxy

    if isinstance(verify, bool):
        client_options["verify"] = verify
    elif isinstance(verify, str) and verify != "":
        expanded_verify = os.path.expanduser(verify)
        if os.path.isdir(expanded_verify):
            client_options["verify"] = ssl.create_default_context(capath=expanded_verify)
        else:
            client_options["verify"] = ssl.create_default_context(cafile=expanded_verify)

    if event_hooks:
        client_options["event_hooks"] = event_hooks

    return client_options


async def _httpx_binary_response_with_client(
    client: httpx.AsyncClient,
    url: str,
    method: str = "GET",
    max_retries: int = 3,
    etag: str | None = None,
    max_response_bytes: int = MAX_RESPONSE_BYTES,
    backoff_base: float = RETRY_BACKOFF_BASE,
) -> Any:
    effective_retries = max(1, max_retries)
    attempt = 0

    while attempt < effective_retries:
        attempt += 1
        logger.debug(f"Request attempt {attempt} of {effective_retries} for {url!r}")
        per_request_headers = {"If-None-Match": etag} if etag else {}
        request = client.build_request(method=method, url=url, headers=per_request_headers)
        retry_delay: float | None = None
        try:
            response = await client.send(request=request, stream=True)
            try:
                if _is_retryable_status(response.status_code):
                    retry_after = response.headers.get("retry-after")
                    logger.warning(
                        f"Request [{attempt} of {effective_retries}] received HTTP {response.status_code} "
                        f"for {request.method!r} {url!r}"
                    )
                    if attempt >= effective_retries:
                        raise HibpDownloaderException(
                            f"Request failed after {attempt} retries (HTTP {response.status_code}): {url!r}"
                        )
                    retry_delay = _compute_retry_delay(attempt, retry_after=retry_after, backoff_base=backoff_base)
                elif response.status_code == 200:
                    content_length = response.headers.get("content-length")
                    if content_length:
                        try:
                            cl_val = int(content_length.strip())
                        except ValueError:
                            cl_val = None
                        if cl_val is not None and cl_val > max_response_bytes:
                            raise HibpDownloaderException(
                                f"Response Content-Length ({cl_val}) exceeded maximum allowed size of "
                                f"{max_response_bytes} bytes: {url!r}"
                            )
                    chunks: list[bytes] = []
                    total_bytes = 0
                    async for part in response.aiter_raw():
                        total_bytes += len(part)
                        if total_bytes > max_response_bytes:
                            raise HibpDownloaderException(
                                f"Response exceeded maximum allowed size of {max_response_bytes} bytes: {url!r}"
                            )
                        chunks.append(part)
                    response.binary = b"".join(chunks)  # type: ignore[attr-defined]
                    return response
                else:
                    # Never return error/non-200 bodies for saving
                    response.binary = b""  # type: ignore[attr-defined]
                    return response
            finally:
                await response.aclose()
        except httpx.HTTPError as exc:
            logger.warning(f"Request [{attempt} of {effective_retries}] failed for {request.method!r} {url!r}: {exc}")
            if attempt >= effective_retries:
                raise HibpDownloaderException(f"Request failed after {attempt} retries: {url!r}") from exc
            retry_delay = _compute_retry_delay(attempt, backoff_base=backoff_base)

        if retry_delay is not None:
            if retry_delay > 0:
                await asyncio.sleep(retry_delay)
            continue

    raise HibpDownloaderException(f"Request failed after {effective_retries} retries: {url!r}")

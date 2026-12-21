import asyncio
import dataclasses
import json
import logging
import os
from datetime import datetime, timezone
from multiprocessing import Process, Queue
from pathlib import Path
from queue import Empty, Full
from typing import TYPE_CHECKING, Annotated, Any
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from multiprocessing.queues import Queue as MPQueue

    import httpx

import typer

from hibp_downloader import (
    APPROX_GZIP_BYTES_PER_HASH,
    ENCODING_TYPE,
    HELP_EPILOG_FOOTER,
    HTTP_MAX_RETRIES_DEFAULT,
    HTTP_TIMEOUT_DEFAULT,
    LOCAL_CACHE_TTL_DEFAULT,
    LOGGER_NAME,
    LOGGING_INFO_EVENT_MODULUS,
    MULTIPROCESSING_PREFIXES_CHUNK_SIZE_DEFAULT,
    MULTIPROCESSING_PROCESSES_DEFAULT,
    PWNEDPASSWORDS_API_URL,
    app_context,
)
from hibp_downloader.exceptions import HibpDownloaderException
from hibp_downloader.lib.filedata import (
    encoding_type_file_suffix,
    load_metadata,
    save_datafile,
    save_metadatafile,
    verify_binary_encoding,
)
from hibp_downloader.lib.generators import hex_sequence, iterable_chunker, validate_hash_range
from hibp_downloader.lib.hashing import hashed_sha256
from hibp_downloader.lib.http import httpx_async_client, httpx_binary_response, redact_proxy_url
from hibp_downloader.lib.logger import logger_get, logger_setlevel
from hibp_downloader.models import (
    AppContext,
    HashType,
    PrefixMetadata,
    PrefixMetadataDataSource,
    QueueItemStatsCompute,
    QueueRunningStats,
    WorkerArgs,
)
from hibp_downloader.models.prefix_metadata import parse_timestamp

logger = logger_get(name=LOGGER_NAME)

command = typer.Typer(no_args_is_help=False, epilog=HELP_EPILOG_FOOTER)
command_name = "download"
command_section = "Commands"


QUEUE_WORKER_EXIT_SENTINEL = "__queue_exit_sentinel__"


def _safe_parse_header_dt(header_name: str, raw_value: str | None, prefix: str) -> datetime | None:
    if not raw_value:
        return None
    try:
        return parse_timestamp(raw_value)
    except (ValueError, TypeError, OverflowError) as e:
        logger.warning(f"Prefix {prefix}: Ignoring malformed {header_name} header {raw_value!r}: {e}")
        return None


def _current_log_level() -> str:
    if isinstance(logger, logging.Logger):
        level_name = logging.getLevelName(logger.level)
        if isinstance(level_name, str):
            return level_name.lower()
    return "info"


def _emit_json_summary(
    *,
    status: str,
    api_url: str,
    data_path: str,
    metadata_path: str,
    hash_type: HashType,
    first_hash: str,
    last_hash: str,
    total_prefixes: int,
    summary: dict[str, Any],
) -> None:
    payload: dict[str, Any] = {
        "api_url": api_url,
        "bytes_processed": summary.get("bytes_processed", 0),
        "bytes_received": summary.get("bytes_received", 0),
        "data_path": data_path,
        "failed_prefix_count": summary.get("failed_prefix_count", 0),
        "first_hash": first_hash,
        "hash_type": hash_type.value,
        "last_hash": last_hash,
        "metadata_path": metadata_path,
        "processed_prefix_count": summary.get("processed_prefix_count", 0),
        "runtime_seconds": summary.get("runtime_seconds", 0.0),
        "sources": summary.get("sources", {"lc": 0, "et": 0, "rc": 0, "ro": 0, "xx": 0}),
        "status": status,
        "total_prefixes": total_prefixes,
    }
    typer.echo(json.dumps(payload, indent=2, sort_keys=True))


@command.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    hash_type: Annotated[
        HashType,
        typer.Option(
            help="Hash type to download from HIBP to the --data-path",
            case_sensitive=False,
            envvar="HIBPDL_HASH_TYPE",
            show_envvar=False,
        ),
    ] = HashType.sha1,
    first_hash: Annotated[
        str,
        typer.Option(help="Start the downloader from a specific hash prefix; trimmed to the first 5 characters"),
    ] = "00000",
    last_hash: Annotated[
        str,
        typer.Option(help="Stop the downloader at a hash prefix; trimmed to the first 5 characters"),
    ] = "fffff",
    number_of_workers: Annotated[
        int,
        typer.Option(
            "--processes", help="Number of parallel processes to use; default value based on host CPU core count", min=1
        ),
    ] = MULTIPROCESSING_PROCESSES_DEFAULT,
    chunk_size: Annotated[
        int,
        typer.Option(
            help="Number of concurrent hash-prefix requests per worker process",
            min=1,
        ),
    ] = MULTIPROCESSING_PREFIXES_CHUNK_SIZE_DEFAULT,
    force: Annotated[
        bool, typer.Option("--force", help="Same as setting --local-cache-ttl=0 and --ignore-etag")
    ] = False,
    ignore_etag: Annotated[
        bool, typer.Option("--ignore-etag", help="Do not use request etag headers to manage local/remote cached data")
    ] = False,
    local_cache_ttl: Annotated[
        int,
        typer.Option(
            help="Time-to-live (seconds) on local metadata cache items; "
            "prevents requesting the same data twice in this period",
            min=0,
        ),
    ] = LOCAL_CACHE_TTL_DEFAULT,
    api_url: Annotated[
        str,
        typer.Option(
            "--api-url",
            help="Base URL for the Pwned Passwords API",
            envvar="HIBPDL_API_URL",
            show_envvar=False,
        ),
    ] = PWNEDPASSWORDS_API_URL,
    http_timeout: Annotated[
        int,
        typer.Option(help="HTTP timeout (seconds) per request", min=1),
    ] = HTTP_TIMEOUT_DEFAULT,
    http_max_retries: Annotated[
        int,
        typer.Option(help="Maximum number of HTTP request retries on request failure", min=1),
    ] = HTTP_MAX_RETRIES_DEFAULT,
    http_proxy: Annotated[
        str,
        typer.Option(help="HTTP proxy", envvar="HIBPDL_HTTP_PROXY", show_envvar=False),
    ] = "",
    http_certificates: Annotated[
        str,
        typer.Option(
            help="Path to cert file to verify SSL connection",
            envvar="HIBPDL_HTTP_CERTIFICATES",
            show_envvar=False,
        ),
    ] = "",
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit a JSON summary object to stdout upon completion"),
    ] = False,
) -> None:
    """
    Download new pwned password hash data from HIBP and update the local --data-path data storage path; use [bold cyan]download --help[/bold cyan] for more.
    """
    app_ctx: AppContext = ctx.obj if isinstance(ctx.obj, AppContext) else app_context
    logger.debug(f"Starting command {app_ctx.command!r} from {os.path.basename(__file__)!r}")

    try:
        normalized_first, normalized_last = validate_hash_range(first_hash, last_hash)
    except ValueError as e:
        raise typer.BadParameter(str(e), param_hint="--first-hash / --last-hash") from e

    parsed_api_url = urlsplit(api_url)
    if parsed_api_url.scheme.lower() not in ("http", "https") or not parsed_api_url.netloc:
        raise typer.BadParameter(f"Invalid API URL: {api_url!r}", param_hint="--api-url")
    normalized_api_url = api_url.rstrip("/")

    if http_certificates:
        expanded_cert = os.path.expanduser(http_certificates)
        if not os.path.exists(expanded_cert):
            raise typer.BadParameter(
                f"Certificate path does not exist: {http_certificates!r}",
                param_hint="--http-certificates",
            )

    if http_proxy:
        parsed_proxy = urlsplit(http_proxy)
        if parsed_proxy.scheme.lower() not in ("http", "https", "socks5", "socks5h") or not parsed_proxy.netloc:
            raise typer.BadParameter(
                f"Invalid HTTP proxy URL: {redact_proxy_url(http_proxy)!r}",
                param_hint="--http-proxy",
            )

    data_path_str = os.path.expanduser(app_ctx.data_path) if app_ctx.data_path else ""
    metadata_path_str = os.path.expanduser(app_ctx.metadata_path) if app_ctx.metadata_path else data_path_str

    if data_path_str and not os.path.isdir(data_path_str):
        logger.warning(f"Data path {data_path_str!r} does not exist, creating it now...")
        os.makedirs(data_path_str, exist_ok=True)

    if metadata_path_str and not os.path.isdir(metadata_path_str):
        logger.warning(f"Metadata path {metadata_path_str!r} does not exist, creating it now...")
        os.makedirs(metadata_path_str, exist_ok=True)

    logger.info(f"data-path {data_path_str!r}")
    logger.info(f"metadata-path {metadata_path_str!r}")

    if force:
        ignore_etag = True
        local_cache_ttl = 0

    total_prefixes = int(normalized_last, 16) - int(normalized_first, 16) + 1
    total_chunks = (total_prefixes + chunk_size - 1) // chunk_size
    effective_workers = min(number_of_workers, total_chunks)
    effective_log_level = _current_log_level()

    work_queue: MPQueue[Any] = Queue(maxsize=max(effective_workers * 4, 16))
    result_queue: MPQueue[Any] = Queue(maxsize=max(effective_workers * 8, 32))
    summary_queue: MPQueue[Any] = Queue()

    results_queue_process = Process(
        target=results_queue_processor,
        args=(result_queue, summary_queue, effective_log_level),
    )
    results_queue_process.daemon = True
    results_queue_process.start()

    worker_args = WorkerArgs(
        hash_type=hash_type,
        data_path=Path(data_path_str),
        metadata_path=Path(metadata_path_str),
        encoding_type=ENCODING_TYPE,
        ignore_etag=ignore_etag,
        local_cache_ttl=local_cache_ttl,
        http_timeout=http_timeout,
        http_max_retries=http_max_retries,
        http_proxy=http_proxy,
        http_certificates=http_certificates,
        http_debug=app_ctx.debug,
        log_level=effective_log_level,
        api_url=normalized_api_url,
        chunk_size=chunk_size,
    )

    worker_processes: list[Process] = []
    result_summary: dict[str, Any] = {}

    try:
        worker_processes = start_worker_processes(
            work_queue=work_queue,
            result_queue=result_queue,
            worker_count=effective_workers,
            worker_args=worker_args,
        )

        logger.info(f"Created {len(worker_processes)} worker processes to consume a queue of prefix-hash values.")
        logger.info(
            "Legend: lc = local-cache, et = ETag match, rc = remote-cache, ro = remote-origin, xx = unknown/failed"
        )

        enqueue_worker_tasks(
            normalized_first,
            normalized_last,
            worker_count=len(worker_processes),
            queue=work_queue,
            chunk_size=chunk_size,
            worker_processes=worker_processes,
        )

        for i, worker_process in enumerate(worker_processes):
            worker_process.join()
            logger.debug(f"Queue worker process {i} finished (exitcode={worker_process.exitcode}).")

        crashed_workers = [i for i, p in enumerate(worker_processes) if p.exitcode != 0]
        if crashed_workers:
            logger.error(f"Worker process(es) exited abnormally: {crashed_workers}")

        result_queue.put(QUEUE_WORKER_EXIT_SENTINEL)
        results_queue_process.join()

        if results_queue_process.exitcode != 0:
            logger.error(f"Results processor exited abnormally (exitcode={results_queue_process.exitcode})")
            if json_output:
                _emit_json_summary(
                    status="error",
                    api_url=normalized_api_url,
                    data_path=data_path_str,
                    metadata_path=metadata_path_str,
                    hash_type=hash_type,
                    first_hash=normalized_first,
                    last_hash=normalized_last,
                    total_prefixes=total_prefixes,
                    summary=result_summary,
                )
            raise typer.Exit(1)

        try:
            result_summary = summary_queue.get(timeout=5)
        except Empty:
            logger.error("Download summary process did not return a failure-count summary")
            if json_output:
                _emit_json_summary(
                    status="error",
                    api_url=normalized_api_url,
                    data_path=data_path_str,
                    metadata_path=metadata_path_str,
                    hash_type=hash_type,
                    first_hash=normalized_first,
                    last_hash=normalized_last,
                    total_prefixes=total_prefixes,
                    summary=result_summary,
                )
            raise typer.Exit(1) from None

        failed_prefix_count = int(result_summary.get("failed_prefix_count", 0))
        processed_prefix_count = int(result_summary.get("processed_prefix_count", 0))
        has_error = bool(crashed_workers) or failed_prefix_count > 0 or processed_prefix_count != total_prefixes

        if json_output:
            _emit_json_summary(
                status="error" if has_error else "ok",
                api_url=normalized_api_url,
                data_path=data_path_str,
                metadata_path=metadata_path_str,
                hash_type=hash_type,
                first_hash=normalized_first,
                last_hash=normalized_last,
                total_prefixes=total_prefixes,
                summary=result_summary,
            )

        if crashed_workers:
            logger.error(
                f"Download aborted with crashed worker(s) {crashed_workers} "
                f"(processed {processed_prefix_count}/{total_prefixes} prefixes)."
            )
            raise typer.Exit(1)

        if failed_prefix_count > 0:
            logger.error(
                f"Download completed with {failed_prefix_count} failed prefixes; rerun download for the same range to recover."
            )
            raise typer.Exit(1)

        if processed_prefix_count != total_prefixes:
            logger.error(
                f"Download completed with incomplete prefix count ({processed_prefix_count}/{total_prefixes}); "
                "rerun download for the same range to recover."
            )
            raise typer.Exit(1)

        logger.info("Done")

    except KeyboardInterrupt:
        logger.warning("Download process interrupted by user. Stopping workers...")
        for p in worker_processes:
            if p.is_alive():
                p.terminate()
        if results_queue_process.is_alive():
            results_queue_process.terminate()

        for p in worker_processes:
            p.join(timeout=5)
            if p.is_alive():
                p.kill()
                p.join()
        results_queue_process.join(timeout=5)
        if results_queue_process.is_alive():
            results_queue_process.kill()
            results_queue_process.join()

        logger.warning("Workers stopped.")
        raise typer.Exit(130) from None
    finally:
        for q in (work_queue, result_queue, summary_queue):
            q.close()
            q.cancel_join_thread()


def enqueue_worker_tasks(
    first_hash: str,
    last_hash: str,
    worker_count: int,
    queue: "MPQueue[Any]",
    chunk_size: int = 10,
    worker_processes: list[Process] | None = None,
) -> None:
    def _put_with_liveness(item: Any) -> bool:
        if worker_processes is None:
            queue.put(item)
            return True
        while True:
            try:
                queue.put(item, timeout=0.5)
                return True
            except Full:
                if not any(p.is_alive() for p in worker_processes):
                    return False

    normalized_first, normalized_last = validate_hash_range(first_hash, last_hash)
    prefix_chunks = iterable_chunker(
        iterable=hex_sequence(hex_first=normalized_first, hex_last=normalized_last), size=chunk_size
    )

    for prefix_chunk in prefix_chunks:
        if not _put_with_liveness(prefix_chunk):
            logger.error("All worker processes exited before all prefix chunks could be queued.")
            return

    for _ in range(worker_count):
        if not _put_with_liveness(QUEUE_WORKER_EXIT_SENTINEL):
            return


def start_worker_processes(
    work_queue: "MPQueue[Any]", result_queue: Any, worker_count: int, worker_args: WorkerArgs
) -> list[Process]:
    worker_processes = []
    for worker_index in range(worker_count):
        worker_process = Process(
            target=queue_worker_process, args=(work_queue, result_queue, worker_index, worker_args)
        )
        worker_process.daemon = True
        worker_process.start()
        worker_processes.append(worker_process)

    return worker_processes


def queue_worker_process(
    work_queue: "MPQueue[Any]", result_queue: Any, worker_index: int, worker_args: WorkerArgs
) -> None:
    logger_setlevel(LOGGER_NAME, worker_args.log_level)
    asyncio.run(async_worker_loop(work_queue, result_queue, worker_index, worker_args))


async def async_worker_loop(
    work_queue: "MPQueue[Any]", result_queue: Any, worker_index: int, worker_args: WorkerArgs
) -> None:
    """Run a sliding-window pool of concurrent coroutines per worker to avoid straggler stalls."""
    loop = asyncio.get_running_loop()
    worker_args.worker_index = worker_index
    concurrency = max(1, worker_args.chunk_size)
    call_kwargs = worker_args.as_dict()
    local_queue: asyncio.Queue[str | None] = asyncio.Queue(maxsize=max(concurrency * 2, 16))
    pending_results: list[PrefixMetadata] = []

    async def _flush_batch(force: bool = False) -> None:
        if not pending_results:
            return
        if not force and len(pending_results) < concurrency:
            return
        batch = pending_results[:]
        pending_results.clear()
        await loop.run_in_executor(None, result_queue.put, batch)

    async with httpx_async_client(
        encoding=worker_args.encoding_type,
        timeout=worker_args.http_timeout,
        proxy=worker_args.http_proxy,
        verify=worker_args.http_certificates,
        debug=worker_args.http_debug,
    ) as http_client:

        async def _feeder() -> None:
            while True:
                hash_prefixes = await loop.run_in_executor(None, work_queue.get)
                if hash_prefixes == QUEUE_WORKER_EXIT_SENTINEL:
                    for _ in range(concurrency):
                        await local_queue.put(None)
                    return
                for prefix in hash_prefixes:
                    await local_queue.put(prefix)

        async def _consumer() -> None:
            while True:
                prefix = await local_queue.get()
                if prefix is None:
                    return
                try:
                    res = await pwnedpasswords_get_and_store_async(prefix, http_client=http_client, **call_kwargs)
                except HibpDownloaderException:
                    res = PrefixMetadata(prefix=prefix, data_source=PrefixMetadataDataSource.unknown_source_status)
                except Exception as exc:
                    logger.error(f"Prefix {prefix}: Unexpected error ({exc})")
                    res = PrefixMetadata(prefix=prefix, data_source=PrefixMetadataDataSource.unknown_source_status)
                pending_results.append(res)
                if len(pending_results) >= concurrency:
                    await _flush_batch()

        await asyncio.gather(_feeder(), *(_consumer() for _ in range(concurrency)))
        await _flush_batch(force=True)


async def pwnedpasswords_get_store_gather(
    result_queue: Any,
    hash_prefixes: tuple[str, ...],
    worker_args: WorkerArgs,
    http_client: "httpx.AsyncClient | None" = None,
) -> None:
    raw_results = await asyncio.gather(
        *[
            pwnedpasswords_get_and_store_async(hash_prefix, http_client=http_client, **worker_args.as_dict())
            for hash_prefix in hash_prefixes
        ],
        return_exceptions=True,
    )

    metadata_results = []
    for prefix, res in zip(hash_prefixes, raw_results, strict=True):
        if isinstance(res, PrefixMetadata):
            metadata_results.append(res)
        else:
            if isinstance(res, Exception) and not isinstance(res, HibpDownloaderException):
                logger.error(f"Prefix {prefix}: Unexpected error ({res})")
            metadata_results.append(
                PrefixMetadata(prefix=prefix, data_source=PrefixMetadataDataSource.unknown_source_status)
            )

    result_queue.put(metadata_results)


async def pwnedpasswords_get_and_store_async(
    prefix: str,
    hash_type: HashType,
    data_path: Path,
    metadata_path: Path,
    encoding_type: str,
    http_timeout: int,
    http_max_retries: int,
    http_proxy: str,
    http_certificates: str,
    http_debug: bool,
    ignore_etag: bool,
    local_cache_ttl: int,
    worker_index: int | None,
    http_client: "httpx.AsyncClient | None" = None,
    log_level: str = "info",
    api_url: str = PWNEDPASSWORDS_API_URL,
    chunk_size: int = 8,
) -> PrefixMetadata:
    logger_ = logger_get(name=LOGGER_NAME)
    start_timestamp = datetime.now().astimezone()

    redacted_proxy = redact_proxy_url(http_proxy)
    logger_.debug(
        f"{worker_index=} {prefix=} hash_type='{hash_type.value}' {encoding_type=} "
        f"{http_timeout=} {http_max_retries=} http_proxy={redacted_proxy!r} {http_certificates=} {http_debug=} "
        f"{ignore_etag=} {local_cache_ttl=} {log_level=} {api_url=} {chunk_size=} "
        f"start_timestamp={str(start_timestamp)}"
    )

    datafile_suffix = encoding_type_file_suffix(encoding_type)

    # get existing metadata if available
    metadata_existing = await load_metadata(
        metadata_path=metadata_path,
        data_path=data_path,
        prefix=prefix,
        hash_type=hash_type.value,
        datafile_suffix=datafile_suffix,
    )

    if not metadata_existing.data_source:
        logger_.debug(f"No existing metadata, will generate new metadata for {prefix!r}")

    etag = None
    if metadata_existing.data_source:
        if isinstance(metadata_existing.server_timestamp, datetime):
            local_ttl = (
                local_cache_ttl - (datetime.now().astimezone() - metadata_existing.server_timestamp).total_seconds()
            )
            if local_ttl > 0:
                logger_.debug(f"Skipping {prefix}; local-cache has {local_ttl} time-to-live")
                metadata_existing.data_source = PrefixMetadataDataSource.local_source_ttl_cache
                metadata_existing.start_timestamp = start_timestamp
                return metadata_existing
        if not ignore_etag:
            etag = metadata_existing.etag

    # download with etag setting
    binary, metadata_latest = await pwnedpasswords_get(
        prefix,
        hash_type=hash_type,
        etag=etag,
        encoding=encoding_type,
        http_timeout=http_timeout,
        http_max_retries=http_max_retries,
        http_proxy=http_proxy,
        http_certificates=http_certificates,
        http_debug=http_debug,
        http_client=http_client,
        api_url=api_url,
    )
    metadata_latest.start_timestamp = start_timestamp

    # Never overwrite existing metadata or datafiles on failed/unknown responses
    if metadata_latest.data_source == PrefixMetadataDataSource.unknown_source_status:
        return metadata_latest

    metadata = metadata_existing
    for f in dataclasses.fields(metadata_latest):
        value = getattr(metadata_latest, f.name)
        if value is not None:
            setattr(metadata, f.name, value)

    # Save datafile ONLY for verified remote 200 responses with non-empty binary payload
    if binary and metadata.data_source in (
        PrefixMetadataDataSource.remote_source_remote_cache,
        PrefixMetadataDataSource.remote_source_origin_source,
    ):
        await save_datafile(
            data_path=data_path,
            hash_type=hash_type.value,
            prefix=prefix,
            content=binary,
            filename_suffix=datafile_suffix,
            timestamp=metadata.last_modified,
        )

    # Persist metadata on fresh downloads AND on 304 ETag matches (to refresh server_timestamp for TTL)
    if metadata.data_source in (
        PrefixMetadataDataSource.remote_source_remote_cache,
        PrefixMetadataDataSource.remote_source_origin_source,
        PrefixMetadataDataSource.local_source_etag_match,
    ):
        await save_metadatafile(
            metadata_path=metadata_path, hash_type=hash_type.value, prefix=prefix, metadata=metadata
        )

    return metadata


async def pwnedpasswords_get(
    prefix: str,
    hash_type: HashType,
    etag: str | None,
    encoding: str,
    http_timeout: int,
    http_max_retries: int,
    http_proxy: str,
    http_certificates: str,
    http_debug: bool,
    http_client: "httpx.AsyncClient | None" = None,
    api_url: str = PWNEDPASSWORDS_API_URL,
) -> tuple[bytes | None, PrefixMetadata]:
    url = f"{api_url.rstrip('/')}/range/{prefix}"
    if hash_type == HashType.ntlm:
        url += "?mode=ntlm"

    try:
        response = await httpx_binary_response(
            url=url,
            etag=etag,
            encoding=encoding,
            debug=http_debug,
            timeout=http_timeout,
            max_retries=http_max_retries,
            proxy=http_proxy,
            verify=http_certificates,
            client=http_client,
        )
    except HibpDownloaderException:
        return None, PrefixMetadata(prefix=prefix, data_source=PrefixMetadataDataSource.unknown_source_status)

    if response.status_code == 304:  # HTTP 304 Not Modified status
        server_ts = _safe_parse_header_dt("date", response.headers.get("date"), prefix) or datetime.now(timezone.utc)
        last_mod = _safe_parse_header_dt("last-modified", response.headers.get("last-modified"), prefix)
        metadata = PrefixMetadata(
            prefix=prefix,
            hash_type=hash_type,
            etag=response.headers.get("etag"),
            bytes=None,  # Preserve existing file size on merge
            server_timestamp=server_ts,
            last_modified=last_mod,
            content_encoding=None,
            content_checksum=None,
            data_source=PrefixMetadataDataSource.local_source_etag_match,
        )
        return None, metadata

    if response.status_code == 200:
        binary = getattr(response, "binary", b"")
        if not verify_binary_encoding(binary, encoding):
            logger.warning(f"Prefix {prefix}: Invalid binary received (mismatch with expected encoding '{encoding}')")
            return None, PrefixMetadata(prefix=prefix, data_source=PrefixMetadataDataSource.unknown_source_status)

        if (
            response.headers.get("cf-cache-status", "").upper() == "HIT"
        ):  # Fragile: relies on HIBP hosted via Cloudflare
            data_source = PrefixMetadataDataSource.remote_source_remote_cache
        else:
            data_source = PrefixMetadataDataSource.remote_source_origin_source

        server_ts = _safe_parse_header_dt("date", response.headers.get("date"), prefix) or datetime.now(timezone.utc)
        last_mod = _safe_parse_header_dt("last-modified", response.headers.get("last-modified"), prefix)
        metadata = PrefixMetadata(
            prefix=prefix,
            hash_type=hash_type,
            etag=response.headers.get("etag"),
            bytes=len(binary),
            server_timestamp=server_ts,
            last_modified=last_mod,
            content_encoding=response.headers.get("content-encoding"),
            content_checksum=hashed_sha256(binary),
            data_source=data_source,
        )
        return binary, metadata

    logger.warning(f"Prefix {prefix}: Unexpected HTTP status {response.status_code}; skipping save")
    return None, PrefixMetadata(prefix=prefix, data_source=PrefixMetadataDataSource.unknown_source_status)


def _log_running_stats(running_stats: QueueRunningStats) -> None:
    logger.info(
        f"prefix={running_stats.prefix_latest} "
        f"source=[lc:{running_stats.local_source_ttl_cache_count_sum} "
        f"et:{running_stats.local_source_etag_match_count_sum} "
        f"rc:{running_stats.remote_source_remote_cache_count_sum} "
        f"ro:{running_stats.remote_source_origin_source_count_sum} "
        f"xx:{running_stats.unknown_source_status_count_sum}] "
        f"processed=[{to_mbytes(running_stats.bytes_processed_sum, 1)}MB "
        f"~{int(running_stats.bytes_processed_rate_total / APPROX_GZIP_BYTES_PER_HASH)}H/s] "
        f"api=[{int(running_stats.request_rate_total)}req/s "
        f"{to_mbytes(running_stats.bytes_received_sum, 1)}MB] "
        f"runtime={round(running_stats.run_time / 60, 1)}min"
    )


def results_queue_processor(q: Any, summary_queue: Any, log_level: str | None = None) -> None:
    if log_level:
        logger_setlevel(LOGGER_NAME, log_level)
    running_stats = QueueRunningStats()
    last_logged_count = 0

    try:
        while True:
            metadata_items = q.get()
            if metadata_items == QUEUE_WORKER_EXIT_SENTINEL:
                running_stats.end_trigger()
                if running_stats.queue_item_count > 0 and running_stats.queue_item_count != last_logged_count:
                    _log_running_stats(running_stats)
                logger.info(f"Finished in {round(running_stats.run_time / 60, 1)}min")
                summary_queue.put(
                    {
                        "failed_prefix_count": running_stats.unknown_source_status_count_sum,
                        "processed_prefix_count": running_stats.prefix_count_sum,
                        "bytes_processed": running_stats.bytes_processed_sum,
                        "bytes_received": running_stats.bytes_received_sum,
                        "runtime_seconds": round(running_stats.run_time, 3),
                        "sources": {
                            "lc": running_stats.local_source_ttl_cache_count_sum,
                            "et": running_stats.local_source_etag_match_count_sum,
                            "rc": running_stats.remote_source_remote_cache_count_sum,
                            "ro": running_stats.remote_source_origin_source_count_sum,
                            "xx": running_stats.unknown_source_status_count_sum,
                        },
                    }
                )
                break

            if metadata_items:
                for metadata_item in metadata_items:
                    if metadata_item.data_source == PrefixMetadataDataSource.unknown_source_status:
                        logger.error(
                            f"Failed to download prefix {metadata_item.prefix!r}; local data file was not updated"
                        )
                running_stats.add_item_stats(item=QueueItemStatsCompute(metadata_items).stats)

            if running_stats.queue_item_count > 0 and running_stats.queue_item_count % LOGGING_INFO_EVENT_MODULUS == 0:
                _log_running_stats(running_stats)
                last_logged_count = running_stats.queue_item_count
    except KeyboardInterrupt:
        return


def to_mbytes(value: float | None, rounding: int | None = None) -> float | None:
    if value is not None:
        return round(value / 1024 / 1024, rounding) if rounding is not None else value / 1024 / 1024
    return None

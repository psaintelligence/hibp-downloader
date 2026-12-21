import asyncio
import json
import logging
import os
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from typing import Annotated

import aiofiles
import aiofiles.os
import typer

from hibp_downloader import (
    ENCODING_TYPE,
    HELP_EPILOG_FOOTER,
    LOGGER_NAME,
    LOGGING_INFO_EVENT_MODULUS,
    MULTIPROCESSING_PROCESSES_DEFAULT,
    app_context,
)
from hibp_downloader.lib.filedata import encoding_type_file_suffix, generate_filepath, verify_binary_encoding
from hibp_downloader.lib.generators import hex_sequence, iterable_chunker, validate_hash_range
from hibp_downloader.lib.hashing import hashed_sha256
from hibp_downloader.lib.logger import logger_get, logger_setlevel
from hibp_downloader.models import AppContext, HashType

logger = logger_get(name=LOGGER_NAME)

command = typer.Typer(no_args_is_help=False, epilog=HELP_EPILOG_FOOTER)
command_name = "validate"
command_section = "Commands"

_PARALLEL_MIN_PREFIXES_PER_WORKER = 64


class ValidationStats:
    def __init__(self) -> None:
        self.checked = 0
        self.valid = 0
        self.missing_data = 0
        self.corrupted = 0
        self.errors = 0
        self.start_time = time.time()

    @property
    def run_time(self) -> float:
        return time.time() - self.start_time


def _current_log_level() -> str:
    if isinstance(logger, logging.Logger):
        level_name = logging.getLevelName(logger.level)
        if isinstance(level_name, str):
            return level_name.lower()
    return "info"


def _split_hex_range(first_hash: str, last_hash: str, worker_count: int) -> list[tuple[str, str]]:
    start = int(first_hash, 16)
    end = int(last_hash, 16)
    total = end - start + 1
    parts = min(worker_count, total)
    base_size, remainder = divmod(total, parts)
    ranges: list[tuple[str, str]] = []
    cursor = start
    for idx in range(parts):
        size = base_size + (1 if idx < remainder else 0)
        ranges.append((f"{cursor:05x}", f"{cursor + size - 1:05x}"))
        cursor += size
    return ranges


def _validate_subrange_worker(
    first_hash: str,
    last_hash: str,
    hash_type: HashType,
    data_path: Path,
    metadata_path: Path,
    dry_run: bool,
    log_level: str,
) -> dict[str, int]:
    logger_setlevel(LOGGER_NAME, log_level)
    local_stats = ValidationStats()
    asyncio.run(
        pwnedpasswords_validate_gather(
            local_stats,
            hash_type,
            first_hash,
            last_hash,
            data_path=data_path,
            metadata_path=metadata_path,
            dry_run=dry_run,
            log_progress=False,
        )
    )
    return {
        "checked": local_stats.checked,
        "valid": local_stats.valid,
        "missing_data": local_stats.missing_data,
        "corrupted": local_stats.corrupted,
        "errors": local_stats.errors,
    }


def _emit_json_summary(
    *,
    stats: ValidationStats,
    data_path: str,
    metadata_path: str,
    hash_type: HashType,
    first_hash: str,
    last_hash: str,
    dry_run: bool,
) -> None:
    has_issues = stats.missing_data > 0 or stats.corrupted > 0 or stats.errors > 0
    payload = {
        "checked": stats.checked,
        "corrupted": stats.corrupted,
        "data_path": data_path,
        "dry_run": dry_run,
        "errors": stats.errors,
        "first_hash": first_hash,
        "hash_type": hash_type.value,
        "last_hash": last_hash,
        "metadata_path": metadata_path,
        "missing": stats.missing_data,
        "runtime_seconds": round(stats.run_time, 3),
        "status": "failed" if has_issues else "ok",
        "valid": stats.valid,
    }
    typer.echo(json.dumps(payload, indent=2, sort_keys=True))


@command.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    hash_type: Annotated[
        HashType,
        typer.Option(
            "--hash-type",
            help="Hash type to validate from the --data-path",
            case_sensitive=False,
        ),
    ] = HashType.sha1,
    first_hash: Annotated[
        str,
        typer.Option(help="Start the validator from a specific hash prefix; trimmed to the first 5 characters"),
    ] = "00000",
    last_hash: Annotated[
        str,
        typer.Option(help="Stop the validator at a hash prefix; trimmed to the first 5 characters"),
    ] = "fffff",
    processes: Annotated[
        int,
        typer.Option(
            "--processes",
            help="Number of parallel processes to use; default value based on host CPU core count",
            min=1,
        ),
    ] = MULTIPROCESSING_PROCESSES_DEFAULT,
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run",
            help="Report missing or corrupted files without deleting any data or metadata files",
        ),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit a JSON summary object to stdout upon completion",
        ),
    ] = False,
) -> None:
    """
    Validate local pwned password data files and clean up corrupted data or orphaned metadata; [bold cyan]validate --help[/bold cyan] for more.
    """
    app_ctx: AppContext = ctx.obj if isinstance(ctx.obj, AppContext) else app_context
    logger.debug(f"Starting command {app_ctx.command!r} from {os.path.basename(__file__)!r}")

    try:
        normalized_first, normalized_last = validate_hash_range(first_hash, last_hash)
    except ValueError as e:
        raise typer.BadParameter(str(e), param_hint="--first-hash / --last-hash") from e

    data_path_str = os.path.expanduser(app_ctx.data_path) if app_ctx.data_path else ""
    metadata_path_str = os.path.expanduser(app_ctx.metadata_path) if app_ctx.metadata_path else data_path_str

    if not data_path_str or not os.path.isdir(data_path_str):
        logger.error(f"Data path {data_path_str!r} does not exist, unable to continue")
        raise typer.Exit(1)

    if metadata_path_str and not os.path.isdir(metadata_path_str):
        logger.warning(f"Metadata path {metadata_path_str!r} does not exist, unable to continue")
        raise typer.Exit(1)

    logger.info(f"data-path {data_path_str!r}")
    logger.info(f"metadata-path {metadata_path_str!r}")
    if dry_run:
        logger.info("Dry-run enabled; no files will be deleted.")

    data_path = Path(data_path_str)
    metadata_path = Path(metadata_path_str)
    total_prefixes = int(normalized_last, 16) - int(normalized_first, 16) + 1
    stats = ValidationStats()

    try:
        if processes == 1 or total_prefixes <= _PARALLEL_MIN_PREFIXES_PER_WORKER:
            asyncio.run(
                pwnedpasswords_validate_gather(
                    stats,
                    hash_type,
                    normalized_first,
                    normalized_last,
                    data_path=data_path,
                    metadata_path=metadata_path,
                    dry_run=dry_run,
                )
            )
        else:
            effective_workers = min(processes, max(1, total_prefixes // _PARALLEL_MIN_PREFIXES_PER_WORKER))
            if effective_workers <= 1:
                asyncio.run(
                    pwnedpasswords_validate_gather(
                        stats,
                        hash_type,
                        normalized_first,
                        normalized_last,
                        data_path=data_path,
                        metadata_path=metadata_path,
                        dry_run=dry_run,
                    )
                )
            else:
                subranges = _split_hex_range(normalized_first, normalized_last, effective_workers)
                logger.info(f"Validating {total_prefixes} prefixes across {len(subranges)} worker processes...")
                logger.info("Legend: vd = valid, ms = missing, cr = corrupted, er = read-error")
                log_level = _current_log_level()
                with ProcessPoolExecutor(max_workers=len(subranges)) as executor:
                    futures = [
                        executor.submit(
                            _validate_subrange_worker,
                            sub_first,
                            sub_last,
                            hash_type,
                            data_path,
                            metadata_path,
                            dry_run,
                            log_level,
                        )
                        for sub_first, sub_last in subranges
                    ]
                    for future in as_completed(futures):
                        part = future.result()
                        stats.checked += part["checked"]
                        stats.valid += part["valid"]
                        stats.missing_data += part["missing_data"]
                        stats.corrupted += part["corrupted"]
                        stats.errors += part["errors"]
    except KeyboardInterrupt:
        logger.warning("Validation interrupted by user.")
        raise typer.Exit(130) from None

    logger.info("Validation completed:")
    logger.info(f"  Checked prefixes:   {stats.checked}")
    logger.info(f"  Valid datafiles:    {stats.valid}")
    logger.info(f"  Missing datafiles:  {stats.missing_data}")
    if dry_run:
        logger.info(f"  Corrupted (dry-run): {stats.corrupted}")
    else:
        logger.info(f"  Corrupted/deleted:  {stats.corrupted}")
    if stats.errors > 0:
        logger.error(f"  Read errors:        {stats.errors}")

    if json_output:
        _emit_json_summary(
            stats=stats,
            data_path=data_path_str,
            metadata_path=metadata_path_str,
            hash_type=hash_type,
            first_hash=normalized_first,
            last_hash=normalized_last,
            dry_run=dry_run,
        )

    if stats.missing_data > 0 or stats.corrupted > 0 or stats.errors > 0:
        raise typer.Exit(1)


async def pwnedpasswords_validate_gather(
    stats: ValidationStats,
    hash_type: HashType,
    first_hash: str,
    last_hash: str,
    chunk_size: int = 64,
    data_path: Path | None = None,
    metadata_path: Path | None = None,
    dry_run: bool = False,
    log_progress: bool = True,
) -> None:
    resolved_data_path = data_path if data_path is not None else Path(os.path.expanduser(app_context.data_path or ""))
    resolved_metadata_path = (
        metadata_path if metadata_path is not None else Path(os.path.expanduser(app_context.metadata_path or ""))
    )

    total_prefixes = int(last_hash, 16) - int(first_hash, 16) + 1
    if log_progress:
        logger.info(f"Validating {total_prefixes} prefixes...")
        logger.info("Legend: vd = valid, ms = missing, cr = corrupted, er = read-error")

    iteration_count = 0
    for chunk in iterable_chunker(iterable=hex_sequence(hex_first=first_hash, hex_last=last_hash), size=chunk_size):
        results = await asyncio.gather(
            *[
                verify_local_datafile(
                    prefix=prefix,
                    hash_type=hash_type,
                    data_path=resolved_data_path,
                    metadata_path=resolved_metadata_path,
                    encoding_type=ENCODING_TYPE,
                    dry_run=dry_run,
                )
                for prefix in chunk
            ],
        )

        for res in results:
            stats.checked += 1
            if res == "valid":
                stats.valid += 1
            elif res == "missing":
                stats.missing_data += 1
            elif res == "corrupted":
                stats.corrupted += 1
            elif res == "error":
                stats.errors += 1

        iteration_count += len(chunk)
        if log_progress and (
            (iteration_count // chunk_size) % LOGGING_INFO_EVENT_MODULUS == 0 or iteration_count == total_prefixes
        ):
            elapsed = stats.run_time
            rate = int(stats.checked / elapsed) if elapsed > 0 else 0
            logger.info(
                f"prefix={chunk[-1]} "
                f"checked={stats.checked} "
                f"stats=[vd:{stats.valid} ms:{stats.missing_data} cr:{stats.corrupted} er:{stats.errors}] "
                f"rate={rate}files/sec "
                f"runtime={round(elapsed / 60, 1)}min"
            )


async def verify_local_datafile(
    prefix: str,
    hash_type: HashType,
    data_path: Path,
    metadata_path: Path,
    encoding_type: str,
    dry_run: bool = False,
) -> str:
    """Checks that the local file exists, is valid HIBP data, and matches metadata checksum.

    Never deletes files on transient OSError/PermissionError read failures.
    Unless `dry_run=True`, deletes confirmed corrupted data/metadata files and orphaned metadata.

    Returns:
      "valid" if the datafile exists and passes encoding, format, and checksum checks.
      "missing" if datafile is missing (and orphaned metadata was deleted unless dry_run).
      "corrupted" if datafile failed encoding, format, or checksum validation.
      "error" if an I/O or permission error prevented reading the file (files left untouched).
    """
    logger_ = logger_get(name=LOGGER_NAME)
    hash_type_str = hash_type.value.lower()
    datafile_suffix = encoding_type_file_suffix(encoding_type)

    data_file_path = generate_filepath(data_path, hash_type_str, prefix, datafile_suffix)
    metadata_file_path = generate_filepath(metadata_path, hash_type_str, prefix, "meta")

    try:
        data_exists = await aiofiles.os.path.exists(data_file_path)
        meta_exists = await aiofiles.os.path.exists(metadata_file_path)
    except OSError as e:
        logger_.error(f"Prefix {prefix}: Error accessing file paths ({e}); leaving files untouched.")
        return "error"

    if not data_exists:
        if meta_exists:
            if dry_run:
                logger_.warning(
                    f"Prefix {prefix}: Metadata file exists but data file is missing (dry-run; metadata not deleted)."
                )
            else:
                logger_.warning(f"Prefix {prefix}: Metadata file exists but data file is missing. Deleting metadata.")
                try:
                    await aiofiles.os.remove(metadata_file_path)
                except OSError as e:
                    logger_.error(f"Prefix {prefix}: Error deleting metadata file: {e}")
        return "missing"

    # Read datafile safely — never delete on transient OSError / PermissionError / EMFILE
    try:
        async with aiofiles.open(data_file_path, "rb") as f:
            data = await f.read()
    except OSError as e:
        logger_.error(f"Prefix {prefix}: Error reading data file ({e}); leaving files untouched.")
        return "error"

    # Verify encoding and decompressed HIBP HEXSUFFIX:COUNT content
    is_corrupt = False
    corrupt_reason = ""
    if not verify_binary_encoding(data, encoding_type):
        is_corrupt = True
        corrupt_reason = f"invalid encoding/content for '{encoding_type}'"

    # Verify SHA-256 content_checksum against metadata if metadata exists
    if not is_corrupt and meta_exists:
        try:
            async with aiofiles.open(metadata_file_path, encoding="utf8") as f:
                meta_text = await f.read()
        except UnicodeDecodeError as e:
            if dry_run:
                logger_.warning(
                    f"Prefix {prefix}: Metadata file is not valid UTF-8 ({e}); dry-run, metadata not deleted."
                )
            else:
                logger_.warning(
                    f"Prefix {prefix}: Metadata file is not valid UTF-8 ({e}). Deleting metadata only (data file is valid)."
                )
                try:
                    await aiofiles.os.remove(metadata_file_path)
                except OSError as rm_err:
                    logger_.error(f"Prefix {prefix}: Error deleting corrupted metadata file: {rm_err}")
            return "corrupted"
        except OSError as e:
            logger_.error(f"Prefix {prefix}: Error reading metadata file ({e}); leaving files untouched.")
            return "error"

        try:
            meta_json = json.loads(meta_text)
        except ValueError:
            meta_json = None

        if not isinstance(meta_json, dict):
            if dry_run:
                logger_.warning(f"Prefix {prefix}: Metadata file contains invalid JSON; dry-run, metadata not deleted.")
            else:
                logger_.warning(
                    f"Prefix {prefix}: Metadata file contains invalid JSON. Deleting metadata only (data file is valid)."
                )
                try:
                    await aiofiles.os.remove(metadata_file_path)
                except OSError as rm_err:
                    logger_.error(f"Prefix {prefix}: Error deleting corrupted metadata file: {rm_err}")
            return "corrupted"

        expected_checksum = meta_json.get("content_checksum")
        if isinstance(expected_checksum, str) and expected_checksum:
            actual_checksum = hashed_sha256(data)
            if actual_checksum.lower() != expected_checksum.lower():
                is_corrupt = True
                corrupt_reason = f"SHA-256 checksum mismatch (expected {expected_checksum}, got {actual_checksum})"

    if not is_corrupt:
        return "valid"

    if dry_run:
        logger_.warning(f"Prefix {prefix}: Corrupted data file ({corrupt_reason}); dry-run, files not deleted.")
        return "corrupted"

    logger_.warning(f"Prefix {prefix}: Corrupted data file ({corrupt_reason}). Deleting data and metadata.")

    if await aiofiles.os.path.exists(data_file_path):
        try:
            await aiofiles.os.remove(data_file_path)
        except OSError as e:
            logger_.error(f"Prefix {prefix}: Error deleting corrupted data file: {e}")

    if await aiofiles.os.path.exists(metadata_file_path):
        try:
            await aiofiles.os.remove(metadata_file_path)
        except OSError as e:
            logger_.error(f"Prefix {prefix}: Error deleting metadata file: {e}")

    return "corrupted"

import asyncio
import json
import os
import time
from pathlib import Path
from typing import Annotated

import aiofiles
import typer

from hibp_downloader import ENCODING_TYPE, HELP_EPILOG_FOOTER, LOGGER_NAME, LOGGING_INFO_EVENT_MODULUS, app_context
from hibp_downloader.lib.filedata import encoding_type_file_suffix, generate_filepath, verify_binary_encoding
from hibp_downloader.lib.generators import hex_sequence, iterable_chunker, validate_hash_range
from hibp_downloader.lib.hashing import hashed_sha256
from hibp_downloader.lib.logger import logger_get
from hibp_downloader.models import HashType

logger = logger_get(name=LOGGER_NAME)

command = typer.Typer(no_args_is_help=False, epilog=HELP_EPILOG_FOOTER)
command_name = "validate"
command_section = "Commands"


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


@command.callback(invoke_without_command=True)
def main(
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
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run",
            help="Report missing or corrupted files without deleting any data or metadata files",
        ),
    ] = False,
) -> None:
    """
    Validate local pwned password data files and clean up corrupted data or orphaned metadata; [bold cyan]validate --help[/bold cyan] for more.
    """

    logger.debug(f"Starting command {app_context.command!r} from {os.path.basename(__file__)!r}")

    try:
        normalized_first, normalized_last = validate_hash_range(first_hash, last_hash)
    except ValueError as e:
        raise typer.BadParameter(str(e), param_hint="--first-hash / --last-hash") from e

    data_path_str = os.path.expanduser(app_context.data_path) if app_context.data_path else ""
    metadata_path_str = os.path.expanduser(app_context.metadata_path) if app_context.metadata_path else data_path_str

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

    stats = ValidationStats()
    asyncio.run(
        pwnedpasswords_validate_gather(
            stats,
            hash_type,
            normalized_first,
            normalized_last,
            data_path=Path(data_path_str),
            metadata_path=Path(metadata_path_str),
            dry_run=dry_run,
        )
    )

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
) -> None:
    resolved_data_path = data_path if data_path is not None else Path(os.path.expanduser(app_context.data_path or ""))
    resolved_metadata_path = (
        metadata_path if metadata_path is not None else Path(os.path.expanduser(app_context.metadata_path or ""))
    )

    prefixes = list(hex_sequence(hex_first=first_hash, hex_last=last_hash))
    total_prefixes = len(prefixes)
    logger.info(f"Validating {total_prefixes} prefixes...")
    logger.info("Legend: vd = valid, ms = missing, cr = corrupted, er = read-error")

    iteration_count = 0
    for chunk in iterable_chunker(iterable=prefixes, size=chunk_size):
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
        if (iteration_count // chunk_size) % LOGGING_INFO_EVENT_MODULUS == 0 or iteration_count == total_prefixes:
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
        data_exists = data_file_path.exists()
        meta_exists = metadata_file_path.exists()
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
                    metadata_file_path.unlink()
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
        except OSError as e:
            logger_.error(f"Prefix {prefix}: Error reading metadata file ({e}); leaving files untouched.")
            return "error"

        try:
            meta_json = json.loads(meta_text)
        except ValueError:
            meta_json = None

        if isinstance(meta_json, dict):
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

    if data_file_path.exists():
        try:
            data_file_path.unlink()
        except OSError as e:
            logger_.error(f"Prefix {prefix}: Error deleting corrupted data file: {e}")

    if metadata_file_path.exists():
        try:
            metadata_file_path.unlink()
        except OSError as e:
            logger_.error(f"Prefix {prefix}: Error deleting metadata file: {e}")

    return "corrupted"

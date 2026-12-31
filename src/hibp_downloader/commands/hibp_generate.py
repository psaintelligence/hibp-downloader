import asyncio
import contextlib
import os
import uuid
from pathlib import Path
from typing import Annotated

import aiofiles
import aiofiles.os
import typer

from hibp_downloader import ENCODING_TYPE, HELP_EPILOG_FOOTER, LOGGER_NAME, LOGGING_INFO_EVENT_MODULUS, app_context
from hibp_downloader.exceptions import HibpDownloaderException
from hibp_downloader.lib.filedata import generate_filepath, load_datafile
from hibp_downloader.lib.generators import hex_sequence, iterable_chunker, validate_hash_range
from hibp_downloader.lib.logger import logger_get
from hibp_downloader.models import AppContext, HashType

logger = logger_get(name=LOGGER_NAME)

command = typer.Typer(no_args_is_help=False, epilog=HELP_EPILOG_FOOTER)
command_name = "generate"
command_section = "Commands"


@command.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    filename: Annotated[
        str,
        typer.Option(help="Filename to write the pwned password hash data as a single text file."),
    ],
    hash_type: Annotated[
        HashType,
        typer.Option(
            "--hash-type",
            help="Hash type to use from the --data-path",
            envvar="HIBPDL_HASH_TYPE",
            show_envvar=False,
            case_sensitive=False,
        ),
    ] = HashType.sha1,
    first_hash: Annotated[
        str,
        typer.Option(help="Start the generator from a specific hash prefix; trimmed to the first 5 characters"),
    ] = "00000",
    last_hash: Annotated[
        str,
        typer.Option(help="Stop the generator at a hash prefix; trimmed to the first 5 characters"),
    ] = "fffff",
    overwrite: Annotated[
        bool,
        typer.Option("--overwrite", help="Overwrite the output file if it already exists"),
    ] = False,
    skip_missing: Annotated[
        bool,
        typer.Option("--skip-missing", help="Skip missing prefix datafiles instead of aborting"),
    ] = False,
) -> None:
    """
    Generate a single text file with the pwned password hash values in-order from the --data-path location; [bold cyan]generate --help[/bold cyan] for more.
    """
    app_ctx: AppContext = ctx.obj if isinstance(ctx.obj, AppContext) else app_context
    logger.debug(f"Starting command {app_ctx.command!r} from {os.path.basename(__file__)!r}")

    try:
        normalized_first, normalized_last = validate_hash_range(first_hash, last_hash)
    except ValueError as e:
        raise typer.BadParameter(str(e), param_hint="--first-hash / --last-hash") from e

    data_path_str = os.path.expanduser(app_ctx.data_path) if app_ctx.data_path else ""
    if not data_path_str or not os.path.isdir(data_path_str):
        logger.error(f"Data path {data_path_str!r} does not exist, unable to continue")
        raise typer.Exit(1)

    logger.info(f"data-path {data_path_str!r}")

    expanded_filename = os.path.expanduser(filename)
    if os.path.isdir(expanded_filename):
        logger.error(f"Output path already exists as a directory {expanded_filename!r}")
        raise typer.Exit(1)
    if os.path.exists(expanded_filename) and not overwrite:
        logger.error(f"Output path already exists {expanded_filename!r}")
        raise typer.Exit(1)

    try:
        asyncio.run(
            pwnedpasswords_datastore_sorted_gather(
                Path(expanded_filename),
                hash_type,
                normalized_first,
                normalized_last,
                data_path=Path(data_path_str),
                skip_missing=skip_missing,
            )
        )
    except KeyboardInterrupt:
        logger.warning("Generate interrupted by user.")
        raise typer.Exit(130) from None


async def pwnedpasswords_datastore_sorted_gather(
    filename: Path | str,
    hash_type: HashType,
    first_hash: str,
    last_hash: str,
    chunk_size: int = 16,
    data_path: Path | str | None = None,
    skip_missing: bool = False,
) -> None:
    resolved_data_path = (
        Path(os.path.expanduser(str(data_path)))
        if data_path is not None
        else Path(os.path.expanduser(app_context.data_path or ""))
    )
    full_path = os.path.realpath(os.path.expanduser(str(filename)))
    parent_dir = os.path.dirname(full_path)
    tmp_path = os.path.join(parent_dir, f".{os.path.basename(full_path)}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    skipped_count = 0

    await aiofiles.os.makedirs(parent_dir, exist_ok=True)
    try:
        async with aiofiles.open(tmp_path, mode="w", encoding="utf8") as out_file:
            for iteration_count, prefixes in enumerate(
                iterable_chunker(iterable=hex_sequence(hex_first=first_hash, hex_last=last_hash), size=chunk_size)
            ):
                results = await asyncio.gather(
                    *[
                        pwnedpasswords_datastore_sorted_async(
                            prefix, hash_type, data_path=resolved_data_path, skip_missing=skip_missing
                        )
                        for prefix in prefixes
                    ],
                )

                if iteration_count == 0 or iteration_count % (LOGGING_INFO_EVENT_MODULUS * 5) == 0:
                    logger.info(f"Prefix position {prefixes[0]!r} appending to {str(filename)!r}")

                contents: dict[str, str] = {
                    k: str(v) for d in results for k, v in d.items() if not k.endswith("_datafile")
                }
                if skip_missing:
                    skipped_count += sum(1 for v in contents.values() if not v)
                lines = [v for _, v in sorted(contents.items()) if v]
                if lines:
                    await out_file.write("\n".join(lines) + "\n")
        os.replace(tmp_path, full_path)
        if skip_missing and skipped_count > 0:
            logger.warning(f"Skipped {skipped_count} missing prefix datafile(s) during generate.")
    except OSError as e:
        with contextlib.suppress(OSError):
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        logger.error(f"Failed to generate output file {filename}: {e}")
        raise HibpDownloaderException(f"Failed to generate output file: {e}") from e
    except BaseException:
        with contextlib.suppress(OSError):
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        raise


async def pwnedpasswords_datastore_sorted_async(
    prefix: str,
    hash_type: HashType,
    data_path: Path | str | None = None,
    skip_missing: bool = False,
) -> dict[str, str | Path]:
    if ENCODING_TYPE in ("gz", "gzip"):
        filename_suffix = "gz"
        decompression_mode = "gzip"
    else:
        raise HibpDownloaderException(f"Unsupported ENCODING_TYPE {ENCODING_TYPE}")

    resolved_data_path = (
        Path(os.path.expanduser(str(data_path)))
        if data_path is not None
        else Path(os.path.expanduser(app_context.data_path or ""))
    )

    if skip_missing:
        candidate = generate_filepath(resolved_data_path, hash_type.value, prefix, filename_suffix)
        if not await aiofiles.os.path.isfile(candidate):
            logger.debug(f"Skipping missing prefix datafile {str(candidate)!r}")
            return {prefix: "", f"{prefix}_datafile": candidate}

    datafile_content, datafile_filepath = await load_datafile(
        data_path=resolved_data_path,
        hash_type=hash_type.value,
        prefix=prefix,
        datafile_suffix=filename_suffix,
        decompression_type=decompression_mode,
        prepend_prefix=True,
    )

    return {prefix: datafile_content, f"{prefix}_datafile": datafile_filepath}

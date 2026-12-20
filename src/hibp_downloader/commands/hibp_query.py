import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Annotated, Any

import typer

from hibp_downloader import ENCODING_TYPE, HELP_EPILOG_FOOTER, LOGGER_NAME, app_context
from hibp_downloader.exceptions import HibpDownloaderException
from hibp_downloader.lib.filedata import load_datafile
from hibp_downloader.lib.hashing import hashed_ntlm, hashed_sha1
from hibp_downloader.lib.logger import logger_get
from hibp_downloader.models import HashType

logger = logger_get(name=LOGGER_NAME)

command = typer.Typer(no_args_is_help=False, epilog=HELP_EPILOG_FOOTER)
command_name = "query"
command_section = "Commands"


def _has_cli_password_arg(argv: list[str]) -> bool:
    return any(arg == "--password" or arg.startswith("--password=") for arg in argv)


@command.callback(invoke_without_command=True)
def main(
    password: Annotated[
        str,
        typer.Option(
            prompt=True,
            hide_input=True,
            help="Cleartext password string to query the --data-path content; prompts for hidden STDIN if not "
            "supplied as CLI option.",
            envvar="HIBPDL_PASSWORD",
        ),
    ],
    hash_type: Annotated[
        HashType,
        typer.Option(
            "--hash-type",
            help="Hash type to use from the --data-path",
            case_sensitive=False,
        ),
    ] = HashType.sha1,
) -> None:
    """
    Query the local --data-path and return any data that may exist; [bold cyan]query --help[/bold cyan] for more.
    """

    logger.debug(f"Starting command {app_context.command!r} from {os.path.basename(__file__)!r}")

    if _has_cli_password_arg(sys.argv[1:]):
        logger.warning(
            "Password supplied via --password CLI option; this value is visible in shell history and "
            "/proc/<pid>/cmdline. Prefer the interactive prompt or the HIBPDL_PASSWORD environment variable."
        )

    data_path_str = os.path.expanduser(app_context.data_path) if app_context.data_path else ""
    if not data_path_str or not os.path.isdir(data_path_str):
        logger.error(f"Data path {data_path_str!r} does not exist, unable to continue")
        raise typer.Exit(1)

    logger.info(f"data-path {data_path_str!r}")

    if hash_type == HashType.sha1:
        password_hashed = hashed_sha1(password)
    elif hash_type == HashType.ntlm:
        password_hashed = hashed_ntlm(password)
    else:
        raise HibpDownloaderException(f"Unsupported hash_type {hash_type!r}")

    logger.debug(f"Password {hash_type.value!r} hashed {password_hashed!r}")

    asyncio.run(
        pwnedpasswords_query_datastore(
            password_hashed=password_hashed,
            hash_type=hash_type,
            data_path=Path(data_path_str),
        )
    )


async def pwnedpasswords_query_datastore(
    password_hashed: str,
    hash_type: HashType,
    data_path: Path | str | None = None,
) -> str:
    if ENCODING_TYPE in ("gz", "gzip"):
        filename_suffix = "gz"
        decompression_mode = "gzip"
    else:
        raise HibpDownloaderException(f"Unsupported ENCODING_TYPE {ENCODING_TYPE}")

    resolved_data_path = (
        os.path.expanduser(str(data_path)) if data_path is not None else os.path.expanduser(app_context.data_path or "")
    )
    prefix = password_hashed[0:5]
    target_hash = password_hashed.upper()

    result: dict[str, Any] = {
        "hash": target_hash,
        "hash_type": hash_type.value,
        "data_path": resolved_data_path,
        "hibp_count": None,
    }

    try:
        datafile_content, datafile_filepath = await load_datafile(
            data_path=Path(resolved_data_path),
            hash_type=hash_type.value,
            prefix=prefix,
            datafile_suffix=filename_suffix,
            decompression_type=decompression_mode,
            prepend_prefix=True,
        )
    except HibpDownloaderException as e:
        result["status"] = str(e)
        return stdout_json(result)

    if datafile_filepath:
        result["data_file"] = str(datafile_filepath)

    for line in datafile_content.splitlines():
        if not line:
            continue
        line_parts = line.split(":", 1)
        if line_parts[0] == target_hash:
            if len(line_parts) == 2:
                try:
                    result["hibp_count"] = int(line_parts[1])
                except ValueError:
                    logger.warning(f"Malformed HIBP count for hash {target_hash}: {line_parts[1]!r}")
                    result["hibp_count"] = None
            result["status"] = "Found"
            return stdout_json(result)

    result["status"] = "Not Found"
    return stdout_json(result)


def stdout_json(data: dict[str, Any], indent: str = "  ") -> str:
    as_string = json.dumps(data, indent=indent, sort_keys=True)
    print(as_string)
    return as_string

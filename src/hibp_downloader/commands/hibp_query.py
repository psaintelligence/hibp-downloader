import asyncio
import json
import os
import sys
from collections import OrderedDict
from pathlib import Path
from typing import Annotated, Any

import typer

from hibp_downloader import ENCODING_TYPE, HELP_EPILOG_FOOTER, LOGGER_NAME, app_context
from hibp_downloader.exceptions import HibpDownloaderException
from hibp_downloader.lib.filedata import load_datafile
from hibp_downloader.lib.hashing import hashed_ntlm, hashed_sha1
from hibp_downloader.lib.logger import logger_get
from hibp_downloader.models import AppContext, HashType

logger = logger_get(name=LOGGER_NAME)

command = typer.Typer(no_args_is_help=False, epilog=HELP_EPILOG_FOOTER)
command_name = "query"
command_section = "Commands"

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_EXPECTED_HASH_LENGTHS: dict[HashType, int] = {
    HashType.sha1: 40,
    HashType.ntlm: 32,
}
_BATCH_PREFIX_CACHE_MAX = 64


def _has_cli_password_arg(argv: list[str]) -> bool:
    return any(arg == "--password" or arg.startswith("--password=") for arg in argv)


def validate_full_hash(value: str, hash_type: HashType) -> str:
    cleaned = value.strip()
    expected_len = _EXPECTED_HASH_LENGTHS.get(hash_type)
    if expected_len is None:
        raise ValueError(f"Unsupported hash_type {hash_type!r}")
    if len(cleaned) != expected_len or any(ch not in _HEX_CHARS for ch in cleaned):
        raise ValueError(f"Invalid {hash_type.value} hash {value!r}; expected {expected_len} hexadecimal characters")
    return cleaned.lower()


def _hash_password(password: str, hash_type: HashType) -> str:
    if hash_type == HashType.sha1:
        return hashed_sha1(password)
    if hash_type == HashType.ntlm:
        return hashed_ntlm(password)
    raise HibpDownloaderException(f"Unsupported hash_type {hash_type!r}")


def _encoding_config() -> tuple[str, str]:
    if ENCODING_TYPE in ("gz", "gzip"):
        return "gz", "gzip"
    raise HibpDownloaderException(f"Unsupported ENCODING_TYPE {ENCODING_TYPE}")


def _parse_suffix_table(datafile_content: str) -> dict[str, int | None]:
    table: dict[str, int | None] = {}
    for line in datafile_content.splitlines():
        if not line:
            continue
        parts = line.split(":", 1)
        suffix = parts[0].upper()
        count: int | None = None
        if len(parts) == 2:
            try:
                count = int(parts[1])
            except ValueError:
                count = None
        table[suffix] = count
    return table


@command.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    password: Annotated[
        str | None,
        typer.Option(
            "--password",
            help="Cleartext password string to query the --data-path content; prompts for hidden STDIN if neither "
            "--password, --hash, nor --stdin is provided.",
            envvar="HIBPDL_PASSWORD",
            show_envvar=False,
        ),
    ] = None,
    hash_value: Annotated[
        str | None,
        typer.Option(
            "--hash",
            help="Pre-computed SHA-1 (40 hex chars) or NTLM (32 hex chars) hash to query directly without cleartext.",
        ),
    ] = None,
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
    stdin: Annotated[
        bool,
        typer.Option(
            "--stdin",
            help="Read passwords (or pre-computed hashes with --hashes) line-by-line from stdin and emit NDJSON.",
        ),
    ] = False,
    hashes: Annotated[
        bool,
        typer.Option(
            "--hashes",
            help="Treat --stdin input lines as pre-computed hashes instead of cleartext passwords.",
        ),
    ] = False,
    exit_code: Annotated[
        bool,
        typer.Option(
            "--exit-code",
            help="Exit 0 if found, 1 if not found, 2 on lookup or validation error.",
        ),
    ] = False,
) -> None:
    """
    Query the local --data-path and return any data that may exist; [bold cyan]query --help[/bold cyan] for more.
    """
    app_ctx: AppContext = ctx.obj if isinstance(ctx.obj, AppContext) else app_context
    logger.debug(f"Starting command {app_ctx.command!r} from {os.path.basename(__file__)!r}")

    cli_pw_supplied = _has_cli_password_arg(sys.argv[1:])

    if hashes and not stdin:
        raise typer.BadParameter("--hashes can only be used with --stdin", param_hint="--hashes")
    if hash_value is not None and (cli_pw_supplied or stdin):
        raise typer.BadParameter("Cannot combine --hash with --password or --stdin", param_hint="--hash")
    if stdin and cli_pw_supplied:
        raise typer.BadParameter("Cannot combine --stdin with --password", param_hint="--stdin")

    if cli_pw_supplied:
        logger.warning(
            "Password supplied via --password CLI option; this value is visible in shell history and "
            "/proc/<pid>/cmdline. Prefer the interactive prompt, --hash, --stdin, or HIBPDL_PASSWORD."
        )

    data_path_str = os.path.expanduser(app_ctx.data_path) if app_ctx.data_path else ""
    if not data_path_str or not os.path.isdir(data_path_str):
        logger.error(f"Data path {data_path_str!r} does not exist, unable to continue")
        raise typer.Exit(2 if exit_code else 1)

    logger.info(f"data-path {data_path_str!r}")
    data_path = Path(data_path_str)

    if stdin:
        any_found, any_error = asyncio.run(
            pwnedpasswords_query_stdin(
                lines=sys.stdin,
                hash_type=hash_type,
                data_path=data_path,
                inputs_are_hashes=hashes,
            )
        )
        if exit_code:
            if any_error:
                raise typer.Exit(2)
            raise typer.Exit(0 if any_found else 1)
        return

    if hash_value is not None:
        try:
            password_hashed = validate_full_hash(hash_value, hash_type)
        except ValueError as e:
            raise typer.BadParameter(str(e), param_hint="--hash") from e
    else:
        resolved_password = str(typer.prompt("Password", hide_input=True)) if password is None else password
        password_hashed = _hash_password(resolved_password, hash_type)

    logger.debug(f"Querying {hash_type.value!r} hash prefix {password_hashed[:5]!r}")

    response_str = asyncio.run(
        pwnedpasswords_query_datastore(
            password_hashed=password_hashed,
            hash_type=hash_type,
            data_path=data_path,
        )
    )
    if exit_code:
        status = json.loads(response_str).get("status")
        if status == "Found":
            return
        if status == "Not Found":
            raise typer.Exit(1)
        raise typer.Exit(2)


async def pwnedpasswords_query_stdin(
    lines: Any,
    hash_type: HashType,
    data_path: Path | str,
    inputs_are_hashes: bool = False,
) -> tuple[bool, bool]:
    filename_suffix, decompression_mode = _encoding_config()
    resolved_data_path = os.path.expanduser(str(data_path))
    cache: OrderedDict[str, tuple[dict[str, int | None], Path]] = OrderedDict()
    any_found = False
    any_error = False

    for raw_line in lines:
        item = raw_line.rstrip("\r\n")
        if not item:
            continue

        result: dict[str, Any] = {
            "hash": None,
            "hash_type": hash_type.value,
            "data_path": resolved_data_path,
            "hibp_count": None,
        }

        if inputs_are_hashes:
            try:
                password_hashed = validate_full_hash(item, hash_type)
            except ValueError as e:
                result["status"] = str(e)
                any_error = True
                typer.echo(json.dumps(result, sort_keys=True))
                continue
        else:
            password_hashed = _hash_password(item, hash_type)

        prefix = password_hashed[:5]
        target_hash = password_hashed.upper()
        target_suffix = target_hash[5:]
        result["hash"] = target_hash

        cached = cache.get(prefix)
        if cached is not None:
            cache.move_to_end(prefix)
            table, datafile_filepath = cached
        else:
            try:
                datafile_content, datafile_filepath = await load_datafile(
                    data_path=Path(resolved_data_path),
                    hash_type=hash_type.value,
                    prefix=prefix,
                    datafile_suffix=filename_suffix,
                    decompression_type=decompression_mode,
                    prepend_prefix=False,
                )
            except HibpDownloaderException as e:
                result["status"] = str(e)
                any_error = True
                typer.echo(json.dumps(result, sort_keys=True))
                continue

            table = _parse_suffix_table(datafile_content)
            cache[prefix] = (table, datafile_filepath)
            if len(cache) > _BATCH_PREFIX_CACHE_MAX:
                cache.popitem(last=False)

        result["data_file"] = str(datafile_filepath)
        if target_suffix in table:
            result["hibp_count"] = table[target_suffix]
            result["status"] = "Found"
            any_found = True
        else:
            result["status"] = "Not Found"
        typer.echo(json.dumps(result, sort_keys=True))

    return any_found, any_error


async def pwnedpasswords_query_datastore(
    password_hashed: str,
    hash_type: HashType,
    data_path: Path | str | None = None,
) -> str:
    filename_suffix, decompression_mode = _encoding_config()

    resolved_data_path = (
        os.path.expanduser(str(data_path)) if data_path is not None else os.path.expanduser(app_context.data_path or "")
    )
    prefix = password_hashed[0:5]
    target_hash = password_hashed.upper()
    target_suffix = target_hash[5:]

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
            prepend_prefix=False,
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
        if line_parts[0].upper() == target_suffix:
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
    typer.echo(as_string)
    return as_string

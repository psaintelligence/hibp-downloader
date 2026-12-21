import importlib
import os
import sys
from typing import Annotated

import typer

from .. import HELP_EPILOG_FOOTER, LOGGER_NAME, __title__, __version__, _env_truthy, app_context
from ..exceptions import HibpDownloaderException
from ..lib.logger import logger_get, logger_setlevel

logger = logger_get(name=LOGGER_NAME)

_COMMAND_MODULES: dict[str, str] = {
    "download": "hibp_downloader.commands.hibp_download",
    "generate": "hibp_downloader.commands.hibp_generate",
    "query": "hibp_downloader.commands.hibp_query",
    "validate": "hibp_downloader.commands.hibp_validate",
}
_GLOBAL_OPTIONS_WITH_VALUE = frozenset({"--data-path", "--metadata-path"})
_loaded_commands: set[str] = set()

_metadata_path_option = typer.Option(
    help="Path where metadata is saved; by default both data and metadata are saved in the same --data-path",
    envvar="HIBPDL_METADATA_PATH",
    show_envvar=False,
    hidden=True,
)

app = typer.Typer(
    add_completion=app_context.add_completion,
    no_args_is_help=app_context.no_args_is_help,
    rich_markup_mode="rich",
    epilog=(
        "Supported environment variables: [bold]HIBPDL_DATA_PATH[/bold], [bold]HIBPDL_METADATA_PATH[/bold], "
        "[bold]HIBPDL_DEBUG[/bold], [bold]HIBPDL_QUIET[/bold], [bold]HIBPDL_PASSWORD[/bold], "
        "[bold]HIBPDL_HASH_TYPE[/bold], [bold]HIBPDL_API_URL[/bold], [bold]HIBPDL_HTTP_PROXY[/bold], "
        "[bold]HIBPDL_HTTP_CERTIFICATES[/bold]."
        "\n\n---\n"
        f"{HELP_EPILOG_FOOTER}"
    ),
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"{__title__} v{__version__}")
        raise typer.Exit()


def _detect_subcommand(argv: list[str]) -> str | None:
    idx = 0
    while idx < len(argv):
        token = argv[idx]
        if token == "--":
            return None
        if token == "--help":
            return None
        if token in _GLOBAL_OPTIONS_WITH_VALUE:
            idx += 2
            continue
        if token.startswith(("--data-path=", "--metadata-path=")) or token in ("--debug", "--quiet", "--version", "-V"):
            idx += 1
            continue
        if token.startswith("-"):
            idx += 1
            continue
        return token if token in _COMMAND_MODULES else None
    return None


def _is_early_version_invocation(argv: list[str]) -> bool:
    for token in argv:
        if token == "--":
            return False
        if token in ("--version", "-V"):
            return True
        if token in _COMMAND_MODULES:
            return False
    return False


def _configure_initial_logging(argv: list[str]) -> bool:
    debug_enabled = "--debug" in argv or _env_truthy("HIBPDL_DEBUG")
    quiet_enabled = "--quiet" in argv or _env_truthy("HIBPDL_QUIET")
    if quiet_enabled:
        level = "fatal"
        effective_debug = False
    elif debug_enabled:
        level = "debug"
        effective_debug = True
    else:
        level = "info"
        effective_debug = False
    logger_setlevel(LOGGER_NAME, level)
    app_context.debug = effective_debug
    return effective_debug


def invoke_app() -> None:
    argv = sys.argv[1:]
    try:
        effective_debug = _configure_initial_logging(argv)
        _metadata_path_option.hidden = not effective_debug
        if not _is_early_version_invocation(argv):
            load_commands(selected_command=_detect_subcommand(argv))
        app()
    except HibpDownloaderException:
        sys.exit(1)


@app.callback()
def main(
    ctx: typer.Context,
    data_path: Annotated[
        str,
        typer.Option(
            help="Path where a local-copy of the per-prefix HIBP pwned password data fragments are saved.",
            envvar="HIBPDL_DATA_PATH",
            show_envvar=False,
        ),
    ] = "",
    metadata_path: Annotated[str, _metadata_path_option] = "",
    debug: Annotated[
        bool,
        typer.Option("--debug", help="Set logging to debug-level messages", envvar="HIBPDL_DEBUG", show_envvar=False),
    ] = False,
    quiet: Annotated[
        bool,
        typer.Option(
            "--quiet",
            help="Set logging to fatal-level messages; overrides --debug option",
            envvar="HIBPDL_QUIET",
            show_envvar=False,
        ),
    ] = False,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            help="Show application version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """
    [bold]hibp-downloader[/bold] - Efficiently download new pwned password hashes from api.pwnedpasswords.com fast.
    """

    # return early if --help is all we need
    if "--help" in sys.argv:
        return

    if not data_path:
        raise typer.BadParameter("Missing option '--data-path'", param_hint="--data-path")

    # Apply effective log level dynamically (quiet overrides debug)
    if quiet:
        app_context.debug = False
        logger_setlevel(LOGGER_NAME, "fatal")
    elif debug:
        app_context.debug = True
        logger_setlevel(LOGGER_NAME, "debug")
    else:
        app_context.debug = False
        logger_setlevel(LOGGER_NAME, "info")

    expanded_data_path = os.path.expanduser(data_path)
    expanded_metadata_path = os.path.expanduser(metadata_path) if metadata_path else expanded_data_path

    # command context
    app_context.command = ctx.invoked_subcommand
    app_context.data_path = expanded_data_path
    app_context.metadata_path = expanded_metadata_path
    ctx.obj = app_context

    # start
    logger.info(f"{__title__}: v{__version__}")


def load_commands(selected_command: str | None = None) -> None:
    targets = [selected_command] if selected_command in _COMMAND_MODULES else list(_COMMAND_MODULES)
    for name in targets:
        if name in _loaded_commands:
            continue
        module = importlib.import_module(_COMMAND_MODULES[name])
        app.add_typer(module.command, name=module.command_name, rich_help_panel=module.command_section)
        _loaded_commands.add(name)

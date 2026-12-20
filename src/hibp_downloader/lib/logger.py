#
# Copyright (c) 2022-2023 Threat Patrols Pty Ltd (https://www.threatpatrols.com)
# Copyright (c) 2023-2026 PSA Intelligence Pte Ltd (https://www.psaintelligence.com)
#
# Licensed under the BSD 3-Clause License; see LICENSE for details.
#

import copy
import logging
import os
from collections.abc import Callable
from typing import Any

LOGGING_FORMAT = "%(asctime)s | %(levelname)s | __name__ | %(message)s"
LOGGING_TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S%z"


def _should_colorize(stream: Any) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return bool(hasattr(stream, "isatty") and stream.isatty())


class LoggerNone:
    def __getattr__(self, _: Any) -> Callable[..., Any]:
        def empty(*_: Any) -> None:
            pass

        return empty


def logger_get(name: str | None, loglevel: str = "warning", logfile: str | None = None) -> logging.Logger | LoggerNone:
    if name is None:
        return LoggerNone()

    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logging_level = __logger_level_int(loglevel)
    logger.setLevel(logging_level)

    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging_level)
    console_formatter = LoggingFormatterWrapper(
        fmt=LOGGING_FORMAT,
        datefmt=LOGGING_TIMESTAMP_FORMAT,
        name=name,
        colorize_levelname=_should_colorize(console_handler.stream),
    )
    console_handler.setFormatter(console_formatter)

    logger.addHandler(console_handler)

    try:
        if logfile:
            file_handler = logging.FileHandler(filename=logfile)
            file_handler.setLevel(logging_level)
            file_formatter = LoggingFormatterWrapper(
                fmt=LOGGING_FORMAT,
                datefmt=LOGGING_TIMESTAMP_FORMAT,
                name=name,
                colorize_levelname=False,
            )
            file_handler.setFormatter(file_formatter)
            logger.addHandler(file_handler)
    except (FileNotFoundError, PermissionError) as e:
        raise PermissionError(f"Unable to write to logfile at: {logfile}") from e

    return logger


def logger_setlevel(name: str, loglevel: str) -> logging.Logger | LoggerNone:
    logger = logger_get(name)
    logging_level = __logger_level_int(loglevel)

    if isinstance(logger, logging.Logger):
        logger.setLevel(logging_level)
        for handler in logger.handlers:
            handler.setLevel(logging_level)

    return logger


def __logger_level_int(loglevel: str) -> int:
    logging_level = logging.getLevelName(loglevel.upper())
    try:
        return int(logging_level)
    except ValueError as e:
        raise ValueError(f"Unknown loglevel requested: {loglevel}") from e


class LoggingFormatterWrapper(logging.Formatter):
    colorize_levelname: bool = False

    def __init__(self, **kwargs: Any) -> None:
        if "name" in kwargs:
            fmt = kwargs.get("fmt", LOGGING_FORMAT)
            kwargs["fmt"] = str(fmt).replace("__name__", str(kwargs.pop("name")))
        if "colorize_levelname" in kwargs:
            self.colorize_levelname = bool(kwargs.pop("colorize_levelname"))
        super().__init__(**kwargs)

    def format(self, record: logging.LogRecord) -> str:
        if self.colorize_levelname:
            return self.colorized_levelname_format(record)
        return super().format(record)

    def colorized_levelname_format(self, record: logging.LogRecord) -> str:
        levelname = record.levelname.upper()

        if levelname == "CRITICAL":
            color_code = "\x1b[1;41m"  # white-on-red
        elif levelname == "ERROR":
            color_code = "\x1b[1;31m"  # red
        elif levelname in ("WARNING", "WARN"):
            color_code = "\x1b[1;33m"  # yellow
        elif levelname == "INFO":
            color_code = "\x1b[1;36m"  # cyan
        elif levelname == "DEBUG":
            color_code = "\x1b[1;37m"  # white
        else:
            color_code = None

        if color_code:
            record_copy = copy.copy(record)
            record_copy.levelname = f"{color_code}{record.levelname}\x1b[0m"
            return super().format(record_copy)

        return super().format(record)

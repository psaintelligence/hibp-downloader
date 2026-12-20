import contextlib
import gzip
import json
import os
import re
import uuid
import zlib
from datetime import datetime
from pathlib import Path
from typing import Any

import aiofiles
import aiofiles.os

from hibp_downloader import LOGGER_NAME
from hibp_downloader.exceptions import HibpDownloaderException
from hibp_downloader.lib.logger import logger_get
from hibp_downloader.models import PrefixMetadata

logger = logger_get(name=LOGGER_NAME)

_HIBP_LINE_RE = re.compile(r"^[0-9A-Fa-f]+:[0-9]+$")


def generate_filepath(
    base_path: Path | str,
    hash_type: str,
    prefix: str,
    filename_suffix: str,
) -> Path:
    return Path(
        os.path.join(
            os.path.expanduser(str(base_path)),
            hash_type.lower(),
            prefix[0:2].lower(),
            prefix[2:4].lower(),
            f"{prefix}.{filename_suffix}".lower(),
        )
    )


async def append_stringfile(filepath: Path | str, content: str) -> None:
    expanded = Path(os.path.expanduser(str(filepath)))
    try:
        if not await aiofiles.os.path.isfile(expanded):
            return await save_bytesfile(filepath=expanded, content=content.encode("utf8"))
        async with aiofiles.open(expanded, mode="a", encoding="utf8") as f:
            await f.write(content)
    except OSError as e:
        logger.error(f"Failed to append string to file {filepath}: {e}")
        raise HibpDownloaderException(f"Failed to append string file: {e}") from e


async def save_bytesfile(filepath: Path | str, content: bytes, timestamp: datetime | None = None) -> None:
    full_path = os.path.realpath(os.path.expanduser(str(filepath)))
    parent_dir = os.path.dirname(full_path)
    tmp_path = os.path.join(parent_dir, f".{os.path.basename(full_path)}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        await aiofiles.os.makedirs(parent_dir, exist_ok=True)
        async with aiofiles.open(tmp_path, mode="wb") as f:
            await f.write(content)
        if timestamp:
            os.utime(tmp_path, times=(timestamp.timestamp(), timestamp.timestamp()))
        os.replace(tmp_path, full_path)
    except OSError as e:
        with contextlib.suppress(OSError):
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        logger.error(f"Failed to save bytes to file {filepath}: {e}")
        raise HibpDownloaderException(f"Failed to save bytes file: {e}") from e
    except BaseException:
        with contextlib.suppress(OSError):
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        raise


async def save_datafile(
    data_path: Path | str,
    hash_type: str,
    prefix: str,
    filename_suffix: str,
    content: bytes,
    timestamp: str | datetime | None = None,
) -> None:
    if isinstance(timestamp, str):
        timestamp = datetime.fromisoformat(timestamp)

    await save_bytesfile(
        filepath=generate_filepath(data_path, hash_type, prefix, filename_suffix),
        content=content,
        timestamp=timestamp,
    )


async def save_metadatafile(
    metadata_path: Path | str, hash_type: str, prefix: str, metadata: PrefixMetadata
) -> PrefixMetadata:
    def json_serial(data: Any) -> str:
        if isinstance(data, datetime):
            return data.isoformat()
        raise HibpDownloaderException(f"Type {type(data)!r} not serializable")

    await save_bytesfile(
        filepath=generate_filepath(metadata_path, hash_type, prefix, filename_suffix="meta"),
        content=json.dumps(metadata.as_dict(), default=json_serial, separators=(",", ":")).encode("utf8"),
    )

    return metadata


async def load_bytesfile(filepath: Path | str) -> bytes:
    expanded = Path(os.path.expanduser(str(filepath)))
    if not await aiofiles.os.path.isfile(expanded):
        raise HibpDownloaderException(f"File not found {expanded}")
    try:
        async with aiofiles.open(expanded, mode="rb") as f:
            return await f.read()
    except OSError as e:
        logger.error(f"Failed to read bytes from file {expanded}: {e}")
        raise HibpDownloaderException(f"Failed to read bytes file: {e}") from e


async def load_datafile(
    data_path: Path | str,
    hash_type: str,
    prefix: str,
    datafile_suffix: str,
    decompression_type: str | None = None,
    prepend_prefix: bool = False,
) -> tuple[str, Path]:
    data_filepath = generate_filepath(data_path, hash_type, prefix, datafile_suffix)
    data: bytes = await load_bytesfile(filepath=data_filepath)

    if decompression_type is None:
        pass
    elif decompression_type in ("gz", "gzip"):
        try:
            data = gzip.decompress(data)
        except (gzip.BadGzipFile, zlib.error, EOFError, OSError) as e:
            raise HibpDownloaderException(f"Failed to decompress datafile {data_filepath}: {e}") from e
    else:
        raise HibpDownloaderException(f"Unsupported decompression_type {decompression_type}")

    try:
        decoded = data.decode("utf8")
    except UnicodeDecodeError as e:
        raise HibpDownloaderException(f"Failed to decode datafile {data_filepath}: {e}") from e

    if prepend_prefix is False:
        return decoded, data_filepath

    prefix_upper = prefix.upper()
    data_lines = [f"{prefix_upper}{line.upper()}" for line in decoded.replace("\r", "").split("\n") if line]
    return "\n".join(data_lines), data_filepath


async def load_metadata(
    metadata_path: Path | str,
    data_path: Path | str,
    hash_type: str,
    prefix: str,
    datafile_suffix: str = "gz",
) -> PrefixMetadata:
    metadata_filepath = generate_filepath(metadata_path, hash_type, prefix, filename_suffix="meta")

    content = None
    try:
        if await aiofiles.os.path.isfile(metadata_filepath):
            async with aiofiles.open(metadata_filepath, encoding="utf8") as f:
                content = await f.read()
    except OSError as e:
        logger.error(f"Failed to read metadata file {metadata_filepath}: {e}")
        raise HibpDownloaderException(f"Failed to read metadata file: {e}") from e

    if not content:
        logger.debug(
            f"No existing metadata file {str(metadata_filepath)!r} using an empty entry",
        )
        return PrefixMetadata(prefix=prefix)

    try:
        parsed = json.loads(content)
        if not isinstance(parsed, dict):
            raise TypeError(f"Expected JSON object in metadata file, got {type(parsed).__name__}")
        prefix_metadata = PrefixMetadata(**parsed)
    except (ValueError, TypeError):
        logger.warning(
            f"Unable to parse metadata file {metadata_filepath!r} using an empty entry",
        )
        return PrefixMetadata(prefix=prefix)

    if isinstance(prefix_metadata.server_timestamp, str):
        prefix_metadata.server_timestamp = datetime.fromisoformat(prefix_metadata.server_timestamp)
    if isinstance(prefix_metadata.last_modified, str):
        prefix_metadata.last_modified = datetime.fromisoformat(prefix_metadata.last_modified)

    # If the data file is missing despite metadata existing, force a re-download
    # by returning empty metadata (clears etag and server_timestamp so we don't skip)
    data_file = generate_filepath(data_path, hash_type, prefix, datafile_suffix)
    if not data_file.is_file():
        logger.debug(
            f"Data file {str(data_file)!r} missing despite metadata existing for {prefix!r}, forcing re-download"
        )
        return PrefixMetadata(prefix=prefix)

    if not prefix_metadata.bytes or prefix_metadata.bytes < 1:
        prefix_metadata.bytes = data_file.stat().st_size

    return prefix_metadata


def encoding_type_file_suffix(encoding_type: str | None) -> str:
    if encoding_type is None or encoding_type.lower() == "identity":
        return "txt"
    elif encoding_type.lower() in ("gzip", "gz"):
        return "gz"  # extension makes shell command completion for zcat, zgrep and others work nicely

    # the encoding type becomes a naive 1:1 mapping at this point
    return encoding_type.lower()


def is_valid_gzip(data: bytes) -> bool:
    """Verify that the content is a valid gzip archive containing HIBP range data.

    Fully acknowledging github.com/matrix for the original implementation in branch fix-issue-10.
    - https://github.com/matrix/hibp-downloader/tree/issue_10
    - https://github.com/threatpatrols/hibp-downloader/pull/14/changes/8516fb21e48a312dcdb9cfdbf429e5c2594885c5
    """
    if not data or len(data) < 2:
        return False
    if not data.startswith(b"\x1f\x8b"):
        return False
    try:
        decompressed = gzip.decompress(data)
    except (gzip.BadGzipFile, zlib.error, EOFError, OSError):
        return False
    return is_valid_identity(decompressed)


def is_valid_identity(data: bytes) -> bool:
    """Verify that the content is non-empty valid plain-text HIBP HEXSUFFIX:COUNT range data."""
    if not data:
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return False
    return all(_HIBP_LINE_RE.match(line) is not None for line in lines)


def verify_binary_encoding(data: bytes, encoding_type: str | None) -> bool:
    """Verify that the binary blob matches the expected ENCODING_TYPE and HIBP range format."""
    if not data:
        return False
    encoding_lower = (encoding_type or "identity").lower()
    if encoding_lower in ("gzip", "gz"):
        return is_valid_gzip(data)
    if encoding_lower == "identity":
        return is_valid_identity(data)
    return False

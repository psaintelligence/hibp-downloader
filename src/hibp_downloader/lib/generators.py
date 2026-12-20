from collections.abc import Generator, Iterable
from itertools import islice
from typing import TypeVar

T = TypeVar("T")

HEX_DIGITS = frozenset("0123456789abcdef")


def normalize_hash_prefix(value: str, length: int = 5) -> str:
    """Strip optional 0x prefix, slice to `length` hex chars, and validate."""
    cleaned = value.strip()
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    prefix = cleaned[:length].lower()
    if len(prefix) != length or any(ch not in HEX_DIGITS for ch in prefix):
        raise ValueError(f"Invalid hex prefix {value!r}; expected at least {length} hexadecimal characters")
    return prefix


def validate_hash_range(first_hash: str, last_hash: str, length: int = 5) -> tuple[str, str]:
    """Normalize and validate an inclusive hex prefix range."""
    first = normalize_hash_prefix(first_hash, length=length)
    last = normalize_hash_prefix(last_hash, length=length)
    if int(first, 16) > int(last, 16):
        raise ValueError(f"first_hash ({first!r}) must be less than or equal to last_hash ({last!r})")
    return first, last


def hex_sequence(
    hex_first: str = "00000", hex_last: str = "fffff", _string_length: int = 5
) -> Generator[str, None, None]:
    if hex_first.lower().startswith("0x"):
        hex_first = hex_first[2:]

    if hex_last.lower().startswith("0x"):
        hex_last = hex_last[2:]

    hex_first = hex_first.lower()
    hex_last = hex_last.lower()

    value = int(hex_first, 16)
    last_value = int(hex_last, 16)
    while value <= last_value:
        yield f"{value:0{_string_length}x}"
        value += 1


def iterable_chunker(iterable: Iterable[T], size: int = 10) -> Generator[tuple[T, ...], None, None]:
    if size < 1:
        raise ValueError(f"Chunk size must be >= 1, got {size}")
    it = iter(iterable)
    while True:
        chunk = tuple(islice(it, size))
        if not chunk:
            return
        yield chunk

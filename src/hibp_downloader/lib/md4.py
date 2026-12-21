#
# Copyright (c) 2023-2026 PSA Intelligence Pte Ltd (https://www.psaintelligence.com)
#
# Licensed under the BSD 3-Clause License; see LICENSE for details.
#
"""Clean-room pure-Python implementation of RFC 1320 MD4.

Used strictly as a compatibility fallback for legacy NTLM password-hash lookups
when OpenSSL/FIPS builds disable ``hashlib.new("md4")``.
"""

from __future__ import annotations

import struct

_MASK = 0xFFFFFFFF
_R1_SHIFTS = (3, 7, 11, 19)
_R2_SHIFTS = (3, 5, 9, 13)
_R3_SHIFTS = (3, 9, 11, 15)
_R2_CONST = 0x5A827999
_R3_CONST = 0x6ED9EBA1
_R2_ORDER = (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15)
_R3_ORDER = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)


def _rotl32(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (32 - shift))) & _MASK


def _f(x: int, y: int, z: int) -> int:
    return (x & y) | (~x & z)


def _g(x: int, y: int, z: int) -> int:
    return (x & y) | (x & z) | (y & z)


def _h(x: int, y: int, z: int) -> int:
    return x ^ y ^ z


class MD4:
    """Pure-Python RFC 1320 MD4 digest implementation."""

    def __init__(self, msg: bytes | None = None) -> None:
        data = b"" if msg is None else msg
        bit_length = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
        padded = data + b"\x80" + (b"\x00" * (-(len(data) + 9) % 64)) + struct.pack("<Q", bit_length)

        state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
        for offset in range(0, len(padded), 64):
            words = struct.unpack_from("<16I", padded, offset)
            regs = state.copy()

            for step in range(16):
                a, b, c, d = (-step) % 4, (1 - step) % 4, (2 - step) % 4, (3 - step) % 4
                total = (regs[a] + _f(regs[b], regs[c], regs[d]) + words[step]) & _MASK
                regs[a] = _rotl32(total, _R1_SHIFTS[step % 4])

            for step in range(16):
                a, b, c, d = (-step) % 4, (1 - step) % 4, (2 - step) % 4, (3 - step) % 4
                total = (regs[a] + _g(regs[b], regs[c], regs[d]) + words[_R2_ORDER[step]] + _R2_CONST) & _MASK
                regs[a] = _rotl32(total, _R2_SHIFTS[step % 4])

            for step in range(16):
                a, b, c, d = (-step) % 4, (1 - step) % 4, (2 - step) % 4, (3 - step) % 4
                total = (regs[a] + _h(regs[b], regs[c], regs[d]) + words[_R3_ORDER[step]] + _R3_CONST) & _MASK
                regs[a] = _rotl32(total, _R3_SHIFTS[step % 4])

            state = [(s + r) & _MASK for s, r in zip(state, regs, strict=True)]

        self._state = tuple(state)

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(<digest={self.hexdigest()}>)"

    def __str__(self) -> str:
        return self.hexdigest()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MD4):
            return NotImplemented
        return self._state == other._state

    def digest(self) -> bytes:
        return struct.pack("<4I", *self._state)

    def bytes(self) -> bytes:
        return self.digest()

    def hexdigest(self) -> str:
        return self.digest().hex()

    def hexbytes(self) -> bytes:
        return self.hexdigest().encode("ascii")

"""Monero address checksum, so random bytes in a binary are not reported as a wallet.

An address is base58 text (blocks of 11 characters for 8 bytes) ending in the first four
bytes of the Keccak-256 hash of the rest. This is the original Keccak, whose padding differs
from the SHA3-256 in ``hashlib``.
"""

from __future__ import annotations

_ALPHABET = {c: i for i, c in enumerate(
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")}
_BLOCK_BYTES = {2: 1, 3: 2, 5: 3, 6: 4, 7: 5, 9: 6, 10: 7, 11: 8}
_MASK = (1 << 64) - 1
_ROTATIONS = (1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61,
              20, 44)
_LANES = (10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1)
#: public network prefixes: standard, integrated, subaddress
_PREFIXES = {18, 19, 42}


def _round_constants() -> list[int]:
    constants, lfsr = [], 1
    for _ in range(24):
        value = 0
        for j in range(7):
            if lfsr & 1:
                value |= 1 << ((1 << j) - 1)
            lfsr = (lfsr << 1) ^ (0x171 if lfsr & 0x80 else 0)
        constants.append(value)
    return constants


_ROUNDS = _round_constants()


def _permute(a: list[int]) -> None:
    for constant in _ROUNDS:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        for x in range(5):
            right = c[(x + 1) % 5]
            d = c[(x + 4) % 5] ^ ((right << 1 | right >> 63) & _MASK)
            for y in range(0, 25, 5):
                a[x + y] ^= d
        last = a[1]
        for lane, rotation in zip(_LANES, _ROTATIONS, strict=True):
            a[lane], last = (last << rotation | last >> (64 - rotation)) & _MASK, a[lane]
        for y in range(0, 25, 5):
            row = a[y:y + 5]
            for x in range(5):
                a[x + y] = row[x] ^ (~row[(x + 1) % 5] & _MASK & row[(x + 2) % 5])
        a[0] ^= constant


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data) + b"\x01"
    padded += bytes(-len(padded) % rate)
    padded[-1] |= 0x80
    state = [0] * 25
    for start in range(0, len(padded), rate):
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(padded[start + 8 * i:start + 8 * i + 8], "little")
        _permute(state)
    return b"".join(lane.to_bytes(8, "little") for lane in state[:4])


def _decode(address: str) -> bytes | None:
    out = b""
    for start in range(0, len(address), 11):
        block = address[start:start + 11]
        size = _BLOCK_BYTES.get(len(block))
        value = 0
        for char in block:
            if char not in _ALPHABET:
                return None
            value = value * 58 + _ALPHABET[char]
        if size is None or value >> (8 * size):
            return None
        out += value.to_bytes(size, "big")
    return out


def is_address(address: str) -> bool:
    """True for a mainnet Monero address whose checksum is right."""
    raw = _decode(address)
    return (raw is not None and len(raw) in {69, 77} and raw[0] in _PREFIXES
            and keccak256(raw[:-4])[:4] == raw[-4:])

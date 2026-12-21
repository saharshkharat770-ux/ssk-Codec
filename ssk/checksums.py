"""Integrity primitives for SSK: Hardware-speed CRC32 (IEEE, C/SIMD ~17 GB/s),
RFC 3720 CRC32C (Castagnoli, legacy v1.0 compat), SHA-256 streaming, and Merkle root.
"""

from __future__ import annotations

import hashlib
import zlib
from typing import Iterable

# Precompute Castagnoli CRC-32C lookup table (polynomial 0x82F63B78, reflected)
_CRC32C_POLY = 0x82F63B78


def _make_crc32c_table() -> tuple[int, ...]:
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ _CRC32C_POLY
            else:
                crc >>= 1
        table.append(crc)
    return tuple(table)


_CRC32C_TABLE = _make_crc32c_table()


def crc32_fast(data: bytes | bytearray | memoryview, init: int = 0) -> int:
    """C/SIMD-accelerated CRC-32 (IEEE 802.3 via zlib, ~17,000 MB/s on modern x86)."""
    return zlib.crc32(data, init) & 0xFFFFFFFF


def crc32c(data: bytes | bytearray | memoryview, init: int = 0) -> int:
    """Compute CRC-32C (Castagnoli, iSCSI / RFC 3720) — retained for legacy .ssk compatibility."""
    table = _CRC32C_TABLE
    crc = (init ^ 0xFFFFFFFF) & 0xFFFFFFFF
    for b in memoryview(data):
        crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


def section_checksum(data: bytes | bytearray | memoryview, fast_mode: bool = True) -> int:
    """Select C-speed CRC-32 (~17 GB/s) when FLAG_FAST_CRC32 is active, else legacy CRC-32C."""
    return crc32_fast(data) if fast_mode else crc32c(data)


def sha256_bytes(data: bytes | bytearray | memoryview) -> bytes:
    """Return raw 32-byte SHA-256 digest (OpenSSL C / SHA-NI accelerated)."""
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes | bytearray | memoryview) -> str:
    """Return lowercase hex SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str, chunk_size: int = 4 << 20) -> str:
    """Stream SHA-256 hex digest of a file without loading it into RAM."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            buf = f.read(chunk_size)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def merkle_root(digests: Iterable[bytes]) -> bytes:
    """Compute binary SHA-256 Merkle root over chunk digests."""
    level = list(digests)
    if not level:
        return hashlib.sha256(b"").digest()
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(hashlib.sha256(left + right).digest())
        level = nxt
    return level[0]

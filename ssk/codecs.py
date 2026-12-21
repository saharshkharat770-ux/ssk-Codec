"""SSK Codec Portfolio — Unified lossless compression/decompression interface.

Wraps Python 3.14 native Zstd (with parameter tuning & dictionary training), LZMA2
(preset & custom filter tuning), BZip2 (BWT+MTF+Huffman), Deflate/zlib, optional
Brotli-11 (via Node.js built-in zlib when present), Raw passthrough, and SSK's custom
integer Range Coders & Context Mixer (ssk_rc_o0, ssk_rc_o1, ssk_cm2).
"""

from __future__ import annotations

import bz2
import compression.zstd as zstd
import lzma
import shutil
import subprocess
import zlib
from typing import Any

from .rangecoder import (
    decode_cm2,
    decode_rc_o0,
    decode_rc_o1,
    encode_cm2,
    encode_rc_o0,
    encode_rc_o1,
)

_NODE_PATH = shutil.which("node")
_BROTLI_AVAILABLE: bool | None = None


def brotli_available() -> bool:
    global _BROTLI_AVAILABLE
    if _BROTLI_AVAILABLE is None:
        if not _NODE_PATH:
            _BROTLI_AVAILABLE = False
        else:
            try:
                res = subprocess.run(
                    [_NODE_PATH, "-e", "const z=require('node:zlib'); process.stdout.write(String(typeof z.brotliCompressSync))"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                _BROTLI_AVAILABLE = res.returncode == 0 and res.stdout.strip() == "function"
            except Exception:
                _BROTLI_AVAILABLE = False
    return bool(_BROTLI_AVAILABLE)


def _brotli_compress(data: bytes, quality: int = 11) -> bytes:
    assert _NODE_PATH is not None
    script = (
        f"const z=require('node:zlib');"
        f"const chunks=[];"
        f"process.stdin.on('data',c=>chunks.push(c));"
        f"process.stdin.on('end',()=>{{const o=z.brotliCompressSync(Buffer.concat(chunks),"
        f"{{params:{{[z.constants.BROTLI_PARAM_QUALITY]:{int(quality)},[z.constants.BROTLI_PARAM_LGWIN]:22}}}});process.stdout.write(o);}});"
    )
    res = subprocess.run([_NODE_PATH, "-e", script], input=data, capture_output=True, timeout=60, check=True)
    return res.stdout


def _brotli_decompress(data: bytes) -> bytes:
    assert _NODE_PATH is not None
    script = (
        "const z=require('node:zlib');"
        "const chunks=[];"
        "process.stdin.on('data',c=>chunks.push(c));"
        "process.stdin.on('end',()=>process.stdout.write(z.brotliDecompressSync(Buffer.concat(chunks))));"
    )
    res = subprocess.run([_NODE_PATH, "-e", script], input=data, capture_output=True, timeout=60, check=True)
    return res.stdout


def train_zstd_dictionary(samples: list[bytes], dict_size: int = 16384) -> bytes:
    """Train a shared Zstd dictionary across multi-chunk samples if mathematically viable."""
    valid = [s for s in samples if len(s) >= 128]
    if len(valid) < 4:
        return b""
    total = sum(len(s) for s in valid)
    if total < dict_size * 2:
        dict_size = max(1024, total // 8)
    try:
        zd = zstd.train_dict(valid, dict_size=dict_size)
        return zd.dict_content
    except Exception:
        return b""


def _zstd_mt_workers(data_len: int) -> int:
    if data_len < 512 * 1024:
        return 0
    import os
    return max(1, min(8, (os.cpu_count() or 2) // 2))


def compress_payload(data: bytes, codec: str, shared_dict: bytes = b"") -> bytes:
    """Compress raw (or pre-transformed) bytes with the specified lossless codec."""
    if codec == "raw":
        return data
    if codec == "deflate6":
        return zlib.compress(data, level=6)
    if codec in ("deflate", "deflate9"):
        return zlib.compress(data, level=9)
    if codec == "bzip2":
        return bz2.compress(data, compresslevel=9)
    if codec == "lzma6":
        return lzma.compress(data, format=lzma.FORMAT_XZ, preset=6)
    if codec == "lzma9e":
        return lzma.compress(data, format=lzma.FORMAT_XZ, preset=9 | lzma.PRESET_EXTREME)
    if codec == "lzma_delta":
        return lzma.compress(
            data,
            format=lzma.FORMAT_XZ,
            filters=[
                {"id": lzma.FILTER_DELTA, "dist": 4},
                {"id": lzma.FILTER_LZMA2, "preset": 7 | lzma.PRESET_EXTREME},
            ],
        )
    if codec == "lzma_lc4":
        return lzma.compress(
            data,
            format=lzma.FORMAT_XZ,
            filters=[
                {"id": lzma.FILTER_LZMA2, "preset": 6, "lc": 4, "lp": 0, "pb": 0},
            ],
        )
    if codec == "zstd6":
        nw = _zstd_mt_workers(len(data))
        if nw > 1:
            return zstd.compress(data, options={
                zstd.CompressionParameter.compression_level: 6,
                zstd.CompressionParameter.nb_workers: nw,
            })
        return zstd.compress(data, level=6)
    if codec == "zstd12":
        nw = _zstd_mt_workers(len(data))
        if nw > 1:
            return zstd.compress(data, options={
                zstd.CompressionParameter.compression_level: 12,
                zstd.CompressionParameter.nb_workers: nw,
            })
        return zstd.compress(data, level=12)
    if codec == "zstd19":
        nw = _zstd_mt_workers(len(data))
        if nw > 1:
            return zstd.compress(data, options={
                zstd.CompressionParameter.compression_level: 19,
                zstd.CompressionParameter.nb_workers: nw,
            })
        return zstd.compress(data, level=19)
    if codec == "zstd22":
        nw = _zstd_mt_workers(len(data))
        opts: dict[Any, Any] = {
            zstd.CompressionParameter.compression_level: 22,
            zstd.CompressionParameter.window_log: 24,
            zstd.CompressionParameter.strategy: zstd.Strategy.btultra2,
        }
        if nw > 1:
            opts[zstd.CompressionParameter.nb_workers] = nw
        return zstd.compress(data, options=opts)
    if codec == "zstd_dict":
        if not shared_dict:
            return zstd.compress(data, level=19)
        zd = zstd.ZstdDict(shared_dict, is_raw=True)
        return zstd.compress(data, level=19, zstd_dict=zd)
    if codec == "brotli":
        if not brotli_available():
            raise RuntimeError("Brotli codec unavailable (Node.js runtime missing).")
        return _brotli_compress(data, quality=11)
    if codec == "ssk_rc_o0":
        return encode_rc_o0(data)
    if codec == "ssk_rc_o1":
        return encode_rc_o1(data)
    if codec == "ssk_cm2":
        return encode_cm2(data)
    raise ValueError(f"Unsupported codec: {codec}")


def decompress_payload(payload: bytes, codec: str, shared_dict: bytes = b"") -> bytes:
    """Decompress payload using the specified lossless codec."""
    if codec == "raw":
        return payload
    if codec in ("deflate", "deflate6", "deflate9"):
        return zlib.decompress(payload)
    if codec == "bzip2":
        return bz2.decompress(payload)
    if codec in ("lzma6", "lzma9e", "lzma_delta", "lzma_lc4"):
        return lzma.decompress(payload)
    if codec in ("zstd", "zstd6", "zstd12", "zstd19", "zstd22"):
        return zstd.decompress(payload)
    if codec == "zstd_dict":
        if not shared_dict:
            return zstd.decompress(payload)
        zd = zstd.ZstdDict(shared_dict, is_raw=True)
        return zstd.decompress(payload, zstd_dict=zd)
    if codec == "brotli":
        return _brotli_decompress(payload)
    if codec == "ssk_rc_o0":
        return decode_rc_o0(payload)
    if codec == "ssk_rc_o1":
        return decode_rc_o1(payload)
    if codec == "ssk_cm2":
        return decode_cm2(payload)
    raise ValueError(f"Unsupported codec: {codec}")


def codec_capabilities() -> list[dict[str, Any]]:
    """Honest runtime capability report of every codec in this environment."""
    return [
        {"id": "zstd", "name": f"Zstandard (libzstd {zstd.zstd_version})", "type": "LZ77 + FSE/Huffman", "available": True, "notes": "Native Python 3.14 compression.zstd (levels 6..22 + btultra2 + train_dict)"},
        {"id": "lzma", "name": "LZMA2 / XZ (liblzma)", "type": "Range-Coded LZ", "available": True, "notes": "Presets 6, 9 Extreme, Delta+LZMA2, tuned lc=4"},
        {"id": "bzip2", "name": "BZip2", "type": "BWT + MTF + Huffman", "available": True, "notes": "Block-sorting level 9"},
        {"id": "deflate", "name": "Deflate / zlib", "type": "LZ77 + Huffman", "available": True, "notes": "Levels 6 and 9 baseline comparison"},
        {"id": "brotli", "name": "Brotli-11 (Node.js zlib)", "type": "LZ77 + Context Huffman + Static Dict", "available": brotli_available(), "notes": "Quality 11 via Node.js v24 built-in zlib" if brotli_available() else "Unavailable"},
        {"id": "ssk_rc_o0", "name": "SSK-RC-O0 (Custom)", "type": "32-bit Integer Adaptive Range Coder", "available": True, "notes": "Pure integer arithmetic; chunks <= 64 KB"},
        {"id": "ssk_rc_o1", "name": "SSK-RC-O1 (Custom)", "type": "Order-1 Markov Range Coder", "available": True, "notes": "Context-conditioned; chunks <= 64 KB"},
        {"id": "ssk_cm2", "name": "SSK-CM2 (Custom)", "type": "Adaptive Context-Mixing Range Coder", "available": True, "notes": "O0+O1+Sparse-O2 online weight mixer; chunks <= 32 KB"},
    ]

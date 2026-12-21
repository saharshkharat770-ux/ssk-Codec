"""SSK-Entropy: Information-theoretic source analyzer & compressibility estimator.

Computes exact Shannon H0, conditional Markov H1, lag autocorrelation spectrum,
duplicate-block ratio, per-chunk entropy profile, and structural hints.
"""

from __future__ import annotations

import hashlib
import math
from typing import Any

import numpy as np


def shannon_h0(data: bytes | bytearray | memoryview) -> float:
    """Exact 0-order Shannon entropy H0 in bits per byte (0.0 .. 8.0)."""
    n = len(data)
    if n == 0:
        return 0.0
    arr = np.frombuffer(data, dtype=np.uint8)
    counts = np.bincount(arr, minlength=256)
    nz = counts[counts > 0].astype(np.float64)
    p = nz / float(n)
    return float(-np.sum(p * np.log2(p)))


def conditional_h1(data: bytes | bytearray | memoryview) -> float:
    """Conditional 1st-order Markov entropy H(X_t | X_{t-1}) in bits/byte."""
    n = len(data)
    if n < 2:
        return shannon_h0(data)
    arr = np.frombuffer(data, dtype=np.uint8)
    prev = arr[:-1].astype(np.int32)
    curr = arr[1:].astype(np.int32)
    # 256 x 256 joint histogram via flat bincount
    joint_idx = (prev << 8) | curr
    joint = np.bincount(joint_idx, minlength=65536).reshape(256, 256).astype(np.float64)
    total = float(n - 1)
    row_sums = joint.sum(axis=1, keepdims=True)
    # H(X_t | X_{t-1}) = sum_{x,y} p(x,y) * log2(p(x) / p(x,y))
    mask = joint > 0
    ratios = np.zeros_like(joint)
    np.divide(row_sums * np.ones_like(joint), joint, out=ratios, where=mask)
    h1 = np.sum((joint[mask] / total) * np.log2(ratios[mask]))
    return float(max(0.0, min(8.0, h1)))


def residual_entropy_for_stride(arr: np.ndarray, stride: int) -> float:
    """Shannon entropy of modular delta residuals b[i] - b[i - stride] (mod 256)."""
    if len(arr) <= stride:
        return 8.0
    diff = (arr[stride:].astype(np.int16) - arr[:-stride].astype(np.int16)) & 0xFF
    counts = np.bincount(diff, minlength=256)
    nz = counts[counts > 0].astype(np.float64)
    p = nz / float(diff.size)
    return float(-np.sum(p * np.log2(p)))


def byte_autocorrelation(arr: np.ndarray, max_lag: int = 32) -> list[dict[str, float | int]]:
    """Normalized byte-lag Pearson autocorrelation and delta entropy for lags 1..max_lag."""
    if arr.size < 64:
        return []
    # Cap sample window for speed on huge files
    sample = arr[: min(arr.size, 262144)].astype(np.float64)
    mean = sample.mean()
    centered = sample - mean
    denom = float(np.dot(centered, centered))
    out: list[dict[str, float | int]] = []
    byte_sample = arr[: min(arr.size, 131072)]
    for lag in range(1, min(max_lag + 1, sample.size // 2)):
        if denom > 1e-12:
            corr = float(np.dot(centered[:-lag], centered[lag:]) / denom)
        else:
            corr = 0.0
        d_ent = residual_entropy_for_stride(byte_sample, lag)
        out.append({"lag": lag, "corr": round(corr, 4), "delta_h0": round(d_ent, 4)})
    return out


def analyze_bytes(data: bytes | bytearray | memoryview, max_chunks: int = 64) -> dict[str, Any]:
    """Full information-theoretic telemetry report for a byte buffer."""
    size = len(data)
    if size == 0:
        return {
            "size": 0,
            "h0": 0.0,
            "h1": 0.0,
            "h0_min_bytes": 0,
            "h1_min_bytes": 0,
            "estimated_ratio_h0": 1.0,
            "estimated_ratio_h1": 1.0,
            "unique_bytes": 0,
            "best_stride": 1,
            "best_stride_h0": 0.0,
            "zero_ratio": 0.0,
            "ascii_ratio": 0.0,
            "duplicate_block_ratio": 0.0,
            "classification": "Empty",
            "histogram": [0] * 256,
            "chunk_profile": [],
            "autocorr": [],
            "predictable_gain_bpb": 0.0,
        }

    arr = np.frombuffer(data, dtype=np.uint8)
    counts = np.bincount(arr, minlength=256)
    nz = counts[counts > 0].astype(np.float64)
    p = nz / float(size)
    h0 = float(-np.sum(p * np.log2(p)))

    # For very large buffers, compute H1/autocorr on representative stride slices
    if size <= 2_000_000:
        h1_sample = data
    else:
        step = max(1, (size - 65536) // 8)
        h1_sample = b"".join(bytes(data[i : i + 65536]) for i in range(0, min(size, step * 8), step))
    h1 = conditional_h1(h1_sample)

    zero_ratio = float(counts[0]) / float(size)
    ascii_mask = np.zeros(256, dtype=bool)
    ascii_mask[9:14] = True
    ascii_mask[32:127] = True
    ascii_ratio = float(counts[ascii_mask].sum()) / float(size)
    unique_bytes = int((counts > 0).sum())

    # Stride / periodicity analysis
    autocorr = byte_autocorrelation(arr, max_lag=32)
    best_stride = 1
    best_stride_h0 = h0
    for item in autocorr:
        if float(item["delta_h0"]) < best_stride_h0 - 0.02:
            best_stride_h0 = float(item["delta_h0"])
            best_stride = int(item["lag"])

    # Duplicate block ratio (4KB blocks or proportional for small data)
    block_sz = 4096 if size >= 32768 else max(256, size // 16)
    n_blocks = size // block_sz
    dup_ratio = 0.0
    if n_blocks >= 2:
        seen: set[bytes] = set()
        dups = 0
        for idx in range(n_blocks):
            digest = hashlib.blake2b(data[idx * block_sz : (idx + 1) * block_sz], digest_size=12).digest()
            if digest in seen:
                dups += 1
            else:
                seen.add(digest)
        dup_ratio = dups / float(n_blocks)

    # Chunk entropy timeline (up to max_chunks slices)
    n_prof = min(max_chunks, max(1, size // 1024)) if size >= 1024 else 1
    chunk_len = max(1, size // n_prof)
    chunk_profile: list[dict[str, float | int]] = []
    for i in range(n_prof):
        s = i * chunk_len
        e = size if i == n_prof - 1 else min(size, s + chunk_len)
        sub = arr[s:e]
        ch = shannon_h0(sub.tobytes() if not sub.flags["C_CONTIGUOUS"] else sub)
        chunk_profile.append({"index": i, "offset": s, "size": e - s, "h0": round(ch, 4)})

    h0_min_bytes = int(math.ceil(size * h0 / 8.0))
    h1_min_bytes = int(math.ceil(size * h1 / 8.0))

    # Human-readable structural classification (no marketing fluff!)
    h1_sat = (size < 2_000_000) or (h1 >= 7.85)
    if h0 >= 7.92 and h1_sat and dup_ratio < 0.02 and best_stride_h0 >= 7.85:
        classification = "Near-Incompressible / Already Entropy-Coded"
    elif dup_ratio >= 0.25:
        classification = "High Duplicate-Block Redundancy"
    elif best_stride_h0 < h0 - 0.5:
        classification = f"Periodic / Strided Signal (Stride {best_stride}B)"
    elif h1 < h0 - 0.6:
        classification = "Strong Markov / Contextual Structure"
    elif zero_ratio > 0.35:
        classification = "Sparse / Zero-Heavy Payload"
    elif ascii_ratio > 0.85:
        classification = "Structured Text / Metadata Stream"
    elif h0 < 6.0:
        classification = "Moderately Redundant Binary"
    else:
        classification = "High-Entropy Mixed Stream"

    return {
        "size": size,
        "h0": round(h0, 5),
        "h1": round(h1, 5),
        "h0_min_bytes": h0_min_bytes,
        "h1_min_bytes": h1_min_bytes,
        "estimated_ratio_h0": round(8.0 / max(h0, 0.001), 3),
        "estimated_ratio_h1": round(8.0 / max(h1, 0.001), 3),
        "unique_bytes": unique_bytes,
        "best_stride": best_stride,
        "best_stride_h0": round(best_stride_h0, 5),
        "predictable_gain_bpb": round(max(0.0, h0 - min(h1, best_stride_h0)), 5),
        "zero_ratio": round(zero_ratio, 5),
        "ascii_ratio": round(ascii_ratio, 5),
        "duplicate_block_ratio": round(dup_ratio, 5),
        "classification": classification,
        "histogram": [int(c) for c in counts],
        "chunk_profile": chunk_profile,
        "autocorr": autocorr,
    }


def detect_container_signature(data: bytes, filename: str = "") -> dict[str, str]:
    """Identify container / media signature from magic bytes and filename."""
    head = data[:64]
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    if head.startswith(b"SSK\x01"):
        return {"container": "SSK v1.0", "likely_entropy_coded": "yes", "hint": "Native SSK lossless container"}
    if len(head) >= 12 and head[4:8] == b"ftyp":
        brand = head[8:12].decode("ascii", errors="replace").strip()
        if brand.startswith(("qt", "MSNV")):
            return {"container": f"MOV / QuickTime ({brand})", "likely_entropy_coded": "yes", "hint": "Pre-compressed media container"}
        if brand.startswith(("3gp", "3g2")):
            return {"container": f"3GP ({brand})", "likely_entropy_coded": "yes", "hint": "Mobile MP4 container"}
        if brand.startswith(("M4V", "m4v")):
            return {"container": f"M4V ({brand})", "likely_entropy_coded": "yes", "hint": "MPEG-4 video container"}
        return {"container": f"MP4 / ISOBMFF ({brand})", "likely_entropy_coded": "yes", "hint": "Already entropy-coded video/audio"}
    if head.startswith(b"\x1a\x45\xdf\xa3"):
        c = "WebM" if ext == "webm" else "MKV / Matroska"
        return {"container": c, "likely_entropy_coded": "variable", "hint": "EBML multimedia container"}
    if head.startswith(b"RIFF") and head[8:12] == b"AVI ":
        return {"container": "AVI (RIFF)", "likely_entropy_coded": "variable", "hint": "May contain raw/uncompressed or compressed streams"}
    if head.startswith(b"RIFF") and head[8:12] == b"WAVE":
        return {"container": "WAV (RIFF PCM)", "likely_entropy_coded": "no", "hint": "Uncompressed audio ideal for delta/shuffle + entropy coding"}
    if head.startswith(b"OggS"):
        return {"container": "OGV / Ogg", "likely_entropy_coded": "yes", "hint": "Ogg container"}
    if head.startswith(b"FLV\x01"):
        return {"container": "FLV", "likely_entropy_coded": "yes", "hint": "Flash Video container"}
    if head.startswith(b"\x30\x26\xb2\x75\x8e\x66\xcf\x11"):
        return {"container": "WMV / ASF", "likely_entropy_coded": "yes", "hint": "Microsoft ASF container"}
    if head.startswith(b"\x00\x00\x01\xba") or head.startswith(b"\x00\x00\x01\xb3"):
        return {"container": "MPEG-PS / VOB / MPG", "likely_entropy_coded": "yes", "hint": "MPEG program stream"}
    if len(head) >= 1 and head[0] == 0x47 and (len(head) < 189 or head[188] == 0x47):
        return {"container": "MPEG-TS / MTS / M2TS", "likely_entropy_coded": "yes", "hint": "Transport stream packets"}
    if head.startswith(b"\x06\x0e\x2b\x34"):
        return {"container": "MXF (SMPTE)", "likely_entropy_coded": "variable", "hint": "Broadcast exchange format"}
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return {"container": "PNG Image", "likely_entropy_coded": "yes", "hint": "Already Deflate-filtered lossless image"}
    if head.startswith(b"BM"):
        return {"container": "BMP (Uncompressed)", "likely_entropy_coded": "no", "hint": "Uncompressed pixel raster — ideal for SSK-APT"}
    if head.startswith(b"P6\n") or head.startswith(b"P6 "):
        return {"container": "PPM Raw Video/Image", "likely_entropy_coded": "no", "hint": "Raw RGB plane stream"}
    if head.startswith(b"YUV4MPEG2"):
        return {"container": "Y4M Raw Video", "likely_entropy_coded": "no", "hint": "Uncompressed YUV4MPEG2 frame stream"}
    if ext in ("raw", "rgb", "yuv", "nv12"):
        return {"container": f"Raw Pixel Stream (.{ext})", "likely_entropy_coded": "no", "hint": "Uncompressed planes — highest SSK gain"}
    return {"container": f"Generic Binary (.{ext or 'bin'})", "likely_entropy_coded": "unknown", "hint": "Analyzed byte-for-byte in archival mode"}

"""Real Comparative Benchmark Suite for SSK vs Standard Lossless Technologies.

Zero fabricated numbers: every measurement runs live on deterministic generated media
fixtures, verifies SHA-256 exactness, and reports exact byte sizes including .ssk overhead.
"""

from __future__ import annotations

import bz2
import compression.zstd as zstd
import lzma
import time
import zlib
from typing import Any

import cv2

from .codecs import brotli_available, compress_payload
from .media import build_archival_sample, build_raw_frame_sample
from .optimizer import optimize_archival, optimize_raw_frames


def _measure_png_sequence(frames: list[Any]) -> tuple[int, float]:
    t0 = time.perf_counter()
    total = 0
    for f in frames:
        ok, buf = cv2.imencode(".png", f, [cv2.IMWRITE_PNG_COMPRESSION, 9])
        if ok:
            total += int(buf.size)
    return total, (time.perf_counter() - t0) * 1000.0


def run_benchmark_suite(profile: str = "advanced") -> dict[str, Any]:
    """Run real multi-workload benchmark comparing SSK vs Deflate/ZIP, BZip2, Zstd, LZMA2, Brotli, and PNG."""
    t_suite = time.perf_counter()
    rows: list[dict[str, Any]] = []

    # Video raw-frame benchmarks
    for sid, label in [
        ("animation_ui_raw", "Animated UI (320×180×16)"),
        ("screen_recording_raw", "Screen Recording (320×180×16)"),
        ("natural_gradient_raw", "Smooth Gradient (320×180×12)"),
        ("noisy_sensor_raw", "Sensor Noise (256×144×10)"),
    ]:
        frames, fps, fname = build_raw_frame_sample(sid)
        raw_bytes = b"".join(f.tobytes() for f in frames)
        orig_sz = len(raw_bytes)

        ssk_res = optimize_raw_frames(frames, fps=fps, filename=fname, profile=profile)
        zstd_sz = len(zstd.compress(raw_bytes, level=19))
        lzma_sz = len(lzma.compress(raw_bytes, format=lzma.FORMAT_XZ, preset=6))
        bz2_sz = len(bz2.compress(raw_bytes, compresslevel=9))
        zip_sz = len(zlib.compress(raw_bytes, level=9))
        png_sz, _ = _measure_png_sequence(frames)
        brotli_sz = len(compress_payload(raw_bytes, "brotli")) if brotli_available() else None

        win = ssk_res["winner"]
        rows.append({
            "id": sid,
            "name": label,
            "mode": "raw_frames",
            "original_bytes": orig_sz,
            "ssk_bytes": win["ssk_size"],
            "ssk_recipe": win["label"],
            "ssk_ratio": win["compression_ratio"],
            "ssk_saving_pct": win["saving_pct"],
            "ssk_verified": ssk_res["strict_lossless_verified"],
            "ssk_accepted": ssk_res["strict_smaller_accepted"],
            "candidates_tested": ssk_res["total_candidates"],
            "baselines": {
                "Deflate-9 (ZIP)": zip_sz,
                "BZip2-9": bz2_sz,
                "Zstd-19": zstd_sz,
                "LZMA2-6": lzma_sz,
                "PNG-9 Seq": png_sz,
                **({"Brotli-11": brotli_sz} if brotli_sz is not None else {}),
            },
            "opt_ms": ssk_res["optimization_ms"],
        })

    # Archival binary benchmarks
    for sid, label in [
        ("telemetry_binary", "Sensor uint32 (64 KB)"),
        ("repeated_log_archive", "JSON Telemetry (128 KB)"),
        ("incompressible_control", "CSPRNG Control (64 KB)"),
    ]:
        data, fname = build_archival_sample(sid)
        orig_sz = len(data)
        ssk_res = optimize_archival(data, filename=fname, profile=profile)
        zstd_sz = len(zstd.compress(data, level=19))
        lzma_sz = len(lzma.compress(data, format=lzma.FORMAT_XZ, preset=6))
        bz2_sz = len(bz2.compress(data, compresslevel=9))
        zip_sz = len(zlib.compress(data, level=9))
        brotli_sz = len(compress_payload(data, "brotli")) if brotli_available() else None

        win = ssk_res["winner"]
        rows.append({
            "id": sid,
            "name": label,
            "mode": "archival",
            "original_bytes": orig_sz,
            "ssk_bytes": win["ssk_size"],
            "ssk_recipe": win["label"],
            "ssk_ratio": win["compression_ratio"],
            "ssk_saving_pct": win["saving_pct"],
            "ssk_verified": ssk_res["strict_lossless_verified"],
            "ssk_accepted": ssk_res["strict_smaller_accepted"],
            "candidates_tested": ssk_res["total_candidates"],
            "baselines": {
                "Deflate-9 (ZIP)": zip_sz,
                "BZip2-9": bz2_sz,
                "Zstd-19": zstd_sz,
                "LZMA2-6": lzma_sz,
                **({"Brotli-11": brotli_sz} if brotli_sz is not None else {}),
            },
            "opt_ms": ssk_res["optimization_ms"],
        })

    return {
        "profile": profile,
        "suite_elapsed_ms": round((time.perf_counter() - t_suite) * 1000.0, 2),
        "brotli_available": brotli_available(),
        "zstd_version": zstd.zstd_version,
        "note": (
            "All sizes are exact measured bytes (SSK includes full .ssk v1.0 header, stream table, "
            "chunk headers, random-access index, metadata manifest, CRC32C, and SHA-256 footer). "
            "FFV1 / lossless H.264 / HEVC require FFmpeg (not installed on this host)."
        ),
        "results": rows,
    }

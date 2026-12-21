"""SSK Multi-Point Lossless Integrity Verifier."""

from __future__ import annotations

from typing import Any

import numpy as np

from .checksums import sha256_hex
from .format import SSKFormatError, read_ssk_bytes


def verify_archival_roundtrip(original: bytes, decoded: bytes, ssk_bytes: bytes) -> dict[str, Any]:
    """Perform full archival verification suite enforcing Decode(Encode(x)) == x."""
    orig_sha = sha256_hex(original)
    dec_sha = sha256_hex(decoded)
    size_match = len(original) == len(decoded)
    byte_exact = size_match and (original == decoded)
    sha_match = orig_sha == dec_sha

    container_ok = False
    chunk_crc_ok = False
    header_footer_ok = False
    stream_count_ok = False
    metadata_ok = False
    format_err = ""
    try:
        doc = read_ssk_bytes(ssk_bytes, verify_crc=True)
        container_ok = True
        chunk_crc_ok = True
        header_footer_ok = doc.original_sha256.hex() == orig_sha and doc.original_size == len(original)
        stream_count_ok = len(doc.streams) >= 1
        metadata_ok = isinstance(doc.metadata, dict)
    except SSKFormatError as exc:
        format_err = str(exc)

    strict_lossless = byte_exact and sha_match and container_ok and header_footer_ok and chunk_crc_ok
    strict_smaller = len(ssk_bytes) < len(original)

    return {
        "strict_lossless_verified": strict_lossless,
        "strict_smaller_accepted": strict_lossless and strict_smaller,
        "sha256_original": orig_sha,
        "sha256_decoded": dec_sha,
        "sha256_match": sha_match,
        "exact_byte_match": byte_exact,
        "original_size": len(original),
        "decoded_size": len(decoded),
        "ssk_size": len(ssk_bytes),
        "size_match": size_match,
        "container_crc_ok": container_ok,
        "chunk_crc_ok": chunk_crc_ok,
        "header_footer_ok": header_footer_ok,
        "stream_count_ok": stream_count_ok,
        "metadata_ok": metadata_ok,
        "format_error": format_err,
        "bytes_saved": len(original) - len(ssk_bytes),
        "compression_ratio": round(len(original) / max(1, len(ssk_bytes)), 4),
        "saving_pct": round(((len(original) - len(ssk_bytes)) / max(1, len(original))) * 100.0, 4),
    }


def verify_frame_sequence(
    original_frames: list[np.ndarray],
    decoded_frames: list[np.ndarray],
    ssk_bytes: bytes,
) -> dict[str, Any]:
    """Verify every pixel value, channel, shape, and frame order bit-exactly."""
    orig_raw = b"".join(f.tobytes() for f in original_frames)
    dec_raw = b"".join(f.tobytes() for f in decoded_frames)
    orig_sha = sha256_hex(orig_raw)
    dec_sha = sha256_hex(dec_raw)
    frame_count_ok = len(original_frames) == len(decoded_frames)

    mismatched_frames: list[int] = []
    max_abs_err = 0
    if frame_count_ok:
        for idx, (a, b) in enumerate(zip(original_frames, decoded_frames)):
            if a.shape != b.shape or a.dtype != b.dtype or not np.array_equal(a, b):
                mismatched_frames.append(idx)
                if a.shape == b.shape:
                    err = int(np.max(np.abs(a.astype(np.int16) - b.astype(np.int16))))
                    max_abs_err = max(max_abs_err, err)

    container_ok = False
    try:
        doc = read_ssk_bytes(ssk_bytes, verify_crc=True)
        container_ok = doc.original_sha256.hex() == orig_sha and doc.original_size == len(orig_raw)
    except SSKFormatError:
        container_ok = False

    exact = frame_count_ok and len(mismatched_frames) == 0 and (orig_sha == dec_sha) and container_ok
    strict_smaller = len(ssk_bytes) < len(orig_raw)
    return {
        "strict_lossless_verified": exact,
        "strict_smaller_accepted": exact and strict_smaller,
        "frame_count_original": len(original_frames),
        "frame_count_decoded": len(decoded_frames),
        "frame_count_ok": frame_count_ok,
        "mismatched_frames": mismatched_frames,
        "max_pixel_error": max_abs_err,
        "sha256_original": orig_sha,
        "sha256_decoded": dec_sha,
        "sha256_match": orig_sha == dec_sha,
        "container_crc_ok": container_ok,
        "original_raw_size": len(orig_raw),
        "ssk_size": len(ssk_bytes),
        "bytes_saved": len(orig_raw) - len(ssk_bytes),
        "compression_ratio": round(len(orig_raw) / max(1, len(ssk_bytes)), 4),
        "saving_pct": round(((len(orig_raw) - len(ssk_bytes)) / max(1, len(orig_raw))) * 100.0, 4),
    }

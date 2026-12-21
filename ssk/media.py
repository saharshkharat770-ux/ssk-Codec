"""Media Inspection, Video Frame Extraction (OpenCV), and Synthetic Test Sample Generator."""

from __future__ import annotations

import os
import struct
from typing import Any

import cv2
import numpy as np


def inspect_video_file(path: str) -> dict[str, Any]:
    """Extract media metadata via OpenCV (no external ffmpeg binary required)."""
    if not os.path.exists(path):
        raise FileNotFoundError(path)
    cap = cv2.VideoCapture(path)
    if not cap.isOpened():
        return {"is_video": False, "error": "OpenCV could not open container as video."}
    try:
        w = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
        h = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
        fps = float(cap.get(cv2.CAP_PROP_FPS) or 0.0)
        count = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
        fourcc_int = int(cap.get(cv2.CAP_PROP_FOURCC) or 0)
        fourcc = "".join(chr((fourcc_int >> (8 * i)) & 0xFF) for i in range(4)).strip()
        duration = (count / fps) if (fps > 0 and count > 0) else 0.0
        return {
            "is_video": w > 0 and h > 0,
            "width": w,
            "height": h,
            "fps": round(fps, 3),
            "frame_count": count,
            "duration_sec": round(duration, 3),
            "fourcc": fourcc or "unknown",
            "file_size": os.path.getsize(path),
            "estimated_raw_bgr24_bytes": w * h * 3 * max(1, count),
        }
    finally:
        cap.release()


def extract_video_frames(path: str, max_frames: int = 24, max_dim: int = 384) -> tuple[list[np.ndarray], float, dict[str, Any]]:
    """Read up to max_frames decoded BGR frames; downscale ONLY if explicitly exceeding max_dim for interactive preview."""
    cap = cv2.VideoCapture(path)
    if not cap.isOpened():
        raise ValueError("Unable to decode video stream with OpenCV.")
    frames: list[np.ndarray] = []
    fps = float(cap.get(cv2.CAP_PROP_FPS) or 24.0)
    orig_w = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
    orig_h = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
    total_count = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
    scaled = False
    try:
        while len(frames) < max_frames:
            ok, frame = cap.read()
            if not ok or frame is None:
                break
            if max_dim > 0 and max(frame.shape[0], frame.shape[1]) > max_dim:
                scale = max_dim / float(max(frame.shape[0], frame.shape[1]))
                nw = max(16, int(round(frame.shape[1] * scale)) & ~1)
                nh = max(16, int(round(frame.shape[0] * scale)) & ~1)
                frame = cv2.resize(frame, (nw, nh), interpolation=cv2.INTER_AREA)
                scaled = True
            frames.append(frame.copy())
    finally:
        cap.release()
    info = {
        "orig_width": orig_w,
        "orig_height": orig_h,
        "extracted_width": frames[0].shape[1] if frames else 0,
        "extracted_height": frames[0].shape[0] if frames else 0,
        "total_source_frames": total_count,
        "extracted_frames": len(frames),
        "fps": round(fps, 3),
        "downscaled_for_interactive_lab": scaled,
    }
    return frames, fps, info


def frames_to_raw_avi_bytes(frames: list[np.ndarray], fps: float = 24.0) -> bytes:
    """Wrap BGR frames into a clean, uncompressed DIB BMP/AVI-like payload (or real .bmp sequence) via OpenCV."""
    import tempfile
    fd, path = tempfile.mkstemp(suffix=".avi")
    os.close(fd)
    try:
        h, w, _ = frames[0].shape
        writer = cv2.VideoWriter(path, cv2.VideoWriter_fourcc(*"DIB "), fps, (w, h))
        if not writer.isOpened():
            writer = cv2.VideoWriter(path, 0, fps, (w, h))
        for f in frames:
            writer.write(f)
        writer.release()
        with open(path, "rb") as fh:
            return fh.read()
    finally:
        if os.path.exists(path):
            os.remove(path)


# ── Deterministic Real Test Sample Generators ────────────────────────────────

def generate_sample_catalog() -> list[dict[str, str]]:
    return [
        {
            "id": "animation_ui_raw",
            "title": "Animated Vector UI",
            "mode": "raw_frames",
            "badge": "High Gain",
            "spec": "320×180 · 16 frames · BGR24 (2.76 MB raw)",
            "description": "Crisp geometric shapes and smooth motion across flat color regions — tests SSK-APT temporal gating + RGB-G/YCoCg-R spatial prediction.",
        },
        {
            "id": "screen_recording_raw",
            "title": "IDE Screen Recording",
            "mode": "raw_frames",
            "badge": "Extreme Gain",
            "spec": "320×180 · 16 frames · BGR24 (2.76 MB raw)",
            "description": "Simulated dark code editor with scrolling line and blinking cursor — tests duplicate-frame elimination & inter-frame residuals.",
        },
        {
            "id": "natural_gradient_raw",
            "title": "Smooth Atmospheric Pan",
            "mode": "raw_frames",
            "badge": "Spatial Math",
            "spec": "320×180 · 12 frames · BGR24 (2.07 MB raw)",
            "description": "Continuous multi-channel lighting gradients panning horizontally — ideal showcase for MED/Paeth prediction & YCoCg-R lifting.",
        },
        {
            "id": "noisy_sensor_raw",
            "title": "High-ISO Sensor Noise",
            "mode": "raw_frames",
            "badge": "Stress Test",
            "spec": "256×144 · 10 frames · BGR24 (1.10 MB raw)",
            "description": "High-entropy stochastic grain overlaid on dark geometry — honestly shows how noise raises the Shannon entropy floor.",
        },
        {
            "id": "telemetry_binary",
            "title": "4-Byte Sensor Stream",
            "mode": "archival",
            "badge": "Shuffle + Delta",
            "spec": "65,536 B · Periodic uint32 waveform",
            "description": "Archival binary payload of smooth 32-bit counters/signals — showcases ByteShuffle-4 + Delta + LZMA2/Brotli.",
        },
        {
            "id": "repeated_log_archive",
            "title": "Structured Log / JSON",
            "mode": "archival",
            "badge": "Dedup + Dict",
            "spec": "131,072 B · Multi-chunk JSON telemetry",
            "description": "Repetitive structured frames & metadata blocks — showcases SSK chunk deduplication, trained Zstd dictionary, and BWT+MTF+RLE0.",
        },
        {
            "id": "incompressible_control",
            "title": "CSPRNG Entropy Control",
            "mode": "archival",
            "badge": "Refusal Gate",
            "spec": "65,536 B · H0 ≈ 7.997 bits/byte",
            "description": "Cryptographically random bytes simulating saturated entropy — proves SSK honestly enforces Condition B (S_SSK < S_original) and rejects bloat.",
        },
    ]


def build_raw_frame_sample(sample_id: str) -> tuple[list[np.ndarray], float, str]:
    frames: list[np.ndarray] = []
    if sample_id == "animation_ui_raw":
        w, h, n = 320, 180, 16
        for i in range(n):
            f = np.full((h, w, 3), (28, 22, 18), dtype=np.uint8)
            cv2.rectangle(f, (14, 14), (w - 14, h - 14), (56, 48, 42), 1)
            cv2.rectangle(f, (24, 24), (130, 56), (220, 160, 40), -1)
            cv2.putText(f, f"SSK {i:02d}", (34, 46), cv2.FONT_HERSHEY_SIMPLEX, 0.65, (18, 20, 24), 2)
            cx = 70 + i * 13
            cy = 108 + int(18 * np.sin(i * 0.55))
            cv2.circle(f, (cx, cy), 22, (80, 220, 130), -1)
            cv2.circle(f, (cx, cy), 22, (245, 245, 245), 2)
            cv2.rectangle(f, (20 + i * 15, 148), (68 + i * 15, 160), (248, 189, 56), -1)
            frames.append(f)
        return frames, 24.0, "animation_ui_320x180.raw"

    if sample_id == "screen_recording_raw":
        w, h, n = 320, 180, 16
        base = np.full((h, w, 3), (20, 16, 14), dtype=np.uint8)
        cv2.rectangle(base, (0, 0), (w, 22), (34, 28, 24), -1)
        cv2.rectangle(base, (0, 22), (72, h), (26, 21, 18), -1)
        lines = [
            "def encode_ssk(x):",
            "  h0 = shannon(x)",
            "  win = optimize(x)",
            "  assert sha256(dec)",
            "  assert sz < len(x)",
            "  return ssk_bytes",
        ]
        for idx, txt in enumerate(lines):
            cv2.putText(base, txt, (82, 48 + idx * 20), cv2.FONT_HERSHEY_SIMPLEX, 0.42, (220, 210, 190), 1)
        for i in range(n):
            f = base.copy()
            # Blinking cursor & tiny status counter update
            if (i // 2) % 2 == 0:
                cv2.rectangle(f, (220, 138), (226, 151), (130, 230, 90), -1)
            if i >= 8:
                cv2.putText(f, f"frame={i:02d} ok", (82, 168), cv2.FONT_HERSHEY_SIMPLEX, 0.38, (240, 185, 60), 1)
            frames.append(f)
        return frames, 30.0, "screen_recording_320x180.raw"

    if sample_id == "natural_gradient_raw":
        w, h, n = 320, 180, 12
        yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
        for i in range(n):
            shift = i * 4.5
            r = 128 + 90 * np.sin((xx + shift) / 48.0) * np.cos(yy / 75.0)
            g = 115 + 85 * np.sin((xx + shift + 25) / 55.0 + yy / 110.0)
            b = 140 + 75 * np.cos((yy + shift * 0.5) / 52.0)
            f = np.stack([b, g, r], axis=-1).clip(0, 255).astype(np.uint8)
            frames.append(f)
        return frames, 24.0, "natural_gradient_320x180.raw"

    if sample_id == "noisy_sensor_raw":
        rng = np.random.default_rng(42)
        w, h, n = 256, 144, 10
        for i in range(n):
            base = np.full((h, w, 3), (35, 30, 28), dtype=np.int16)
            cv2.circle(base, (90 + i * 7, 72), 34, (110, 95, 80), -1)
            noise = rng.integers(-42, 43, size=(h, w, 3), dtype=np.int16)
            f = np.clip(base + noise, 0, 255).astype(np.uint8)
            frames.append(f)
        return frames, 24.0, "noisy_sensor_256x144.raw"

    raise ValueError(f"Unknown raw frame sample: {sample_id}")


def build_archival_sample(sample_id: str) -> tuple[bytes, str]:
    if sample_id == "telemetry_binary":
        # 16,384 uint32 smooth sinusoidal + counter samples (65,536 B)
        t = np.arange(16384, dtype=np.float64)
        vals = (2_000_000_000.0 + 500_000.0 * np.sin(t * 0.013) + t * 37.0).astype("<u4")
        return vals.tobytes(), "telemetry_uint32.bin"

    if sample_id == "repeated_log_archive":
        # Structured JSON chunks with shared schema + duplicated frames (131,072 B)
        block = (
            '{"codec":"SSK","ver":"1.0","mode":"archival","checksum":"CRC32C+SHA256",'
            '"stream":0,"chroma":"4:4:4","bit_depth":10,"lossless":true,'
            '"metrics":{"h0":3.42,"h1":1.18,"gain":4.58,"pred":"MED"}}\n'
        ).encode("utf-8")
        parts: list[bytes] = []
        i = 0
        while sum(len(p) for p in parts) < 131072:
            if i % 3 == 0:
                parts.append(block)
            else:
                parts.append(block.replace(b'"stream":0', f'"stream":{i % 8}'.encode("utf-8")))
            i += 1
        return b"".join(parts)[:131072], "ssk_telemetry.jsonl"

    if sample_id == "incompressible_control":
        # Deterministic high-entropy PRNG buffer (65,536 B)
        rng = np.random.default_rng(20261221)
        return rng.bytes(65536), "csprng_entropy_control.bin"

    raise ValueError(f"Unknown archival sample: {sample_id}")

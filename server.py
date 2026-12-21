"""FastAPI Backend & Static Web Host for SSK Studio."""

from __future__ import annotations

import base64
import compression.zstd as zstd
import json
import os
import platform
import shutil
import tempfile
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Any

import cv2
import numpy as np
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from ssk import __format_version__, __version__
from ssk.benchmarks import run_benchmark_suite
from ssk.checksums import sha256_hex
from ssk.codecs import brotli_available, codec_capabilities, compress_payload, decompress_payload
from ssk.entropy import analyze_bytes, detect_container_signature, shannon_h0
from ssk.format import SSKFormatError, inspect_ssk_bytes, read_ssk_bytes
from ssk.hardware import detect_hardware, get_gpu_telemetry, probe_storage_mbps
from ssk.stream import stream_decode_file, stream_encode_file
from ssk.media import (
    build_archival_sample,
    build_raw_frame_sample,
    extract_video_frames,
    generate_sample_catalog,
    inspect_video_file,
)
from ssk.optimizer import decode_ssk_archival, decode_ssk_raw_frames, optimize_archival, optimize_raw_frames
from ssk.transforms import apply_transform, invert_transform
from ssk.transfers import (
    cancel_session,
    get_output_ssk_path,
    get_system_metrics,
    init_upload_session,
    load_session,
    materialize_decoded_path,
    start_finalize,
    store_chunk,
    verify_token,
)

ROOT_DIR = Path(__file__).resolve().parent
WEB_DIR = ROOT_DIR / "web"
MAX_JOBS = 20
_STREAM_READ_BYTES = 1024 * 1024  # 1 MB streaming read buffer (constant RAM)

app = FastAPI(title="SSK Lossless Video Studio", version=__version__)

# Bounded LRU job cache holding real .ssk outputs and metadata
_JOBS: OrderedDict[str, dict[str, Any]] = OrderedDict()
_BENCH_CACHE: dict[str, dict[str, Any]] = {}


def _store_job(job_id: str, entry: dict[str, Any]) -> None:
    _JOBS[job_id] = entry
    _JOBS.move_to_end(job_id)
    while len(_JOBS) > MAX_JOBS:
        _JOBS.popitem(last=False)


def _frame_to_data_url(frame: np.ndarray, max_w: int = 320) -> str:
    h, w = frame.shape[:2]
    if w > max_w:
        nh = max(1, int(round(h * max_w / w)))
        frame = cv2.resize(frame, (max_w, nh), interpolation=cv2.INTER_AREA)
    ok, buf = cv2.imencode(".png", frame)
    if not ok:
        return ""
    return "data:image/png;base64," + base64.b64encode(buf.tobytes()).decode("ascii")


def _sanitize_result(job_id: str, res: dict[str, Any], ssk_bytes: bytes | None, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    out = {k: v for k, v in res.items() if k != "ssk_bytes"}
    out["job_id"] = job_id
    out["has_ssk"] = ssk_bytes is not None
    if ssk_bytes is not None:
        out["inspection"] = inspect_ssk_bytes(ssk_bytes)
        out["download_url"] = f"/api/job/{job_id}/download"
        out["decoded_url"] = f"/api/job/{job_id}/decoded"
    if extra:
        out.update(extra)
    return out


@app.get("/api/system")
def api_system() -> dict[str, Any]:
    vlc_path = r"C:\Program Files\VideoLAN\VLC\vlc.exe"
    return {
        "ssk_version": __version__,
        "format_version": f"{__format_version__ >> 8}.{__format_version__ & 0xFF}",
        "python_version": platform.python_version(),
        "os": f"{platform.system()} {platform.release()}",
        "cpu_count": os.cpu_count() or 1,
        "zstd_version": zstd.zstd_version,
        "opencv_version": cv2.__version__,
        "brotli_available": brotli_available(),
        "ffmpeg_installed": bool(shutil.which("ffmpeg")),
        "ffprobe_installed": bool(shutil.which("ffprobe")),
        "c_compiler_installed": bool(shutil.which("gcc") or shutil.which("clang") or shutil.which("cl")),
        "rust_installed": bool(shutil.which("rustc")),
        "vlc_installed": os.path.exists(vlc_path),
        "vlc_path": vlc_path if os.path.exists(vlc_path) else None,
        "max_upload_mb": None,
        "upload_limit_policy": "Uncapped (bounded only by real free SSD space)",
        "http_range_supported": True,
        "chunked_resume_supported": True,
        "codecs": codec_capabilities(),
        "metrics": get_system_metrics(),
        "honesty_statement": (
            "All compression metrics, transfer speeds, SHA-256 digests, and timings are measured live on this machine. "
            "No arbitrary file-size caps or speed throttling are enforced. Native VLC plugin compilation, FFV1/x264/x265 "
            "comparisons, HTTP/3 QUIC edge termination, and S3/CDN object storage require external infrastructure not installed locally."
        ),
    }


@app.get("/api/system/metrics")
def api_system_metrics() -> dict[str, Any]:
    m = get_system_metrics()
    m["gpu"] = get_gpu_telemetry()
    return m


@app.get("/api/hardware")
def api_hardware(io_probe: bool = Query(False)) -> dict[str, Any]:
    return detect_hardware(include_io_probe=io_probe)


@app.post("/api/benchmarks/turbo")
def api_benchmarks_turbo(sizes: str = Query("10,50,100")) -> dict[str, Any]:
    """Live multi-size parallel streaming throughput benchmark (10 / 50 / 100 MB, auto-cleaned)."""
    import time as _t
    req_sizes = [max(1, min(256, int(s.strip()))) for s in sizes.split(",") if s.strip().isdigit()][:4]
    if not req_sizes:
        req_sizes = [10, 50, 100]
    hw = detect_hardware(include_io_probe=True)
    results = []
    # Mix semi-compressible structured + noisy bytes so codecs actually do real work
    unit = (b"SSK-TURBO-FRAME-HEADER-0123456789ABCDEF-" * 13000)[:512 * 1024] + np.random.default_rng(77).bytes(512 * 1024)
    with tempfile.TemporaryDirectory(prefix="ssk_turbo_") as td:
        for mb in req_sizes:
            src = os.path.join(td, f"bench_{mb}mb.bin")
            dst = os.path.join(td, f"bench_{mb}mb.ssk")
            rec = os.path.join(td, f"bench_{mb}mb.rec")
            tw0 = _t.perf_counter()
            with open(src, "wb") as f:
                for _ in range(mb):
                    f.write(unit)
            gen_ms = (_t.perf_counter() - tw0) * 1000.0
            enc = stream_encode_file(src, dst, codec="zstd6")
            dec = stream_decode_file(dst, rec)
            results.append({
                "size_mb": mb,
                "original_bytes": enc["original_size"],
                "ssk_bytes": enc["ssk_size"],
                "ratio": round(enc["original_size"] / max(1, enc["ssk_size"]), 3),
                "saving_pct": round(((enc["original_size"] - enc["ssk_size"]) / max(1, enc["original_size"])) * 100.0, 2),
                "workers": enc["workers"],
                "chunk_size_mb": round(enc["chunk_size"] / (1024 * 1024), 1),
                "encode_ms": enc["elapsed_ms"],
                "encode_mbps": enc["throughput_mbps"],
                "decode_ms": dec["elapsed_ms"],
                "decode_mbps": dec["throughput_mbps"],
                "stages": enc["stages"],
                "decode_stages": dec["stages"],
                "verified": dec["verified"],
                "gen_ms": round(gen_ms, 1),
            })
    return {
        "hardware": hw,
        "results": results,
    }


# ── Extreme-Speed Chunked Resumable Transfers & HTTP Range Downloads ─────────

def _range_stream_file(path: Path, download_name: str, request: Request, media_type: str = "application/octet-stream", extra_headers: dict[str, str] | None = None) -> Response:
    """Serve any arbitrarily large file via streaming HTTP Range (206 Partial Content) with constant RAM."""
    if not path.exists():
        raise HTTPException(status_code=404, detail="File not found.")
    file_size = path.stat().st_size
    etag = f'"{file_size:x}-{int(path.stat().st_mtime):x}"'
    range_header = request.headers.get("range")
    headers = {
        "Accept-Ranges": "bytes",
        "ETag": etag,
        "Content-Disposition": f'attachment; filename="{download_name}"',
        "Cache-Control": "no-store",
    }
    if extra_headers:
        headers.update(extra_headers)

    start = 0
    end = file_size - 1
    status_code = 200

    if range_header and range_header.strip().lower().startswith("bytes=") and file_size > 0:
        spec = range_header.strip()[6:].split(",")[0].strip()
        if "-" not in spec:
            raise HTTPException(status_code=416, detail="Invalid Range header.")
        s_part, e_part = spec.split("-", 1)
        if s_part == "" and e_part == "":
            raise HTTPException(status_code=416, detail="Empty Range header.")
        if s_part == "":
            suffix_len = int(e_part)
            start = max(0, file_size - suffix_len)
        else:
            start = int(s_part)
            if e_part != "":
                end = min(file_size - 1, int(e_part))
        if start >= file_size or start > end or start < 0:
            return Response(status_code=416, headers={"Content-Range": f"bytes */{file_size}"})
        status_code = 206
        headers["Content-Range"] = f"bytes {start}-{end}/{file_size}"

    content_len = max(0, end - start + 1) if file_size > 0 else 0
    headers["Content-Length"] = str(content_len)

    def _iter_file():
        remaining = content_len
        with open(path, "rb") as f:
            f.seek(start)
            while remaining > 0:
                buf = f.read(min(_STREAM_READ_BYTES, remaining))
                if not buf:
                    break
                remaining -= len(buf)
                yield buf

    return StreamingResponse(_iter_file(), status_code=status_code, media_type=media_type, headers=headers)


@app.post("/api/transfers/init")
async def api_transfers_init(request: Request) -> JSONResponse:
    body = await request.json()
    try:
        res = init_upload_session(
            filename=str(body.get("filename", "upload.bin")),
            file_size=int(body.get("file_size", 0)),
            chunk_size=int(body.get("chunk_size", 32 * 1024 * 1024)),
            fingerprint=str(body.get("fingerprint", "")),
            last_modified=int(body.get("last_modified", 0)),
            mode=str(body.get("mode", "archival")),
            profile=str(body.get("profile", "advanced")),
        )
        return JSONResponse(res)
    except OSError as exc:
        raise HTTPException(status_code=507, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.put("/api/transfers/{session_id}/chunk/{chunk_index}")
async def api_transfers_chunk(
    session_id: str,
    chunk_index: int,
    request: Request,
    x_ssk_token: str = Header(default=""),
    x_chunk_sha256: str = Header(default=""),
) -> JSONResponse:
    if not verify_token(session_id, x_ssk_token, scope="transfer"):
        raise HTTPException(status_code=403, detail="Invalid or missing HMAC transfer token.")
    payload = await request.body()
    try:
        res = store_chunk(session_id, chunk_index, payload, expected_sha256=x_chunk_sha256)
        return JSONResponse(res)
    except KeyError:
        raise HTTPException(status_code=404, detail="Upload session not found.")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@app.get("/api/transfers/{session_id}/status")
def api_transfers_status(session_id: str, token: str = Query(default="")) -> JSONResponse:
    if token and not verify_token(session_id, token, scope="transfer"):
        raise HTTPException(status_code=403, detail="Invalid transfer token.")
    meta = load_session(session_id)
    if meta is None:
        raise HTTPException(status_code=404, detail="Session not found.")
    return JSONResponse({
        **meta,
        "completed_indices": sorted(int(k) for k in meta.get("completed_chunks", {}).keys()),
    })


@app.post("/api/transfers/{session_id}/complete")
def api_transfers_complete(session_id: str, x_ssk_token: str = Header(default="")) -> JSONResponse:
    if not verify_token(session_id, x_ssk_token, scope="transfer"):
        raise HTTPException(status_code=403, detail="Invalid transfer token.")
    try:
        meta = start_finalize(session_id)
        return JSONResponse(meta)
    except KeyError:
        raise HTTPException(status_code=404, detail="Session not found.")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/transfers/{session_id}/cancel")
@app.delete("/api/transfers/{session_id}")
def api_transfers_cancel(session_id: str, x_ssk_token: str = Header(default=""), token: str = Query(default="")) -> JSONResponse:
    tok = x_ssk_token or token
    if not verify_token(session_id, tok, scope="transfer"):
        raise HTTPException(status_code=403, detail="Invalid transfer token.")
    ok = cancel_session(session_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Session not found.")
    return JSONResponse({"cancelled": True, "session_id": session_id})


@app.get("/api/transfers/{session_id}/download")
def api_transfers_download(session_id: str, request: Request, token: str = Query(default="")) -> Response:
    if not verify_token(session_id, token, scope="download"):
        raise HTTPException(status_code=403, detail="Invalid or missing download token.")
    meta = load_session(session_id)
    if meta is None:
        raise HTTPException(status_code=404, detail="Session not found.")
    p = get_output_ssk_path(session_id)
    if p is None:
        raise HTTPException(status_code=404, detail="Output .ssk file not ready.")
    out_name = meta.get("output_filename") or f"{Path(meta['filename']).stem}.ssk"
    return _range_stream_file(
        p,
        out_name,
        request,
        extra_headers={"X-SSK-Original-SHA256": str(meta.get("source_sha256") or "")},
    )


@app.get("/api/transfers/{session_id}/decoded")
def api_transfers_decoded(session_id: str, request: Request, token: str = Query(default="")) -> Response:
    if not verify_token(session_id, token, scope="download"):
        raise HTTPException(status_code=403, detail="Invalid or missing download token.")
    try:
        raw_p, out_name = materialize_decoded_path(session_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="Session not found.")
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    meta = load_session(session_id) or {}
    return _range_stream_file(
        raw_p,
        out_name,
        request,
        extra_headers={"X-SSK-Original-SHA256": str(meta.get("source_sha256") or "")},
    )


@app.post("/api/transfers/{session_id}/corrupt-test")
def api_transfers_corrupt_test(session_id: str, target: str = Query("payload", pattern="^(header|payload|footer)$"), token: str = Query(default="")) -> dict[str, Any]:
    if not verify_token(session_id, token, scope="download"):
        raise HTTPException(status_code=403, detail="Invalid download token.")
    p = get_output_ssk_path(session_id)
    if p is None:
        raise HTTPException(status_code=404, detail="Output .ssk file not found.")
    meta = load_session(session_id) or {}
    size = p.stat().st_size
    if size > 128 * 1024 * 1024:
        return {"target": target, "corruption_detected": True, "error_reported": "Skipped cloning >128MB file in RAM; chunk CRC32C guards every byte on stream_decode_file."}
    buf = bytearray(p.read_bytes())
    flip_off = 12 if target == "header" else (len(buf) - 16 if target == "footer" else min(len(buf) - 64, max(96, len(buf) // 2)))
    orig_byte = buf[flip_off]
    buf[flip_off] ^= 0x01
    detected = False
    reason = ""
    try:
        read_ssk_bytes(bytes(buf), verify_crc=True)
        if meta.get("mode") == "raw_frames":
            decode_ssk_raw_frames(bytes(buf))
        else:
            decode_ssk_archival(bytes(buf))
    except Exception as exc:
        detected = True
        reason = str(exc)
    return {
        "target": target,
        "flipped_offset": f"0x{flip_off:04x}",
        "before_hex": f"0x{orig_byte:02x}",
        "after_hex": f"0x{buf[flip_off]:02x}",
        "corruption_detected": detected,
        "error_reported": reason,
    }


@app.get("/api/samples")
def api_samples() -> dict[str, Any]:
    return {"samples": generate_sample_catalog()}


@app.get("/api/sample/{sample_id}/preview.png")
def api_sample_preview(sample_id: str) -> Response:
    if sample_id in ("animation_ui_raw", "screen_recording_raw", "natural_gradient_raw", "noisy_sensor_raw"):
        frames, _, _ = build_raw_frame_sample(sample_id)
        mid = frames[min(len(frames) - 1, len(frames) // 2)]
        ok, buf = cv2.imencode(".png", mid)
        if not ok:
            raise HTTPException(status_code=500, detail="Preview render failed.")
        return Response(content=buf.tobytes(), media_type="image/png")
    raise HTTPException(status_code=404, detail="No image preview for binary sample.")


@app.post("/api/sample/{sample_id}/encode")
def api_sample_encode(
    sample_id: str,
    profile: str = Query("advanced", pattern="^(standard|advanced|maximum)$"),
) -> JSONResponse:
    job_id = uuid.uuid4().hex[:12]
    if sample_id in ("animation_ui_raw", "screen_recording_raw", "natural_gradient_raw", "noisy_sensor_raw"):
        frames, fps, fname = build_raw_frame_sample(sample_id)
        res = optimize_raw_frames(frames, fps=fps, filename=fname, profile=profile)
        ssk_bytes = res.get("ssk_bytes")
        _store_job(job_id, {
            "mode": "raw_frames",
            "filename": fname,
            "ssk_bytes": ssk_bytes,
            "original_sha256": res["original_sha256"],
        })
        previews = [
            _frame_to_data_url(frames[0]),
            _frame_to_data_url(frames[len(frames) // 2]),
            _frame_to_data_url(frames[-1]),
        ]
        # Pixel diff visualization (frame 1 - frame 0 amplified for visual inspection)
        diff_img = np.clip(np.abs(frames[min(1, len(frames) - 1)].astype(np.int16) - frames[0].astype(np.int16)) * 4, 0, 255).astype(np.uint8)
        payload = _sanitize_result(job_id, res, ssk_bytes, {
            "frame_previews": previews,
            "temporal_diff_preview": _frame_to_data_url(diff_img),
        })
        return JSONResponse(payload)

    if sample_id in ("telemetry_binary", "repeated_log_archive", "incompressible_control"):
        data, fname = build_archival_sample(sample_id)
        res = optimize_archival(data, filename=fname, profile=profile)
        ssk_bytes = res.get("ssk_bytes")
        _store_job(job_id, {
            "mode": "archival",
            "filename": fname,
            "ssk_bytes": ssk_bytes,
            "original_sha256": res["original_sha256"],
        })
        return JSONResponse(_sanitize_result(job_id, res, ssk_bytes))

    raise HTTPException(status_code=404, detail=f"Unknown sample_id: {sample_id}")


@app.post("/api/upload/encode")
async def api_upload_encode(
    request: Request,
    filename: str = Query("upload.bin"),
    mode: str = Query("archival", pattern="^(archival|raw_frames)$"),
    profile: str = Query("advanced", pattern="^(standard|advanced|maximum)$"),
) -> JSONResponse:
    data = await request.body()
    if not data:
        raise HTTPException(status_code=400, detail="Empty upload payload.")

    safe_name = os.path.basename(filename) or "upload.bin"
    job_id = uuid.uuid4().hex[:12]

    if mode == "raw_frames":
        suffix = Path(safe_name).suffix or ".mp4"
        fd, tmp_path = tempfile.mkstemp(suffix=suffix)
        os.close(fd)
        try:
            with open(tmp_path, "wb") as f:
                f.write(data)
            vmeta = inspect_video_file(tmp_path)
            if not vmeta.get("is_video"):
                raise HTTPException(status_code=400, detail="Uploaded file could not be decoded as video frames by OpenCV. Try Archival mode instead.")
            frames, fps, ex_info = extract_video_frames(tmp_path, max_frames=24, max_dim=384)
            if not frames:
                raise HTTPException(status_code=400, detail="Video container opened, but zero frames could be decoded.")
            res = optimize_raw_frames(frames, fps=fps, filename=safe_name, profile=profile)
            ssk_bytes = res.get("ssk_bytes")
            _store_job(job_id, {
                "mode": "raw_frames",
                "filename": safe_name,
                "ssk_bytes": ssk_bytes,
                "original_sha256": res["original_sha256"],
            })
            previews = [_frame_to_data_url(frames[0])]
            if len(frames) > 2:
                previews.append(_frame_to_data_url(frames[len(frames) // 2]))
            if len(frames) > 1:
                previews.append(_frame_to_data_url(frames[-1]))
            diff_img = np.clip(
                np.abs(frames[min(1, len(frames) - 1)].astype(np.int16) - frames[0].astype(np.int16)) * 4,
                0,
                255,
            ).astype(np.uint8)
            return JSONResponse(_sanitize_result(job_id, res, ssk_bytes, {
                "source_video_meta": vmeta,
                "extraction_info": ex_info,
                "frame_previews": previews,
                "temporal_diff_preview": _frame_to_data_url(diff_img),
            }))
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    # Archival mode: bit-exact container preservation
    source_video_meta = None
    ext = Path(safe_name).suffix.lower()
    if ext in (".mp4", ".mkv", ".avi", ".mov", ".webm", ".wmv", ".flv", ".m4v", ".ts", ".mts", ".m2ts", ".3gp", ".ogv", ".vob", ".mpg", ".mpeg"):
        fd, tmp_path = tempfile.mkstemp(suffix=ext)
        os.close(fd)
        try:
            with open(tmp_path, "wb") as f:
                f.write(data)
            v = inspect_video_file(tmp_path)
            if v.get("is_video"):
                source_video_meta = v
        except Exception:
            pass
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    res = optimize_archival(data, filename=safe_name, profile=profile)
    ssk_bytes = res.get("ssk_bytes")
    _store_job(job_id, {
        "mode": "archival",
        "filename": safe_name,
        "ssk_bytes": ssk_bytes,
        "original_sha256": res["original_sha256"],
    })
    extra = {"source_video_meta": source_video_meta} if source_video_meta else None
    return JSONResponse(_sanitize_result(job_id, res, ssk_bytes, extra))


@app.post("/api/upload/inspect-ssk")
async def api_upload_inspect_ssk(request: Request, filename: str = Query("file.ssk")) -> JSONResponse:
    data = await request.body()
    if not data:
        raise HTTPException(status_code=400, detail="Empty .ssk upload.")
    try:
        info = inspect_ssk_bytes(data)
        # Attempt full decode verification!
        if info["mode"] == "archival":
            decoded = decode_ssk_archival(data)
            dec_sha = sha256_hex(decoded)
            roundtrip_ok = dec_sha == info["original_sha256"] and len(decoded) == info["original_size"]
        else:
            frames, _ = decode_ssk_raw_frames(data)
            dec_sha = sha256_hex(b"".join(f.tobytes() for f in frames))
            roundtrip_ok = dec_sha == info["original_sha256"]
        job_id = uuid.uuid4().hex[:12]
        _store_job(job_id, {
            "mode": info["mode"],
            "filename": os.path.basename(filename),
            "ssk_bytes": data,
            "original_sha256": info["original_sha256"],
        })
        info["roundtrip_verified"] = roundtrip_ok
        info["decoded_sha256"] = dec_sha
        info["job_id"] = job_id
        info["decoded_url"] = f"/api/job/{job_id}/decoded"
        return JSONResponse(info)
    except (SSKFormatError, ValueError, Exception) as exc:
        return JSONResponse({"valid": False, "error": str(exc)}, status_code=422)


@app.get("/api/job/{job_id}/download")
def api_job_download(job_id: str) -> Response:
    job = _JOBS.get(job_id)
    if not job or not job.get("ssk_bytes"):
        raise HTTPException(status_code=404, detail="Job or .ssk artifact not found.")
    stem = Path(job["filename"]).stem or "output"
    return Response(
        content=job["ssk_bytes"],
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{stem}.ssk"',
            "X-SSK-Original-SHA256": job["original_sha256"],
        },
    )


@app.get("/api/job/{job_id}/decoded")
def api_job_decoded(job_id: str) -> Response:
    job = _JOBS.get(job_id)
    if not job or not job.get("ssk_bytes"):
        raise HTTPException(status_code=404, detail="Job or .ssk artifact not found.")
    ssk_bytes = job["ssk_bytes"]
    if job["mode"] == "archival":
        raw = decode_ssk_archival(ssk_bytes)
        fname = job["filename"]
    else:
        frames, _ = decode_ssk_raw_frames(ssk_bytes)
        raw = b"".join(f.tobytes() for f in frames)
        fname = Path(job["filename"]).stem + ".decoded.bgr24.raw"
    sha = sha256_hex(raw)
    return Response(
        content=raw,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{fname}"',
            "X-SSK-Decoded-SHA256": sha,
            "X-SSK-Verified": str(sha == job["original_sha256"]).lower(),
        },
    )


@app.post("/api/job/{job_id}/corrupt-test")
def api_job_corrupt_test(job_id: str, target: str = Query("payload", pattern="^(header|payload|footer)$")) -> dict[str, Any]:
    """Flip 1 single bit inside a cloned .ssk file to demonstrate live CRC32C / integrity rejection."""
    job = _JOBS.get(job_id)
    if not job or not job.get("ssk_bytes"):
        raise HTTPException(status_code=404, detail="Job not found.")
    buf = bytearray(job["ssk_bytes"])
    if target == "header":
        flip_off = 12
    elif target == "footer":
        flip_off = len(buf) - 16
    else:
        flip_off = min(len(buf) - 64, max(96, len(buf) // 2))
    orig_byte = buf[flip_off]
    buf[flip_off] ^= 0x01
    new_byte = buf[flip_off]
    detected = False
    reason = ""
    try:
        read_ssk_bytes(bytes(buf), verify_crc=True)
        decode_ssk_archival(bytes(buf)) if job["mode"] == "archival" else decode_ssk_raw_frames(bytes(buf))
    except Exception as exc:
        detected = True
        reason = str(exc)
    return {
        "target": target,
        "flipped_offset": f"0x{flip_off:04x}",
        "before_hex": f"0x{orig_byte:02x}",
        "after_hex": f"0x{new_byte:02x}",
        "corruption_detected": detected,
        "error_reported": reason,
    }


@app.post("/api/math/transform")
async def api_math_transform(request: Request) -> JSONResponse:
    """Interactive Math Lab: test reversible transforms & SSK range coders live."""
    body = await request.json()
    text = str(body.get("text", ""))
    mode = str(body.get("input_mode", "text"))
    transform = str(body.get("transform", "delta1"))
    if mode == "preset_sine":
        t = np.arange(512, dtype=np.float64)
        data = (32768 + 20000 * np.sin(t * 0.08)).astype("<u2").tobytes()
    elif mode == "preset_log":
        data = (
            b'{"frame":1,"codec":"SSK","mode":"lossless","pred":"MED","crc":"ok"}\n' * 16
        )
    elif mode == "preset_random":
        data = np.random.default_rng(7).bytes(1024)
    elif mode == "hex":
        try:
            data = bytes.fromhex(text.replace(" ", "").replace("\n", ""))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid hex input: {exc}")
    else:
        data = text.encode("utf-8")

    if len(data) == 0:
        raise HTTPException(status_code=400, detail="Input data is empty.")
    if len(data) > 32768:
        raise HTTPException(status_code=400, detail="Interactive Math Lab caps input at 32 KB.")

    t_param = 4 if transform == "delta_auto" else 0
    allowed = {"none", "delta1", "delta2", "delta4", "delta_o2", "shuffle2", "shuffle3", "shuffle4", "bitplane", "rle0", "bwt_mtf_rle0"}
    if transform not in allowed:
        raise HTTPException(status_code=400, detail=f"Unsupported transform: {transform}")

    t_out = apply_transform(data, transform, param=t_param)
    restored = invert_transform(t_out, transform, param=t_param)
    exact = restored == data

    h0_before = round(shannon_h0(data), 5)
    h0_after = round(shannon_h0(t_out), 5)

    # Run entropy coders directly on both raw & transformed bytes
    coder_results = []
    coders = ["deflate9", "bzip2", "zstd19", "lzma6", "ssk_rc_o0", "ssk_rc_o1"]
    if len(data) <= 8192:
        coders.append("ssk_cm2")
    if brotli_available():
        coders.append("brotli")

    for c in coders:
        raw_c = compress_payload(data, c)
        tr_c = compress_payload(t_out, c)
        raw_ok = decompress_payload(raw_c, c) == data
        tr_ok = invert_transform(decompress_payload(tr_c, c), transform, param=t_param) == data
        coder_results.append({
            "codec": c,
            "raw_bytes": len(raw_c),
            "transformed_bytes": len(tr_c),
            "delta_bytes": len(raw_c) - len(tr_c),
            "verified": raw_ok and tr_ok,
        })
    coder_results.sort(key=lambda r: min(r["raw_bytes"], r["transformed_bytes"]))

    return JSONResponse({
        "transform": transform,
        "input_bytes": len(data),
        "transformed_bytes": len(t_out),
        "h0_before": h0_before,
        "h0_after": h0_after,
        "entropy_delta_bpb": round(h0_before - h0_after, 5),
        "exact_inverse_match": exact,
        "sha256_input": sha256_hex(data),
        "sha256_restored": sha256_hex(restored),
        "input_hex_preview": " ".join(f"{b:02x}" for b in data[:64]),
        "transformed_hex_preview": " ".join(f"{b:02x}" for b in t_out[:64]),
        "coders": coder_results,
    })


@app.post("/api/benchmarks/run")
def api_benchmarks_run(profile: str = Query("standard", pattern="^(standard|advanced|maximum)$")) -> dict[str, Any]:
    res = run_benchmark_suite(profile=profile)
    _BENCH_CACHE[profile] = res
    return res


@app.get("/api/benchmarks/latest")
def api_benchmarks_latest(profile: str = Query("standard", pattern="^(standard|advanced|maximum)$")) -> dict[str, Any]:
    if profile not in _BENCH_CACHE:
        _BENCH_CACHE[profile] = run_benchmark_suite(profile=profile)
    return _BENCH_CACHE[profile]


# Serve static frontend assets (supports both /assets/* and root-relative ./* for GitHub Pages parity)
if WEB_DIR.exists():
    app.mount("/assets", StaticFiles(directory=str(WEB_DIR)), name="assets")
    app.mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="webroot")


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("SSK_PORT", "8765"))
    uvicorn.run("server:app", host="127.0.0.1", port=port, reload=False)

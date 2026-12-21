"""FFmpeg / FFprobe Integration Adapter for SSK.

Automatically detects system `ffmpeg` / `ffprobe` binaries when installed so SSK can
probe exotic codecs (ProRes, DNxHR, FFV1, HEVC, AV1, HDR metadata, multi-track audio &
subtitles) and benchmark against FFV1 / libx264 -qp 0 / libx265 lossless.
Falls back cleanly to OpenCV inspection when FFmpeg is absent.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Any

from ssk.media import inspect_video_file


def ffmpeg_status() -> dict[str, Any]:
    ff = shutil.which("ffmpeg")
    fp = shutil.which("ffprobe")
    return {
        "ffmpeg_available": bool(ff),
        "ffprobe_available": bool(fp),
        "ffmpeg_path": ff,
        "ffprobe_path": fp,
        "fallback": "OpenCV 5.0 (active)" if not fp else None,
    }


def probe_media(path: str) -> dict[str, Any]:
    fp = shutil.which("ffprobe")
    if fp:
        res = subprocess.run(
            [fp, "-v", "quiet", "-print_format", "json", "-show_format", "-show_streams", path],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode == 0:
            return {"engine": "ffprobe", "probe": json.loads(res.stdout)}
    return {"engine": "opencv_fallback", "probe": inspect_video_file(path)}

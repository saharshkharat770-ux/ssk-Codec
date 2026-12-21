# SSK — Absolute Lossless, Maximum-Compression Video Format & Studio

SSK is a proprietary lossless container format (`.ssk v1.0`), adaptive multi-algorithm compression engine, custom mathematical transform & range-coding suite, CLI tool, streaming encoder/decoder, and interactive web studio built around two non-negotiable rules:

1. **Absolute zero loss** — `Decode(Encode(x)) == x` and `SHA256(Original) == SHA256(Decoded)`.
2. **Maximum verified compression** — minimize total `.ssk` output size (including every header, index, dictionary, checksum, and trailer byte), strictly requiring `S_SSK < S_original` before accepting a result as smaller.

No lossy fallbacks, no quantization, no fabricated benchmarks.

## Architecture

```
d:\Files\ssk\
├── ssk/
│   ├── format.py          # .ssk v1.0 binary container writer, reader, CRC32C verifier & hex inspector
│   ├── checksums.py       # Castagnoli CRC32C, SHA-256 streaming & Merkle root
│   ├── entropy.py         # Shannon H0, Markov H1, lag autocorrelation & duplicate-block analysis
│   ├── rangecoder.py      # Custom 32-bit integer SSK-RC-O0, SSK-RC-O1 & SSK-CM2 context mixer
│   ├── transforms.py      # Delta-Stride, Delta-O2, ByteShuffle, BitPlane, RLE0, BWT+MTF+RLE0, RGB-G/YCoCg-R + MED/Paeth
│   ├── codecs.py          # Zstd (6..22 + btultra2 + train_dict), LZMA2, BZip2, Deflate, Brotli-11, SSK range coders
│   ├── optimizer.py       # Parallel multi-algorithm optimizer (Standard / Advanced / Maximum)
│   ├── verifier.py        # Multi-point SHA-256, byte-exact, pixel-exact & CRC32C verification gate
│   ├── media.py           # OpenCV metadata/frame extraction & deterministic test fixtures
│   ├── stream.py          # Bounded-RAM chunked streaming encoder/decoder with checkpoint/resume
│   └── benchmarks.py      # Live comparative benchmark runner (SSK vs ZIP/Deflate, BZip2, Zstd, LZMA2, Brotli, PNG)
├── integrations/
│   ├── vlc_demux_ssk.c    # Reference C VLC demuxer module source (requires C compiler + VLC SDK)
│   └── ffmpeg_ssk_adapter.py # FFmpeg/FFprobe auto-detect adapter with OpenCV fallback
├── web/                   # SSK Studio interactive web application
├── server.py              # FastAPI backend serving the API and static SSK Studio
├── cli.py                 # Command-line interface
├── docs/                  # Binary spec, math proofs, VLC/FFmpeg notes
└── tests/                 # Automated pytest suite
```

## Live Browser App (Zero Server Required)

The entire SSK v1.0 lossless engine (`web/ssk-engine.js`) runs **100% inside your browser** with binary-exact `.ssk` interoperability against the Python CLI:

- **Live Link:** https://saharshkharat770-ux.github.io/ssk-Codec/

## Deploy Full Python Backend (Optional)

Because SSK Studio runs a real Python 3.14 backend (`libzstd`, OpenCV, parallel chunked uploads, HTTP `Range 206` downloads, SHA-256 verification), deploy it as a Docker web service rather than static-only hosting:

- **Render (free tier ready):** Push this repo to GitHub → **New → Blueprint** → connect `ssk-Codec`. Render automatically reads `render.yaml` + `Dockerfile` and returns a live HTTPS URL.
- **Docker (any host / Railway / Fly.io):**
  ```bash
  docker build -t ssk-codec .
  docker run -p 8765:8765 ssk-codec
  ```

## Quick Start (Local)

Requires Python 3.14+ (uses stdlib PEP 784 `compression.zstd`), `numpy`, `opencv-python`, `fastapi`, `uvicorn`, `pytest`. Node.js 24+ is optionally used for Brotli-11.

```bash
# Run automated test suite
python -m pytest -v

# Start SSK Studio web server
python server.py
# Open http://127.0.0.1:8765

# CLI encode / decode / inspect / analyze / benchmark
python cli.py encode input.avi output.ssk --profile maximum
python cli.py encode huge.mkv output.ssk --stream --chunk-mb 8
python cli.py decode output.ssk restored.avi
python cli.py inspect output.ssk
python cli.py analyze input.mp4
python cli.py bench --profile advanced
```

## Honest Scope Notes

- All sizes, ratios, SHA-256 hashes, and timings reported by SSK Studio and `cli.py` are **measured live**.
- Already entropy-coded containers (e.g., H.264/HEVC/AV1 `.mp4` or CSPRNG data) hit Shannon's entropy limit; SSK's Condition B gate explicitly refuses to claim success when `S_SSK >= S_original`.
- `integrations/vlc_demux_ssk.c` is provided as architectural reference source. On hosts without GCC/Clang, VLC Plugin SDK, or FFmpeg/FFprobe, native VLC plugin compilation and FFV1/x264/x265 benchmarks are clearly marked unavailable rather than simulated.

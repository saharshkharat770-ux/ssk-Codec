# VLC Media Player & FFmpeg Integration

## Environment Status on This Host

| Component | Detected | Impact |
|---|---|---|
| Python 3.14.6 + PEP 784 `compression.zstd` | Yes | Native Zstd levels 6..22, `btultra2`, `train_dict` live |
| OpenCV 5.0 | Yes | Frame decoding & inspection active without FFmpeg |
| Node.js 24 (`node:zlib` Brotli) | Yes | Real Brotli-11 codec integrated |
| VLC Media Player (`C:\Program Files\VideoLAN\VLC\vlc.exe`) | Yes | Installed locally |
| FFmpeg / FFprobe | No | Exotic codec decode / FFV1 / lossless H.264/HEVC baselines unavailable |
| C/C++ compiler (`gcc`/`clang`/`cl`) & VLC Plugin SDK | No | `integrations/vlc_demux_ssk.c` cannot be compiled into a VLC plugin `.dll` on this host |
| Rust (`cargo`/`rustc`) | No | Pure Python + NumPy + libzstd/liblzma/libbz2/zlib engine active |

## Building the VLC Demuxer Plugin (on a machine with VLC SDK + C compiler)

```bash
cc -shared -fPIC -O2 integrations/vlc_demux_ssk.c -o libssk_demux_plugin.so \
   $(pkg-config --cflags --libs vlc-plugin libzstd liblzma zlib)
```

Note: `integrations/vlc_demux_ssk.c` is an architectural reference skeleton describing the exact demux lifecycle (`Open`, `Demux`, `Control`) matching `.ssk v1.0` headers and `SSIX` seeking. End-to-end VLC plugin playback has **not** yet been executed until compiled against the VLC SDK.

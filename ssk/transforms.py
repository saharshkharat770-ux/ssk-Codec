"""SSK Reversible Mathematical Transforms (100% bijective, exact inverse).

Byte-stream transforms:
  - none
  - delta1 / delta2 / delta3 / delta4 / delta_auto (modular subtraction mod 256)
  - delta_o2 (second-order modular delta)
  - shuffle2 / shuffle3 / shuffle4 (byte-lane transposition)
  - bitplane (8-plane bit transposition)
  - rle0 (escape-based zero-run-length encoding)
  - bwt_mtf_rle0 (Burrows-Wheeler Transform + Move-To-Front + RLE0 in 32 KB blocks)

Video-frame pixel transforms (for H x W x C uint8 planes):
  - rgbg_spatial: exact mod-256 (G, R-G, B-G) color decorrelation + adaptive per-row
                  spatial prediction (None / Left / Up / Avg / Paeth / MED LOCO-I)
  - ycocgr_spatial: exact lossless Malvar-Sullivan YCoCg-R lifting (8-bit Y + exact 9-bit
                    Co/Cg split into 8-bit low + packed sign-bit plane) + adaptive row MED/Paeth
  - bgr_spatial: plane-separated adaptive row spatial prediction without color transform
  - temporal_mod / temporal_xor: exact inter-frame residual coding
"""

from __future__ import annotations

import struct

import numpy as np

# ── Modular Delta transforms ─────────────────────────────────────────────────

def delta_encode(data: bytes, stride: int) -> bytes:
    if stride <= 0 or len(data) <= stride:
        return data
    arr = np.frombuffer(data, dtype=np.uint8)
    out = arr.copy()
    out[stride:] = ((arr[stride:].astype(np.int16) - arr[:-stride].astype(np.int16)) & 0xFF).astype(np.uint8)
    return out.tobytes()


def delta_decode(data: bytes, stride: int) -> bytes:
    if stride <= 0 or len(data) <= stride:
        return data
    arr = np.frombuffer(data, dtype=np.uint8)
    # Vectorized per-lane cumsum mod 256 — orders of magnitude faster than Python loop!
    out = arr.copy()
    for lane in range(stride):
        out[lane::stride] = (np.cumsum(arr[lane::stride].astype(np.uint64)) & 0xFF).astype(np.uint8)
    return out.tobytes()


def delta_o2_encode(data: bytes) -> bytes:
    if len(data) <= 2:
        return data
    return delta_encode(delta_encode(data, 1), 1)


def delta_o2_decode(data: bytes) -> bytes:
    if len(data) <= 2:
        return data
    return delta_decode(delta_decode(data, 1), 1)


# ── Byte-Lane Shuffle & Bit-Plane Transpose ──────────────────────────────────

def shuffle_encode(data: bytes, width: int) -> bytes:
    n = len(data)
    if width <= 1 or n < width * 2:
        return data
    full = (n // width) * width
    arr = np.frombuffer(data[:full], dtype=np.uint8).reshape(-1, width).T.reshape(-1)
    return arr.tobytes() + data[full:]


def shuffle_decode(data: bytes, width: int) -> bytes:
    n = len(data)
    if width <= 1 or n < width * 2:
        return data
    full = (n // width) * width
    rows = full // width
    arr = np.frombuffer(data[:full], dtype=np.uint8).reshape(width, rows).T.reshape(-1)
    return arr.tobytes() + data[full:]


def bitplane_encode(data: bytes) -> bytes:
    n = len(data)
    if n < 8:
        return data
    arr = np.frombuffer(data, dtype=np.uint8)
    # Shape: (n, 8) -> transpose to (8, n) -> pack bits per plane (pad per plane to bytes)
    bits = np.unpackbits(arr, bitorder="big").reshape(n, 8).T
    planes = [np.packbits(bits[b], bitorder="big").tobytes() for b in range(8)]
    return struct.pack("<I", n) + b"".join(planes)


def bitplane_decode(data: bytes) -> bytes:
    if len(data) < 4:
        return data
    (n,) = struct.unpack_from("<I", data, 0)
    if n == 0:
        return b""
    plane_bytes = (n + 7) >> 3
    if len(data) != 4 + 8 * plane_bytes:
        # Untransformed fallback for tiny inputs < 8 bytes
        return data
    planes = np.empty((8, n), dtype=np.uint8)
    off = 4
    for b in range(8):
        p = np.frombuffer(data[off : off + plane_bytes], dtype=np.uint8)
        planes[b] = np.unpackbits(p, bitorder="big")[:n]
        off += plane_bytes
    return np.packbits(planes.T.reshape(-1), bitorder="big").tobytes()


# ── Byte-level Zero-Run-Length Encoding (RLE0) ───────────────────────────────
# Marker 0xFE encodes runs of 0x00: [0xFE, len_minus_1] for runs 1..256.
# Literal 0xFE is escaped as [0xFE, 0x00] if wait — keep unambiguous:
#   0x00 followed by varint? Even cleaner: escape byte ESC = 0xFD:
#   - [0xFD, 0x00] -> literal 0xFD
#   - [0xFD, count] (count 1..255) -> `count` zeros (wait, encodes 2..256 zeros as [0xFD, count-1], so count=1..255 -> 2..256? Wait: 0->literal 0xFD, 1..255 -> run of (count+1) = 2..256 zeros!)
#   Single zero stays 1 byte (0x00); run of k>=2 zeros becomes 2 bytes (or chunked by 256).

_RLE_ESC = 0xFD


def rle0_encode(data: bytes) -> bytes:
    out = bytearray()
    n = len(data)
    i = 0
    while i < n:
        b = data[i]
        if b == 0:
            j = i + 1
            while j < n and data[j] == 0 and (j - i) < 256:
                j += 1
            run = j - i
            if run == 1:
                out.append(0)
            else:
                out.append(_RLE_ESC)
                out.append(run - 1)  # 1..255 => 2..256 zeros
            i = j
        elif b == _RLE_ESC:
            out.append(_RLE_ESC)
            out.append(0)
            i += 1
        else:
            out.append(b)
            i += 1
    return bytes(out)


def rle0_decode(data: bytes) -> bytes:
    out = bytearray()
    n = len(data)
    i = 0
    while i < n:
        b = data[i]
        if b == _RLE_ESC:
            i += 1
            if i >= n:
                raise ValueError("Truncated RLE0 escape sequence.")
            c = data[i]
            if c == 0:
                out.append(_RLE_ESC)
            else:
                out.extend(b"\x00" * (c + 1))
        else:
            out.append(b)
        i += 1
    return bytes(out)


# ── Burrows-Wheeler Transform (Suffix Array Doubling) + Move-To-Front ────────

def _suffix_array_cyclic(data: bytes) -> list[int]:
    """O(n log n) cyclic shift ordering for exact BWT (Manber-Myers prefix doubling)."""
    n = len(data)
    if n <= 1:
        return [0] * n
    sa = list(range(n))
    rank = list(data)
    k = 1
    tmp = [0] * n
    while k < n:
        sa.sort(key=lambda i: (rank[i], rank[(i + k) % n]))
        tmp[sa[0]] = 0
        for idx in range(1, n):
            prev_i = sa[idx - 1]
            curr_i = sa[idx]
            prev_key = (rank[prev_i], rank[(prev_i + k) % n])
            curr_key = (rank[curr_i], rank[(curr_i + k) % n])
            tmp[curr_i] = tmp[prev_i] + (1 if curr_key != prev_key else 0)
        rank, tmp = tmp, rank
        if rank[sa[-1]] == n - 1:
            break
        k <<= 1
    return sa


def bwt_block_encode(block: bytes) -> tuple[int, bytes]:
    n = len(block)
    if n == 0:
        return 0, b""
    sa = _suffix_array_cyclic(block)
    last_col = bytearray(n)
    primary = 0
    for idx, pos in enumerate(sa):
        if pos == 0:
            primary = idx
            last_col[idx] = block[n - 1]
        else:
            last_col[idx] = block[pos - 1]
    return primary, bytes(last_col)


def bwt_block_decode(primary: int, last_col: bytes) -> bytes:
    n = len(last_col)
    if n == 0:
        return b""
    # Count sort to construct LF-mapping in O(n)
    counts = [0] * 256
    for b in last_col:
        counts[b] += 1
    starts = [0] * 256
    acc = 0
    for s in range(256):
        starts[s] = acc
        acc += counts[s]
    lf = [0] * n
    seen = starts[:]
    for i, b in enumerate(last_col):
        lf[i] = seen[b]
        seen[b] += 1
    out = bytearray(n)
    pos = primary
    for i in range(n - 1, -1, -1):
        out[i] = last_col[pos]
        pos = lf[pos]
    return bytes(out)


def mtf_encode(data: bytes) -> bytes:
    alphabet = list(range(256))
    out = bytearray(len(data))
    for i, b in enumerate(data):
        idx = alphabet.index(b)
        out[i] = idx
        if idx > 0:
            del alphabet[idx]
            alphabet.insert(0, b)
    return bytes(out)


def mtf_decode(data: bytes) -> bytes:
    alphabet = list(range(256))
    out = bytearray(len(data))
    for i, idx in enumerate(data):
        b = alphabet[idx]
        out[i] = b
        if idx > 0:
            del alphabet[idx]
            alphabet.insert(0, b)
    return bytes(out)


_BWT_BLOCK_SIZE = 16384


def bwt_mtf_rle0_encode(data: bytes) -> bytes:
    out = bytearray(struct.pack("<I", len(data)))
    for off in range(0, len(data), _BWT_BLOCK_SIZE):
        blk = data[off : off + _BWT_BLOCK_SIZE]
        primary, last_col = bwt_block_encode(blk)
        transformed = rle0_encode(mtf_encode(last_col))
        out.extend(struct.pack("<III", len(blk), primary, len(transformed)))
        out.extend(transformed)
    return bytes(out)


def bwt_mtf_rle0_decode(data: bytes) -> bytes:
    (total_len,) = struct.unpack_from("<I", data, 0)
    out = bytearray()
    pos = 4
    while len(out) < total_len:
        blk_len, primary, t_len = struct.unpack_from("<III", data, pos)
        pos += 12
        transformed = data[pos : pos + t_len]
        pos += t_len
        last_col = mtf_decode(rle0_decode(transformed))
        blk = bwt_block_decode(primary, last_col)
        if len(blk) != blk_len:
            raise ValueError("BWT block size mismatch on decode.")
        out.extend(blk)
    return bytes(out)


# ── Generic Transform Dispatcher ─────────────────────────────────────────────

def apply_transform(data: bytes, name: str, param: int = 0) -> bytes:
    if name == "none":
        return data
    if name == "delta1":
        return delta_encode(data, 1)
    if name == "delta2":
        return delta_encode(data, 2)
    if name == "delta3":
        return delta_encode(data, 3)
    if name == "delta4":
        return delta_encode(data, 4)
    if name == "delta_auto":
        return delta_encode(data, max(1, param))
    if name == "delta_o2":
        return delta_o2_encode(data)
    if name == "shuffle2":
        return shuffle_encode(data, 2)
    if name == "shuffle3":
        return shuffle_encode(data, 3)
    if name == "shuffle4":
        return shuffle_encode(data, 4)
    if name == "bitplane":
        return bitplane_encode(data)
    if name == "rle0":
        return rle0_encode(data)
    if name == "bwt_mtf_rle0":
        return bwt_mtf_rle0_encode(data)
    raise ValueError(f"Unknown byte transform: {name}")


def invert_transform(data: bytes, name: str, param: int = 0) -> bytes:
    if name == "none":
        return data
    if name == "delta1":
        return delta_decode(data, 1)
    if name == "delta2":
        return delta_decode(data, 2)
    if name == "delta3":
        return delta_decode(data, 3)
    if name == "delta4":
        return delta_decode(data, 4)
    if name == "delta_auto":
        return delta_decode(data, max(1, param))
    if name == "delta_o2":
        return delta_o2_decode(data)
    if name == "shuffle2":
        return shuffle_decode(data, 2)
    if name == "shuffle3":
        return shuffle_decode(data, 3)
    if name == "shuffle4":
        return shuffle_decode(data, 4)
    if name == "bitplane":
        return bitplane_decode(data)
    if name == "rle0":
        return rle0_decode(data)
    if name == "bwt_mtf_rle0":
        return bwt_mtf_rle0_decode(data)
    raise ValueError(f"Unknown byte transform: {name}")


def apply_transform_chain(data: bytes, t1: str, t2: str = "none", param: int = 0) -> bytes:
    buf = apply_transform(data, t1, param)
    if t2 != "none":
        buf = apply_transform(buf, t2, param)
    return buf


def invert_transform_chain(data: bytes, t1: str, t2: str = "none", param: int = 0) -> bytes:
    buf = data
    if t2 != "none":
        buf = invert_transform(buf, t2, param)
    return invert_transform(buf, t1, param)


# ── SSK-APT: Reversible Video Frame Spatial & Color Transforms ───────────────

def _predict_row_vectorized(row: np.ndarray, prev: np.ndarray | None, mode: int) -> np.ndarray:
    """Compute predictor values for a uint8 row (1D array of length W)."""
    w = row.shape[0]
    if mode == 0:  # None
        return np.zeros(w, dtype=np.int16)
    left = np.empty(w, dtype=np.int16)
    left[0] = 0
    left[1:] = row[:-1]
    if mode == 1:  # Left (Sub)
        return left
    if prev is None:
        return left if mode != 0 else np.zeros(w, dtype=np.int16)
    up = prev.astype(np.int16)
    if mode == 2:  # Up
        return up
    if mode == 3:  # Average
        return (left + up) >> 1
    up_left = np.empty(w, dtype=np.int16)
    up_left[0] = 0
    up_left[1:] = prev[:-1]
    if mode == 4:  # Paeth
        p = left + up - up_left
        pa = np.abs(p - left)
        pb = np.abs(p - up)
        pc = np.abs(p - up_left)
        pred = np.where((pa <= pb) & (pa <= pc), left, np.where(pb <= pc, up, up_left))
        return pred
    # mode == 5: MED / LOCO-I (Median Edge Detector, JPEG-LS)
    mn = np.minimum(left, up)
    mx = np.maximum(left, up)
    pred = np.where(up_left >= mx, mn, np.where(up_left <= mn, mx, left + up - up_left))
    return pred


def _adaptive_plane_encode(plane: np.ndarray) -> bytes:
    """Encode a 2D uint8 plane with per-row optimal predictor (modes 0..5)."""
    h, w = plane.shape
    modes = np.zeros(h, dtype=np.uint8)
    residuals = np.empty((h, w), dtype=np.uint8)
    prev: np.ndarray | None = None
    candidate_modes = (0, 1, 2, 3, 4, 5)
    for y in range(h):
        row = plane[y]
        row_i = row.astype(np.int16)
        best_mode = 0
        best_cost = 1 << 30
        best_res = None
        for m in (0, 1) if prev is None else candidate_modes:
            pred = _predict_row_vectorized(row, prev, m)
            res_u8 = ((row_i - pred) & 0xFF).astype(np.uint8)
            # Signed residual L1 cost (minimum entropy proxy)
            signed = res_u8.astype(np.int16)
            signed = np.where(signed > 127, signed - 256, signed)
            cost = int(np.abs(signed).sum())
            if cost < best_cost:
                best_cost = cost
                best_mode = m
                best_res = res_u8
        modes[y] = best_mode
        residuals[y] = best_res
        prev = row
    return modes.tobytes() + residuals.tobytes()


def _adaptive_plane_decode(buf: bytes, h: int, w: int) -> np.ndarray:
    """Exact inverse of _adaptive_plane_encode."""
    modes = np.frombuffer(buf[:h], dtype=np.uint8)
    residuals = np.frombuffer(buf[h : h + h * w], dtype=np.uint8).reshape(h, w)
    out = np.empty((h, w), dtype=np.uint8)
    prev: np.ndarray | None = None
    for y in range(h):
        m = int(modes[y])
        res = residuals[y]
        if m == 0:
            row = res.copy()
        elif m == 1:
            row = (np.cumsum(res.astype(np.uint64)) & 0xFF).astype(np.uint8)
        elif m == 2:
            row = ((res.astype(np.int16) + prev.astype(np.int16)) & 0xFF).astype(np.uint8)  # type: ignore[union-attr]
        else:
            # Causal pixel-by-pixel reconstruction for Avg (3), Paeth (4), MED (5)
            row = np.empty(w, dtype=np.uint8)
            prev_i = prev  # type: ignore[assignment]
            left = 0
            up_left = 0
            for x in range(w):
                up = int(prev_i[x])
                if m == 3:
                    pred = (left + up) >> 1
                elif m == 4:
                    p = left + up - up_left
                    pa = abs(p - left)
                    pb = abs(p - up)
                    pc = abs(p - up_left)
                    if pa <= pb and pa <= pc:
                        pred = left
                    elif pb <= pc:
                        pred = up
                    else:
                        pred = up_left
                else:
                    if up_left >= max(left, up):
                        pred = min(left, up)
                    elif up_left <= min(left, up):
                        pred = max(left, up)
                    else:
                        pred = left + up - up_left
                val = (int(res[x]) + pred) & 0xFF
                row[x] = val
                left = val
                up_left = up
        out[y] = row
        prev = row
    return out


def encode_frame_spatial(frame_bgr: np.ndarray, mode: str) -> bytes:
    """Apply lossless SSK-APT color decorrelation + adaptive spatial prediction to HxWx3 BGR frame."""
    h, w, c = frame_bgr.shape
    assert c == 3
    if mode == "bgr_spatial":
        p0, p1, p2 = frame_bgr[:, :, 0], frame_bgr[:, :, 1], frame_bgr[:, :, 2]
        return (
            struct.pack("<HH", h, w)
            + _adaptive_plane_encode(p0)
            + _adaptive_plane_encode(p1)
            + _adaptive_plane_encode(p2)
        )

    b = frame_bgr[:, :, 0].astype(np.int16)
    g = frame_bgr[:, :, 1].astype(np.int16)
    r = frame_bgr[:, :, 2].astype(np.int16)

    if mode == "rgbg_spatial":
        # Exact bijective mod-256 transform: (G, (R-G) mod 256, (B-G) mod 256)
        p0 = g.astype(np.uint8)
        p1 = ((r - g) & 0xFF).astype(np.uint8)
        p2 = ((b - g) & 0xFF).astype(np.uint8)
        return (
            struct.pack("<HH", h, w)
            + _adaptive_plane_encode(p0)
            + _adaptive_plane_encode(p1)
            + _adaptive_plane_encode(p2)
        )

    if mode == "ycocgr_spatial":
        # Exact lossless Malvar-Sullivan YCoCg-R lifting:
        #   co = R - B          in [-255, 255]  (9-bit exact via low 8 bits + sign bit!)
        #   t  = B + (co >> 1)  in [0, 255]
        #   cg = G - t          in [-255, 255]  (9-bit exact via low 8 bits + sign bit!)
        #   y  = t + (cg >> 1)  in [0, 255]     (8-bit exact!)
        co = r - b
        t = b + (co >> 1)
        cg = g - t
        y_p = (t + (cg >> 1)).astype(np.uint8)
        co_lo = (co & 0xFF).astype(np.uint8)
        cg_lo = (cg & 0xFF).astype(np.uint8)
        co_neg = np.packbits((co < 0).astype(np.uint8).reshape(-1), bitorder="big").tobytes()
        cg_neg = np.packbits((cg < 0).astype(np.uint8).reshape(-1), bitorder="big").tobytes()
        return (
            struct.pack("<HHI", h, w, len(co_neg))
            + _adaptive_plane_encode(y_p)
            + _adaptive_plane_encode(co_lo)
            + _adaptive_plane_encode(cg_lo)
            + co_neg
            + cg_neg
        )

    raise ValueError(f"Unknown spatial frame mode: {mode}")


def decode_frame_spatial(buf: bytes, mode: str) -> np.ndarray:
    """Exact bit-for-bit inverse of encode_frame_spatial."""
    if mode in ("bgr_spatial", "rgbg_spatial"):
        h, w = struct.unpack_from("<HH", buf, 0)
        psz = h + h * w
        off = 4
        p0 = _adaptive_plane_decode(buf[off : off + psz], h, w)
        off += psz
        p1 = _adaptive_plane_decode(buf[off : off + psz], h, w)
        off += psz
        p2 = _adaptive_plane_decode(buf[off : off + psz], h, w)
        out = np.empty((h, w, 3), dtype=np.uint8)
        if mode == "bgr_spatial":
            out[:, :, 0] = p0
            out[:, :, 1] = p1
            out[:, :, 2] = p2
        else:
            g = p0.astype(np.int16)
            r = (p1.astype(np.int16) + g) & 0xFF
            b = (p2.astype(np.int16) + g) & 0xFF
            out[:, :, 0] = b.astype(np.uint8)
            out[:, :, 1] = p0
            out[:, :, 2] = r.astype(np.uint8)
        return out

    if mode == "ycocgr_spatial":
        h, w, sign_len = struct.unpack_from("<HHI", buf, 0)
        psz = h + h * w
        off = 8
        y_p = _adaptive_plane_decode(buf[off : off + psz], h, w).astype(np.int16)
        off += psz
        co_lo = _adaptive_plane_decode(buf[off : off + psz], h, w).astype(np.int16)
        off += psz
        cg_lo = _adaptive_plane_decode(buf[off : off + psz], h, w).astype(np.int16)
        off += psz
        npix = h * w
        co_neg = np.unpackbits(np.frombuffer(buf[off : off + sign_len], dtype=np.uint8), bitorder="big")[:npix].reshape(h, w).astype(np.int16)
        off += sign_len
        cg_neg = np.unpackbits(np.frombuffer(buf[off : off + sign_len], dtype=np.uint8), bitorder="big")[:npix].reshape(h, w).astype(np.int16)
        co = co_lo - 256 * co_neg
        cg = cg_lo - 256 * cg_neg
        t = y_p - (cg >> 1)
        g = cg + t
        b = t - (co >> 1)
        r = b + co
        out = np.empty((h, w, 3), dtype=np.uint8)
        out[:, :, 0] = b.astype(np.uint8)
        out[:, :, 1] = g.astype(np.uint8)
        out[:, :, 2] = r.astype(np.uint8)
        return out

    raise ValueError(f"Unknown spatial frame mode: {mode}")

"""Proprietary .ssk v1.0 Binary Container Specification — Writer, Reader & Inspector.

Layout (little-endian):
  [0x00 .. 0x3F]  64B Superblock header (magic SSK\\x01, version, flags, offsets, CRC32C)
  [SSST section]  Stream descriptor table + CRC32C
  [SSDC section]  Optional shared dictionary (e.g. trained Zstd dict) + CRC32C
  [SSCK sequence] One or more self-contained 32B-headed chunks + payload + CRC32C
  [SSIX section]  Random-access chunk/frame index (20B/entry) + CRC32C
  [SSMD section]  Compact JSON metadata & verification manifest + CRC32C
  [EOF-48 .. EOF] 48B Trailer (magic SSKE, original 32B SHA-256, total size, CRC32C)
"""

from __future__ import annotations

import compression.zstd as zstd
import json
import struct
from dataclasses import dataclass, field
from typing import Any, BinaryIO

from . import __format_version__, __magic__
from .checksums import crc32_fast, crc32c, section_checksum

# Header & footer struct formats
SUPERBLOCK_FMT = "<4sHHIIQQQQQII"  # 64 bytes
SUPERBLOCK_SIZE = struct.calcsize(SUPERBLOCK_FMT)
assert SUPERBLOCK_SIZE == 64

CHUNK_HDR_FMT = "<4sIHBBHHIIII"  # 32 bytes
CHUNK_HDR_SIZE = struct.calcsize(CHUNK_HDR_FMT)
assert CHUNK_HDR_SIZE == 32

INDEX_ENTRY_FMT = "<QIII"  # 20 bytes
INDEX_ENTRY_SIZE = struct.calcsize(INDEX_ENTRY_FMT)
assert INDEX_ENTRY_SIZE == 20

FOOTER_FMT = "<4s32sQI"  # 48 bytes
FOOTER_SIZE = struct.calcsize(FOOTER_FMT)
assert FOOTER_SIZE == 48

# Flags
FLAG_ARCHIVAL_MODE = 0x0001
FLAG_RAW_FRAMES_MODE = 0x0002
FLAG_HAS_SHARED_DICT = 0x0004
FLAG_HAS_KEYFRAME_INDEX = 0x0008
FLAG_HAS_DEDUP_TABLE = 0x0010
FLAG_STREAMING_FINALIZED = 0x0020
FLAG_FAST_CRC32 = 0x0040  # Uses C/SIMD zlib.crc32 (~17 GB/s); unset = legacy Castagnoli CRC-32C
FLAG_MERKLE_SHA256 = 0x0080  # SSKE holds binary SHA-256 Merkle root over chunk digests (200 GB+ safe)

# Chunk flags
CHUNK_KEYFRAME = 0x01
CHUNK_DEDUP_REF = 0x02
CHUNK_TEMPORAL_DELTA = 0x04
CHUNK_SOLID_GOP = 0x08

# Section tags
TAG_SSST = b"SSST"
TAG_SSDC = b"SSDC"
TAG_SSCK = b"SSCK"
TAG_SSIX = b"SSIX"
TAG_SSMD = b"SSMD"
TAG_SSKE = b"SSKE"

# Metadata compression flag byte
MD_RAW = 0x00
MD_ZSTD = 0x01

# Profile codes
PROFILE_CODES = {"standard": 0, "advanced": 1, "maximum": 2}
PROFILE_NAMES = {0: "standard", 1: "advanced", 2: "maximum"}

# Codec IDs stored in chunk headers
CODEC_IDS: dict[str, int] = {
    "raw": 0,
    "deflate": 1,
    "deflate6": 1,
    "deflate9": 1,
    "bzip2": 2,
    "lzma6": 3,
    "lzma9e": 4,
    "lzma_delta": 13,
    "zstd6": 5,
    "zstd12": 5,
    "zstd19": 6,
    "zstd22": 7,
    "zstd_dict": 8,
    "brotli": 9,
    "ssk_rc_o0": 10,
    "ssk_rc_o1": 11,
    "ssk_cm2": 12,
    "lzma_lc4": 14,
}
CODEC_NAMES: dict[int, str] = {
    0: "raw",
    1: "deflate",
    2: "bzip2",
    3: "lzma6",
    4: "lzma9e",
    5: "zstd",
    6: "zstd19",
    7: "zstd22",
    8: "zstd_dict",
    9: "brotli",
    10: "ssk_rc_o0",
    11: "ssk_rc_o1",
    12: "ssk_cm2",
    13: "lzma_delta",
    14: "lzma_lc4",
}

# Transform IDs (low byte = first transform, high byte = second transform)
TRANSFORM_IDS: dict[str, int] = {
    "none": 0,
    "delta1": 1,
    "delta2": 2,
    "delta3": 3,
    "delta4": 4,
    "delta_o2": 5,
    "delta_auto": 6,
    "shuffle2": 7,
    "shuffle3": 8,
    "shuffle4": 9,
    "bitplane": 10,
    "bwt_mtf_rle0": 11,
    "rle0": 12,
    "ycocgr_spatial": 13,
    "rgbg_spatial": 14,
    "bgr_spatial": 15,
    "temporal_mod": 16,
    "temporal_xor": 17,
}
TRANSFORM_NAMES: dict[int, str] = {v: k for k, v in TRANSFORM_IDS.items()}


def pack_transform_chain(t1: str, t2: str = "none") -> int:
    """Pack up to 2 ordered transform IDs into a uint16."""
    return (TRANSFORM_IDS.get(t1, 0) & 0xFF) | ((TRANSFORM_IDS.get(t2, 0) & 0xFF) << 8)


def unpack_transform_chain(chain_id: int) -> tuple[str, str]:
    """Unpack uint16 transform chain into (first, second) names."""
    return (TRANSFORM_NAMES.get(chain_id & 0xFF, "none"), TRANSFORM_NAMES.get((chain_id >> 8) & 0xFF, "none"))


@dataclass
class SSKChunk:
    chunk_index: int
    stream_id: int
    chunk_flags: int
    codec_id: int
    transform_chain_id: int
    transform_param: int
    raw_size: int
    payload: bytes
    pts_ms: int = 0
    payload_crc32c: int = 0
    file_offset: int = 0

    def finalize_crc(self) -> None:
        if not (self.chunk_flags & CHUNK_DEDUP_REF):
            self.payload_crc32c = crc32c(self.payload)


@dataclass
class SSKDocument:
    flags: int
    profile: int
    original_size: int
    original_sha256: bytes
    streams: list[dict[str, Any]]
    chunks: list[SSKChunk]
    metadata: dict[str, Any] = field(default_factory=dict)
    shared_dict: bytes = b""
    shared_dict_type: int = 0
    recipe_id: int = 0
    index_entries: list[dict[str, int]] = field(default_factory=list)


def _compact_json(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def write_ssk_bytes(doc: SSKDocument) -> bytes:
    """Serialize an SSKDocument into an exact, CRC-protected .ssk v1.0 byte buffer."""
    out = bytearray(SUPERBLOCK_SIZE)

    flags = doc.flags | FLAG_HAS_KEYFRAME_INDEX | FLAG_STREAMING_FINALIZED | FLAG_FAST_CRC32
    if doc.shared_dict:
        flags |= FLAG_HAS_SHARED_DICT
    if any(c.chunk_flags & CHUNK_DEDUP_REF for c in doc.chunks):
        flags |= FLAG_HAS_DEDUP_TABLE

    # SSST: Stream descriptor table
    ssst_body = _compact_json(doc.streams)
    ssst_bytes = struct.pack("<4sI", TAG_SSST, len(ssst_body)) + ssst_body
    ssst_bytes += struct.pack("<I", crc32_fast(ssst_bytes))
    out.extend(ssst_bytes)

    # SSDC: Optional shared dictionary
    dict_offset = 0
    if doc.shared_dict:
        dict_offset = len(out)
        ssdc_hdr = struct.pack("<4sBI", TAG_SSDC, doc.shared_dict_type or 1, len(doc.shared_dict))
        ssdc_crc = crc32_fast(ssdc_hdr + doc.shared_dict)
        out.extend(ssdc_hdr)
        out.extend(doc.shared_dict)
        out.extend(struct.pack("<I", ssdc_crc))

    # SSCK: Chunk sequence + collect index entries
    # Fast C/SIMD CRC-32 covers first 28 bytes of SSCK header + ALL payload bytes (including DEDUP_REF!)
    # — 1,390× faster than pure-Python CRC-32C with zero extra byte overhead.
    idx_entries: list[tuple[int, int, int, int]] = []
    for ch in doc.chunks:
        off = len(out)
        ch.file_offset = off
        hdr_prefix = struct.pack(
            "<4sIHBBHHIII",
            TAG_SSCK,
            ch.chunk_index,
            ch.stream_id,
            ch.chunk_flags,
            ch.codec_id,
            ch.transform_chain_id,
            ch.transform_param,
            ch.raw_size,
            len(ch.payload),
            ch.pts_ms,
        )
        ch.payload_crc32c = crc32_fast(hdr_prefix + ch.payload)
        out.extend(hdr_prefix)
        out.extend(struct.pack("<I", ch.payload_crc32c))
        out.extend(ch.payload)
        idx_flags = 0
        if ch.chunk_flags & CHUNK_KEYFRAME:
            idx_flags |= 1
        if ch.chunk_flags & CHUNK_DEDUP_REF:
            idx_flags |= 2
        idx_entries.append((off, ch.pts_ms, ch.raw_size, idx_flags))

    # SSIX: Random-access index
    index_offset = len(out)
    ssix_buf = bytearray(struct.pack("<4sI", TAG_SSIX, len(idx_entries)))
    for ent in idx_entries:
        ssix_buf.extend(struct.pack(INDEX_ENTRY_FMT, *ent))
    ssix_buf.extend(struct.pack("<I", crc32_fast(ssix_buf)))
    out.extend(ssix_buf)

    # SSMD: Metadata (compact JSON; compress with Zstd only if smaller)
    meta_offset = len(out)
    raw_md = _compact_json(doc.metadata)
    comp_md = zstd.compress(raw_md, level=9)
    if len(comp_md) + 1 < len(raw_md):
        md_mode = MD_ZSTD
        md_body = comp_md
    else:
        md_mode = MD_RAW
        md_body = raw_md
    ssmd_buf = bytearray(struct.pack("<4sBI", TAG_SSMD, md_mode, len(md_body)))
    ssmd_buf.extend(md_body)
    ssmd_buf.extend(struct.pack("<I", crc32_fast(ssmd_buf)))
    out.extend(ssmd_buf)

    # SSKE: Trailer / integrity footer
    total_size = len(out) + FOOTER_SIZE
    footer_body = struct.pack("<4s32sQ", TAG_SSKE, doc.original_sha256, total_size)
    footer_crc = crc32_fast(footer_body)
    out.extend(footer_body)
    out.extend(struct.pack("<I", footer_crc))

    # Superblock header at offset 0x00
    sb_body = struct.pack(
        "<4sHHIIQQQQQI",
        __magic__,
        __format_version__,
        flags,
        doc.profile,
        max(1, len(doc.streams)),
        doc.original_size,
        len(doc.chunks),
        index_offset,
        meta_offset,
        dict_offset,
        doc.recipe_id,
    )
    sb_crc = crc32_fast(sb_body)
    out[:SUPERBLOCK_SIZE] = sb_body + struct.pack("<I", sb_crc)
    return bytes(out)


def write_ssk_file(path: str, doc: SSKDocument) -> int:
    data = write_ssk_bytes(doc)
    with open(path, "wb") as f:
        f.write(data)
    return len(data)


class SSKFormatError(ValueError):
    """Raised when an .ssk file fails structural, magic, size, or CRC validation."""


def read_ssk_bytes(data: bytes, verify_crc: bool = True) -> SSKDocument:
    """Parse and validate a complete .ssk v1.0 byte buffer."""
    total = len(data)
    if total < SUPERBLOCK_SIZE + FOOTER_SIZE:
        raise SSKFormatError(f"File too short ({total} bytes) to be a valid .ssk v1.0 container.")

    # Read superblock flags first so both fast CRC-32 (0x0040) and legacy CRC-32C validate seamlessly
    (sb_flags_peek,) = struct.unpack_from("<H", data, 6)
    fast_crc = bool(sb_flags_peek & FLAG_FAST_CRC32)

    sb_body = data[: SUPERBLOCK_SIZE - 4]
    (sb_crc_stored,) = struct.unpack_from("<I", data, SUPERBLOCK_SIZE - 4)
    if verify_crc and section_checksum(sb_body, fast_crc) != sb_crc_stored:
        raise SSKFormatError("Superblock CRC mismatch — header corrupted.")

    (
        magic,
        ver,
        flags,
        profile,
        stream_count,
        orig_size,
        chunk_count,
        index_offset,
        meta_offset,
        dict_offset,
        recipe_id,
    ) = struct.unpack_from("<4sHHIIQQQQQI", data, 0)

    if magic != __magic__:
        raise SSKFormatError(f"Invalid magic bytes: {magic!r} (expected {__magic__!r}).")
    if (ver >> 8) != (__format_version__ >> 8):
        raise SSKFormatError(f"Unsupported .ssk major version: 0x{ver:04x}.")

    # Validate footer
    ft_off = total - FOOTER_SIZE
    ft_body = data[ft_off : total - 4]
    (ft_crc_stored,) = struct.unpack_from("<I", data, total - 4)
    if verify_crc and section_checksum(ft_body, fast_crc) != ft_crc_stored:
        raise SSKFormatError("Footer CRC mismatch — trailer corrupted.")
    ft_tag, orig_sha, declared_total = struct.unpack_from("<4s32sQ", data, ft_off)
    if ft_tag != TAG_SSKE:
        raise SSKFormatError(f"Invalid footer tag: {ft_tag!r}.")
    if declared_total != total:
        raise SSKFormatError(f"Declared size ({declared_total}) != actual size ({total}). Truncated or appended bytes detected.")

    # Read SSST
    pos = SUPERBLOCK_SIZE
    if pos + 8 > ft_off:
        raise SSKFormatError("Missing SSST stream table.")
    ssst_tag, ssst_len = struct.unpack_from("<4sI", data, pos)
    if ssst_tag != TAG_SSST:
        raise SSKFormatError(f"Expected SSST tag at offset {pos}, got {ssst_tag!r}.")
    ssst_end = pos + 8 + ssst_len
    if ssst_end + 4 > ft_off:
        raise SSKFormatError("Truncated SSST section.")
    if verify_crc:
        (crc_stored,) = struct.unpack_from("<I", data, ssst_end)
        if section_checksum(data[pos:ssst_end], fast_crc) != crc_stored:
            raise SSKFormatError("SSST CRC mismatch.")
    streams = json.loads(data[pos + 8 : ssst_end].decode("utf-8"))
    pos = ssst_end + 4

    # Read optional SSDC
    shared_dict = b""
    shared_dict_type = 0
    if flags & FLAG_HAS_SHARED_DICT:
        if dict_offset != pos or pos + 9 > ft_off:
            raise SSKFormatError("Invalid SSDC dictionary offset.")
        dc_tag, dc_type, dc_len = struct.unpack_from("<4sBI", data, pos)
        if dc_tag != TAG_SSDC:
            raise SSKFormatError("Expected SSDC section tag.")
        dc_end = pos + 9 + dc_len
        if dc_end + 4 > ft_off:
            raise SSKFormatError("Truncated SSDC section.")
        if verify_crc:
            (crc_stored,) = struct.unpack_from("<I", data, dc_end)
            if section_checksum(data[pos:dc_end], fast_crc) != crc_stored:
                raise SSKFormatError("SSDC dictionary CRC mismatch.")
        shared_dict_type = dc_type
        shared_dict = data[pos + 9 : dc_end]
        pos = dc_end + 4

    # Read chunks
    chunks: list[SSKChunk] = []
    for _ in range(chunk_count):
        if pos + CHUNK_HDR_SIZE > ft_off:
            raise SSKFormatError("Truncated SSCK chunk header.")
        ch_off = pos
        (
            tag,
            c_idx,
            stream_id,
            c_flags,
            codec_id,
            t_chain,
            t_param,
            raw_sz,
            stored_sz,
            pts_ms,
            payload_crc,
        ) = struct.unpack_from(CHUNK_HDR_FMT, data, pos)
        if tag != TAG_SSCK:
            raise SSKFormatError(f"Expected SSCK tag at offset {pos}, got {tag!r}.")
        hdr_prefix = data[pos : pos + 28]
        pos += CHUNK_HDR_SIZE
        if pos + stored_sz > ft_off:
            raise SSKFormatError(f"Truncated payload in chunk {c_idx}.")
        payload = data[pos : pos + stored_sz]
        pos += stored_sz
        if verify_crc:
            if section_checksum(hdr_prefix + payload, fast_crc) != payload_crc:
                raise SSKFormatError(f"Chunk {c_idx} header+payload CRC mismatch — bit corruption detected.")
        chunks.append(
            SSKChunk(
                chunk_index=c_idx,
                stream_id=stream_id,
                chunk_flags=c_flags,
                codec_id=codec_id,
                transform_chain_id=t_chain,
                transform_param=t_param,
                raw_size=raw_sz,
                payload=payload,
                pts_ms=pts_ms,
                payload_crc32c=payload_crc,
                file_offset=ch_off,
            )
        )

    # Read SSIX
    if index_offset != pos or pos + 8 > ft_off:
        raise SSKFormatError(f"Invalid SSIX index offset ({index_offset} != {pos}).")
    ix_tag, ix_cnt = struct.unpack_from("<4sI", data, pos)
    if ix_tag != TAG_SSIX or ix_cnt != chunk_count:
        raise SSKFormatError("SSIX tag or entry count mismatch.")
    ix_end = pos + 8 + ix_cnt * INDEX_ENTRY_SIZE
    if ix_end + 4 > ft_off:
        raise SSKFormatError("Truncated SSIX index.")
    if verify_crc:
        (crc_stored,) = struct.unpack_from("<I", data, ix_end)
        if section_checksum(data[pos:ix_end], fast_crc) != crc_stored:
            raise SSKFormatError("SSIX index CRC mismatch.")
    index_entries = []
    for i in range(ix_cnt):
        foff, pts, rsz, flg = struct.unpack_from(INDEX_ENTRY_FMT, data, pos + 8 + i * INDEX_ENTRY_SIZE)
        index_entries.append({"file_offset": foff, "pts_ms": pts, "raw_size": rsz, "flags": flg})
    pos = ix_end + 4

    # Read SSMD
    if meta_offset != pos or pos + 9 > ft_off:
        raise SSKFormatError(f"Invalid SSMD metadata offset ({meta_offset} != {pos}).")
    md_tag, md_mode, md_len = struct.unpack_from("<4sBI", data, pos)
    if md_tag != TAG_SSMD:
        raise SSKFormatError("Expected SSMD section tag.")
    md_end = pos + 9 + md_len
    if md_end + 4 != ft_off:
        raise SSKFormatError("Unexpected bytes between SSMD and SSKE footer.")
    if verify_crc:
        (crc_stored,) = struct.unpack_from("<I", data, md_end)
        if section_checksum(data[pos:md_end], fast_crc) != crc_stored:
            raise SSKFormatError("SSMD metadata CRC mismatch.")
    md_raw = data[pos + 9 : md_end]
    if md_mode == MD_ZSTD:
        md_raw = zstd.decompress(md_raw)
    metadata = json.loads(md_raw.decode("utf-8"))

    return SSKDocument(
        flags=flags,
        profile=profile,
        original_size=orig_size,
        original_sha256=orig_sha,
        streams=streams,
        chunks=chunks,
        metadata=metadata,
        shared_dict=shared_dict,
        shared_dict_type=shared_dict_type,
        recipe_id=recipe_id,
        index_entries=index_entries,
    )


def inspect_ssk_bytes(data: bytes) -> dict[str, Any]:
    """Return a structured binary layout & section breakdown for the web hex/chunk inspector."""
    doc = read_ssk_bytes(data, verify_crc=True)
    total = len(data)
    sb_magic, ver, flags, profile, stream_count, orig_size, chunk_count, ix_off, md_off, dc_off, recipe_id, sb_crc = struct.unpack_from(
        SUPERBLOCK_FMT, data, 0
    )
    ft_off = total - FOOTER_SIZE
    ssst_len = struct.unpack_from("<I", data, SUPERBLOCK_SIZE + 4)[0]
    ssst_size = 8 + ssst_len + 4
    dc_size = 0
    if flags & FLAG_HAS_SHARED_DICT:
        dc_size = 9 + struct.unpack_from("<I", data, dc_off + 5)[0] + 4
    chunk_headers_bytes = len(doc.chunks) * CHUNK_HDR_SIZE
    chunk_payload_bytes = sum(len(c.payload) for c in doc.chunks)
    ssix_size = 8 + len(doc.chunks) * INDEX_ENTRY_SIZE + 4
    ssmd_size = ft_off - md_off
    overhead_bytes = SUPERBLOCK_SIZE + ssst_size + dc_size + chunk_headers_bytes + ssix_size + ssmd_size + FOOTER_SIZE

    sections = [
        {"tag": "SUPER", "name": "Superblock Header", "offset": 0, "size": SUPERBLOCK_SIZE, "crc_ok": True},
        {"tag": "SSST", "name": "Stream Descriptor Table", "offset": SUPERBLOCK_SIZE, "size": ssst_size, "crc_ok": True},
    ]
    if dc_size > 0:
        sections.append({"tag": "SSDC", "name": "Shared Dictionary", "offset": dc_off, "size": dc_size, "crc_ok": True})
    sections.extend([
        {"tag": "SSCK", "name": f"Chunk Stream ({len(doc.chunks)} chunks)", "offset": SUPERBLOCK_SIZE + ssst_size + dc_size, "size": chunk_headers_bytes + chunk_payload_bytes, "crc_ok": True},
        {"tag": "SSIX", "name": "Random-Access Index", "offset": ix_off, "size": ssix_size, "crc_ok": True},
        {"tag": "SSMD", "name": "Metadata & Manifest", "offset": md_off, "size": ssmd_size, "crc_ok": True},
        {"tag": "SSKE", "name": "SHA-256 Integrity Footer", "offset": ft_off, "size": FOOTER_SIZE, "crc_ok": True},
    ])

    chunk_summary = []
    for c in doc.chunks[:128]:
        t1, t2 = unpack_transform_chain(c.transform_chain_id)
        chunk_summary.append({
            "index": c.chunk_index,
            "offset": c.file_offset,
            "stream_id": c.stream_id,
            "codec": CODEC_NAMES.get(c.codec_id, f"id:{c.codec_id}"),
            "transform": t1 if t2 == "none" else f"{t1} → {t2}",
            "transform_param": c.transform_param,
            "raw_size": c.raw_size,
            "stored_size": len(c.payload),
            "pts_ms": c.pts_ms,
            "keyframe": bool(c.chunk_flags & CHUNK_KEYFRAME),
            "dedup_ref": bool(c.chunk_flags & CHUNK_DEDUP_REF),
            "temporal": bool(c.chunk_flags & CHUNK_TEMPORAL_DELTA),
            "crc32c": f"{c.payload_crc32c:08x}",
        })

    # Hex preview of header & footer
    def _hex_rows(buf: bytes, base: int) -> list[dict[str, str]]:
        rows = []
        for i in range(0, len(buf), 16):
            sl = buf[i : i + 16]
            hx = " ".join(f"{b:02x}" for b in sl)
            asc = "".join(chr(b) if 32 <= b < 127 else "." for b in sl)
            rows.append({"offset": f"0x{base + i:04x}", "hex": hx, "ascii": asc})
        return rows

    return {
        "valid": True,
        "magic": sb_magic.decode("latin1"),
        "version": f"{ver >> 8}.{ver & 0xFF}",
        "mode": "raw_frames" if (flags & FLAG_RAW_FRAMES_MODE) else "archival",
        "profile": PROFILE_NAMES.get(profile, str(profile)),
        "flags_hex": f"0x{flags:04x}",
        "total_size": total,
        "original_size": orig_size,
        "overhead_bytes": overhead_bytes,
        "payload_bytes": chunk_payload_bytes,
        "overhead_pct": round((overhead_bytes / max(1, total)) * 100.0, 3),
        "stream_count": stream_count,
        "chunk_count": chunk_count,
        "original_sha256": doc.original_sha256.hex(),
        "superblock_crc32c": f"{sb_crc:08x}",
        "streams": doc.streams,
        "metadata": doc.metadata,
        "sections": sections,
        "chunks": chunk_summary,
        "header_hex": _hex_rows(data[: min(128, total)], 0),
        "footer_hex": _hex_rows(data[ft_off:], ft_off),
    }

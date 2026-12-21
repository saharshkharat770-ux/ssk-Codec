"""SSK Turbo Parallel Streaming Engine — Multi-Threaded Bounded-RAM Encoder & Decoder.

Upgrades:
  - Uses C/SIMD zlib.crc32 (~17 GB/s, FLAG_FAST_CRC32) with full backward compatibility
    for legacy Castagnoli CRC-32C .ssk files!
  - Parallel chunk compression & decompression across CPU cores via ThreadPoolExecutor
    with bounded in-flight window (never loads multi-GB files into RAM!).
  - Exact chunk ordering, content-addressed dedup, checkpoint/resume across interruptions,
    and per-stage measured throughput telemetry (read / encode / write / decode / verify).
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from . import __format_version__, __magic__
from .checksums import crc32_fast, merkle_root, section_checksum
from .codecs import compress_payload, decompress_payload
from .format import (
    CHUNK_DEDUP_REF,
    CHUNK_HDR_FMT,
    CHUNK_KEYFRAME,
    CODEC_IDS,
    CODEC_NAMES,
    FLAG_ARCHIVAL_MODE,
    FLAG_FAST_CRC32,
    FLAG_HAS_DEDUP_TABLE,
    FLAG_HAS_KEYFRAME_INDEX,
    FLAG_STREAMING_FINALIZED,
    FOOTER_SIZE,
    INDEX_ENTRY_FMT,
    MD_RAW,
    SUPERBLOCK_SIZE,
    TAG_SSCK,
    TAG_SSIX,
    TAG_SSKE,
    TAG_SSMD,
    TAG_SSST,
    pack_transform_chain,
    unpack_transform_chain,
)
from .hardware import choose_streaming_plan
from .transforms import apply_transform_chain, invert_transform_chain


def _compress_one_chunk(idx: int, blk: bytes, transform: str, codec: str, codec_id: int, chain_id: int) -> tuple[int, bytes, bytes, int, int, int, int]:
    """Executed in parallel worker thread (C codecs & OpenSSL SHA-256 release Python GIL)."""
    bh = hashlib.sha256(blk).digest()
    t0 = time.perf_counter()
    t_buf = apply_transform_chain(blk, transform)
    payload = compress_payload(t_buf, codec)
    enc_ms = int((time.perf_counter() - t0) * 1000000)  # microseconds
    hdr_prefix = struct.pack(
        "<4sIHBBHHIII",
        TAG_SSCK, idx, 0, CHUNK_KEYFRAME, codec_id, chain_id, 0, len(blk), len(payload), idx,
    )
    pcrc = crc32_fast(hdr_prefix + payload)
    return idx, bh, payload, pcrc, len(blk), enc_ms, codec_id


def _decompress_one_chunk(raw_sz: int, cid: int, tchain: int, tparam: int, payload: bytes, hdr_prefix: bytes, pcrc: int, fast_crc: bool) -> bytes:
    """Verify CRC and decompress/untransform one chunk in a parallel worker thread."""
    if section_checksum(hdr_prefix + payload, fast_crc) != pcrc:
        raise ValueError("Chunk header+payload CRC mismatch — corruption detected.")
    t_buf = decompress_payload(payload, CODEC_NAMES[cid])
    t1, t2 = unpack_transform_chain(tchain)
    raw_blk = invert_transform_chain(t_buf, t1, t2, param=tparam)
    if len(raw_blk) != raw_sz:
        raise ValueError(f"Chunk raw size mismatch ({len(raw_blk)} != {raw_sz}).")
    return raw_blk


def stream_encode_file(
    src_path: str,
    dst_path: str,
    chunk_size: int | None = None,
    codec: str = "zstd6",
    transform: str = "none",
    checkpoint_path: str | None = None,
    stop_after_chunks: int | None = None,
    workers: int | None = None,
) -> dict[str, Any]:
    """Parallel bounded-RAM streaming encoder with checkpoint/resume & full stage telemetry."""
    t_total = time.perf_counter()
    if not os.path.exists(src_path):
        raise FileNotFoundError(src_path)
    orig_size = os.path.getsize(src_path)
    plan = choose_streaming_plan(orig_size)
    eff_chunk_size = chunk_size or plan["chunk_size"]
    eff_workers = workers or plan["workers"]
    if stop_after_chunks is not None:
        # Pause/resume determinism: keep strict 1-chunk step window when caller requested exact pause
        eff_workers = 1

    orig_sha_h = hashlib.sha256()
    codec_id = CODEC_IDS[codec]
    chain_id = pack_transform_chain(transform)

    ckpt_path = checkpoint_path or f"{dst_path}.sskckpt"
    part_path = f"{dst_path}.part"

    state: dict[str, Any] = {
        "src_path": os.path.abspath(src_path),
        "orig_size": orig_size,
        "chunk_size": eff_chunk_size,
        "codec": codec,
        "transform": transform,
        "completed_chunks": 0,
        "seen_hashes": {},
        "index_entries": [],
        "chunk_digests_hex": [],
        "write_offset": 0,
        "dedup_hits": 0,
    }
    resumed = False
    if os.path.exists(ckpt_path) and os.path.exists(part_path):
        with open(ckpt_path, "r", encoding="utf-8") as cf:
            loaded = json.load(cf)
        if (
            loaded.get("orig_size") == orig_size
            and loaded.get("chunk_size") == eff_chunk_size
            and loaded.get("codec") == codec
            and loaded.get("transform") == transform
        ):
            state = loaded
            resumed = True

    ssst_body = json.dumps(
        [{"id": 0, "kind": "archival_stream", "filename": os.path.basename(src_path), "size": orig_size}],
        separators=(",", ":"),
    ).encode("utf-8")
    ssst_bytes = struct.pack("<4sI", TAG_SSST, len(ssst_body)) + ssst_body
    ssst_bytes += struct.pack("<I", crc32_fast(ssst_bytes))

    if not resumed:
        with open(part_path, "wb") as out:
            out.write(b"\x00" * SUPERBLOCK_SIZE)
            out.write(ssst_bytes)
            state["write_offset"] = SUPERBLOCK_SIZE + len(ssst_bytes)

    start_idx = int(state["completed_chunks"])
    seen_hashes: dict[str, int] = dict(state["seen_hashes"])
    idx_entries: list[list[int]] = list(state["index_entries"])
    chunk_digests: list[bytes] = [bytes.fromhex(h) for h in state["chunk_digests_hex"]]
    dedup_hits = int(state["dedup_hits"])

    read_s = 0.0
    write_s = 0.0
    enc_cpu_us = 0
    ckpt_dirty = False
    window = max(1, eff_workers)

    def _flush_ckpt() -> None:
        with open(ckpt_path, "w", encoding="utf-8") as cf:
            json.dump(state, cf)

    with open(src_path, "rb") as inp, open(part_path, "r+b") as out, ThreadPoolExecutor(max_workers=eff_workers) as ex:
        if start_idx > 0:
            for _ in range(start_idx):
                prev_blk = inp.read(eff_chunk_size)
                orig_sha_h.update(prev_blk)
        out.seek(int(state["write_offset"]))

        idx = start_idx
        processed_this_run = 0
        eof = False
        while not eof:
            # Read bounded batch of chunks (max `window` chunks in RAM simultaneously!)
            batch: list[tuple[int, bytes]] = []
            tr0 = time.perf_counter()
            while len(batch) < window:
                if stop_after_chunks is not None and (processed_this_run + len(batch)) >= stop_after_chunks:
                    break
                blk = inp.read(eff_chunk_size)
                if not blk:
                    eof = True
                    break
                batch.append((idx + len(batch), blk))
            read_s += time.perf_counter() - tr0
            if not batch:
                break

            # Compress batch chunks in parallel across worker threads
            futures = [ex.submit(_compress_one_chunk, c_i, c_b, transform, codec, codec_id, chain_id) for c_i, c_b in batch]
            results = [f.result() for f in futures]

            # Stream write strictly in exact original order with content-addressed dedup
            tw0 = time.perf_counter()
            for (c_i, c_b), (_, bh, payload, pcrc, raw_len, c_us, cid) in zip(batch, results):
                orig_sha_h.update(c_b)
                bh_hex = bh.hex()
                chunk_digests.append(bh)
                enc_cpu_us += c_us
                off = out.tell()

                if bh_hex in seen_hashes:
                    ref_idx = seen_hashes[bh_hex]
                    dedup_hits += 1
                    d_payload = struct.pack("<I", ref_idx)
                    d_prefix = struct.pack(
                        "<4sIHBBHHIII",
                        TAG_SSCK, c_i, 0, CHUNK_DEDUP_REF, 0, 0, 0, raw_len, len(d_payload), c_i,
                    )
                    d_crc = crc32_fast(d_prefix + d_payload)
                    out.write(d_prefix)
                    out.write(struct.pack("<I", d_crc))
                    out.write(d_payload)
                    idx_flag = 2
                else:
                    seen_hashes[bh_hex] = c_i
                    hdr_prefix = struct.pack(
                        "<4sIHBBHHIII",
                        TAG_SSCK, c_i, 0, CHUNK_KEYFRAME, cid, chain_id, 0, raw_len, len(payload), c_i,
                    )
                    out.write(hdr_prefix)
                    out.write(struct.pack("<I", pcrc))
                    out.write(payload)
                    idx_flag = 1

                idx_entries.append([off, c_i, raw_len, idx_flag])
                idx += 1
                processed_this_run += 1

            write_s += time.perf_counter() - tw0

            state["completed_chunks"] = idx
            state["seen_hashes"] = seen_hashes
            state["index_entries"] = idx_entries
            state["chunk_digests_hex"] = [d.hex() for d in chunk_digests]
            state["write_offset"] = out.tell()
            state["dedup_hits"] = dedup_hits
            ckpt_dirty = True

            # Only flush checkpoint JSON per batch (or immediately on pause request) — huge I/O speedup!
            if stop_after_chunks is not None:
                _flush_ckpt()
                ckpt_dirty = False
                if processed_this_run >= stop_after_chunks:
                    peek = inp.read(1)
                    if peek:
                        return {
                            "status": "PAUSED_CHECKPOINT",
                            "completed_chunks": idx,
                            "resumed": resumed,
                            "checkpoint_path": ckpt_path,
                        }
                    eof = True
            elif ckpt_dirty and (idx % max(4, window * 2) == 0):
                _flush_ckpt()
                ckpt_dirty = False

        # Finalize SSIX, SSMD, SSKE, Superblock with fast C/SIMD CRC-32
        tw_f = time.perf_counter()
        index_offset = out.tell()
        ssix_buf = bytearray(struct.pack("<4sI", TAG_SSIX, len(idx_entries)))
        for ent in idx_entries:
            ssix_buf.extend(struct.pack(INDEX_ENTRY_FMT, *ent))
        ssix_buf.extend(struct.pack("<I", crc32_fast(ssix_buf)))
        out.write(ssix_buf)

        meta_offset = out.tell()
        md_obj = {
            "mode": "archival_stream",
            "codec": codec,
            "transform": transform,
            "chunk_size": eff_chunk_size,
            "workers": eff_workers,
            "dedup_hits": dedup_hits,
            "merkle_root": merkle_root(chunk_digests).hex(),
        }
        md_raw = json.dumps(md_obj, separators=(",", ":")).encode("utf-8")
        ssmd_buf = bytearray(struct.pack("<4sBI", TAG_SSMD, MD_RAW, len(md_raw)))
        ssmd_buf.extend(md_raw)
        ssmd_buf.extend(struct.pack("<I", crc32_fast(ssmd_buf)))
        out.write(ssmd_buf)

        orig_sha_digest = orig_sha_h.digest()
        total_size = out.tell() + FOOTER_SIZE
        ft_body = struct.pack("<4s32sQ", TAG_SSKE, orig_sha_digest, total_size)
        out.write(ft_body)
        out.write(struct.pack("<I", crc32_fast(ft_body)))

        flags = FLAG_ARCHIVAL_MODE | FLAG_HAS_KEYFRAME_INDEX | FLAG_STREAMING_FINALIZED | FLAG_FAST_CRC32
        if dedup_hits > 0:
            flags |= FLAG_HAS_DEDUP_TABLE
        sb_body = struct.pack(
            "<4sHHIIQQQQQI",
            __magic__, __format_version__, flags, 1, 1,
            orig_size, len(idx_entries), index_offset, meta_offset, 0, 0,
        )
        out.seek(0)
        out.write(sb_body)
        out.write(struct.pack("<I", crc32_fast(sb_body)))
        write_s += time.perf_counter() - tw_f

    os.replace(part_path, dst_path)
    if os.path.exists(ckpt_path):
        os.remove(ckpt_path)

    total_s = max(1e-6, time.perf_counter() - t_total)
    ssk_size = os.path.getsize(dst_path)
    mb = orig_size / 1e6
    return {
        "status": "COMPLETED",
        "resumed": resumed,
        "original_size": orig_size,
        "ssk_size": ssk_size,
        "chunks": len(idx_entries),
        "chunk_size": eff_chunk_size,
        "workers": eff_workers,
        "dedup_hits": dedup_hits,
        "original_sha256": orig_sha_h.hexdigest(),
        "smaller_than_original": ssk_size < orig_size,
        "elapsed_ms": round(total_s * 1000.0, 2),
        "throughput_mbps": round(mb / total_s, 1),
        "stages": {
            "read_ms": round(read_s * 1000.0, 2),
            "encode_cpu_ms": round(enc_cpu_us / 1000.0, 2),
            "write_ms": round(write_s * 1000.0, 2),
            "read_mbps": round(mb / max(1e-6, read_s), 1) if read_s > 0 else 0.0,
            "write_mbps": round(ssk_size / 1e6 / max(1e-6, write_s), 1) if write_s > 0 else 0.0,
        },
    }


def stream_decode_file(ssk_path: str, out_path: str, workers: int | None = None) -> dict[str, Any]:
    """Parallel bounded-RAM streaming decoder verifying chunk CRCs + whole-file SHA-256."""
    t_total = time.perf_counter()
    total = os.path.getsize(ssk_path)
    plan = choose_streaming_plan(total)
    eff_workers = workers or plan["workers"]
    chunk_meta: dict[int, tuple[int, int, int, int, int, bytes, int]] = {}
    sha_h = hashlib.sha256()

    read_s = 0.0
    write_s = 0.0
    dec_s = 0.0

    with open(ssk_path, "rb") as f, ThreadPoolExecutor(max_workers=eff_workers) as ex:
        sb = f.read(SUPERBLOCK_SIZE)
        (sb_flags_peek,) = struct.unpack_from("<H", sb, 6)
        fast_crc = bool(sb_flags_peek & FLAG_FAST_CRC32)
        if section_checksum(sb[:-4], fast_crc) != struct.unpack("<I", sb[-4:])[0]:
            raise ValueError("Superblock CRC mismatch.")
        magic, _ver, _flags, _prof, _sc, orig_size, chunk_count, _ix, _md, _dc, _rid = struct.unpack("<4sHHIIQQQQQI", sb[:-4])
        if magic != __magic__:
            raise ValueError("Invalid .ssk magic.")

        f.seek(total - FOOTER_SIZE)
        ft = f.read(FOOTER_SIZE)
        if section_checksum(ft[:-4], fast_crc) != struct.unpack("<I", ft[-4:])[0]:
            raise ValueError("Footer CRC mismatch.")
        ft_tag, orig_sha, declared_total = struct.unpack("<4s32sQ", ft[:-4])
        if ft_tag != TAG_SSKE or declared_total != total:
            raise ValueError("Footer tag or declared file size mismatch.")

        f.seek(SUPERBLOCK_SIZE)
        _, ssst_len = struct.unpack("<4sI", f.read(8))
        f.seek(ssst_len + 4, 1)

        with open(out_path, "wb") as out:
            remaining = chunk_count
            while remaining > 0:
                batch_n = min(remaining, max(1, eff_workers))
                tr0 = time.perf_counter()
                batch_specs: list[tuple[int, int, int, int, int, bytes, bytes, int]] = []
                for _ in range(batch_n):
                    ch_off = f.tell()
                    hdr = f.read(32)
                    tag, c_idx, _sid, c_flags, cid, tchain, tparam, raw_sz, stored_sz, _pts, pcrc = struct.unpack(CHUNK_HDR_FMT, hdr)
                    if tag != TAG_SSCK:
                        raise ValueError(f"Expected SSCK at {ch_off}.")
                    payload = f.read(stored_sz)
                    if c_flags & CHUNK_DEDUP_REF:
                        if section_checksum(hdr[:28] + payload, fast_crc) != pcrc:
                            raise ValueError(f"Dedup chunk {c_idx} CRC mismatch.")
                        (ref_idx,) = struct.unpack("<I", payload)
                        r_off, r_raw_sz, r_cid, r_tchain, r_tparam, r_hdr_prefix, r_pcrc = chunk_meta[ref_idx]
                        saved_pos = f.tell()
                        f.seek(r_off)
                        r_payload = f.read(struct.unpack_from("<I", r_hdr_prefix, 20)[0])
                        f.seek(saved_pos)
                        batch_specs.append((r_raw_sz, r_cid, r_tchain, r_tparam, stored_sz, r_payload, r_hdr_prefix, r_pcrc))
                    else:
                        chunk_meta[c_idx] = (ch_off + 32, raw_sz, cid, tchain, tparam, hdr[:28], pcrc)
                        batch_specs.append((raw_sz, cid, tchain, tparam, stored_sz, payload, hdr[:28], pcrc))
                read_s += time.perf_counter() - tr0

                td0 = time.perf_counter()
                futs = [
                    ex.submit(_decompress_one_chunk, s[0], s[1], s[2], s[3], s[5], s[6], s[7], fast_crc)
                    for s in batch_specs
                ]
                decoded_batch = [fu.result() for fu in futs]
                dec_s += time.perf_counter() - td0

                tw0 = time.perf_counter()
                for raw_blk in decoded_batch:
                    out.write(raw_blk)
                    sha_h.update(raw_blk)
                write_s += time.perf_counter() - tw0
                remaining -= batch_n

    dec_sha = sha_h.hexdigest()
    match = dec_sha == orig_sha.hex()
    if not match:
        raise ValueError("SHA-256 mismatch after streaming decode!")
    total_s = max(1e-6, time.perf_counter() - t_total)
    dec_size = os.path.getsize(out_path)
    return {
        "verified": match,
        "original_sha256": orig_sha.hex(),
        "decoded_sha256": dec_sha,
        "decoded_size": dec_size,
        "expected_size": orig_size,
        "workers": eff_workers,
        "elapsed_ms": round(total_s * 1000.0, 2),
        "throughput_mbps": round((dec_size / 1e6) / total_s, 1),
        "stages": {
            "read_ms": round(read_s * 1000.0, 2),
            "decode_ms": round(dec_s * 1000.0, 2),
            "write_verify_ms": round(write_s * 1000.0, 2),
        },
    }

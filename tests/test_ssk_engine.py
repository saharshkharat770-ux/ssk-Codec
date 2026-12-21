"""Comprehensive automated test suite for SSK engine, custom math, verifier, streaming & API."""

from __future__ import annotations

import os
import tempfile

import numpy as np
import pytest
from fastapi.testclient import TestClient

from server import app
from ssk.checksums import crc32c, sha256_hex
from ssk.codecs import compress_payload, decompress_payload
from ssk.entropy import analyze_bytes
from ssk.format import SSKFormatError, inspect_ssk_bytes, read_ssk_bytes
from ssk.media import build_archival_sample, build_raw_frame_sample
from ssk.optimizer import decode_ssk_archival, decode_ssk_raw_frames, optimize_archival, optimize_raw_frames
from ssk.rangecoder import decode_cm2, decode_rc_o0, decode_rc_o1, encode_cm2, encode_rc_o0, encode_rc_o1
from ssk.stream import stream_decode_file, stream_encode_file
from ssk.transforms import (
    apply_transform,
    decode_frame_spatial,
    encode_frame_spatial,
    invert_transform,
)


@pytest.mark.parametrize("tname", [
    "none", "delta1", "delta2", "delta3", "delta4",
    "delta_o2", "shuffle2", "shuffle3", "shuffle4",
    "bitplane", "rle0", "bwt_mtf_rle0",
])
def test_byte_transforms_exact_inverse(tname: str) -> None:
    rng = np.random.default_rng(123)
    samples = [
        b"",
        b"A",
        b"\x00" * 500 + b"\xfd\x00\xfd\xfd" + b"SSK-LOSSLESS" * 40,
        rng.bytes(1337),  # odd non-power-of-2 length
    ]
    for buf in samples:
        enc = apply_transform(buf, tname)
        dec = invert_transform(enc, tname)
        assert dec == buf, f"Transform {tname} failed roundtrip for len={len(buf)}"


@pytest.mark.parametrize("mode", ["bgr_spatial", "rgbg_spatial", "ycocgr_spatial"])
def test_spatial_video_transforms_bit_exact(mode: str) -> None:
    rng = np.random.default_rng(99)
    # Test both smooth synthetic frame and adversarial full-range random RGB pixels (0..255 edge cases)
    frames = [
        np.zeros((24, 32, 3), dtype=np.uint8),
        np.full((24, 32, 3), 255, dtype=np.uint8),
        rng.integers(0, 256, size=(31, 47, 3), dtype=np.uint8),
    ]
    for f in frames:
        enc = encode_frame_spatial(f, mode)
        dec = decode_frame_spatial(enc, mode)
        assert np.array_equal(f, dec), f"Spatial mode {mode} lost precision!"


def test_custom_range_coders_and_context_mixer() -> None:
    rng = np.random.default_rng(7)
    datasets = [
        b"",
        b"X" * 200,
        b'{"codec":"SSK","lossless":true,"pred":"MED"}\n' * 30,
        rng.bytes(1024),
    ]
    for d in datasets:
        assert decode_rc_o0(encode_rc_o0(d)) == d
        assert decode_rc_o1(encode_rc_o1(d)) == d
        assert decode_cm2(encode_cm2(d)) == d
    # Verify actual compression on repetitive structured text
    rep = b'{"codec":"SSK","lossless":true,"pred":"MED"}\n' * 40
    assert len(encode_rc_o0(rep)) < len(rep)
    assert len(encode_rc_o1(rep)) < len(encode_rc_o0(rep))
    assert len(encode_cm2(rep)) < len(rep)


def test_archival_optimizer_accepts_compressible_and_refuses_csprng() -> None:
    tel, fname = build_archival_sample("telemetry_binary")
    res = optimize_archival(tel, filename=fname, profile="maximum")
    assert res["strict_lossless_verified"] is True
    assert res["strict_smaller_accepted"] is True
    assert res["winner"]["ssk_size"] < len(tel)
    assert decode_ssk_archival(res["ssk_bytes"]) == tel
    assert sha256_hex(decode_ssk_archival(res["ssk_bytes"])) == res["original_sha256"]

    # High-entropy control MUST verify losslessly AND strictly refuse smaller claim
    rnd, rname = build_archival_sample("incompressible_control")
    rres = optimize_archival(rnd, filename=rname, profile="standard")
    assert rres["strict_lossless_verified"] is True
    assert rres["strict_smaller_accepted"] is False
    assert rres["status"] == "REJECTED_NOT_SMALLER"
    assert decode_ssk_archival(rres["ssk_bytes"]) == rnd


def test_raw_frames_optimizer_pixel_exact() -> None:
    frames, fps, fname = build_raw_frame_sample("animation_ui_raw")
    res = optimize_raw_frames(frames, fps=fps, filename=fname, profile="advanced")
    assert res["strict_lossless_verified"] is True
    assert res["strict_smaller_accepted"] is True
    assert res["verification"]["max_pixel_error"] == 0
    dec_frames, _ = decode_ssk_raw_frames(res["ssk_bytes"])
    assert len(dec_frames) == len(frames)
    for a, b in zip(frames, dec_frames):
        assert np.array_equal(a, b)


def test_corruption_detection_superblock_chunk_footer() -> None:
    data, fname = build_archival_sample("repeated_log_archive")
    res = optimize_archival(data, filename=fname, profile="standard")
    ssk = res["ssk_bytes"]
    assert inspect_ssk_bytes(ssk)["valid"] is True

    # 1. Corrupt superblock byte
    b1 = bytearray(ssk)
    b1[10] ^= 0x01
    with pytest.raises(SSKFormatError):
        read_ssk_bytes(bytes(b1), verify_crc=True)

    # 2. Corrupt payload byte
    b2 = bytearray(ssk)
    b2[len(b2) // 2] ^= 0x01
    with pytest.raises(SSKFormatError):
        read_ssk_bytes(bytes(b2), verify_crc=True)

    # 3. Corrupt footer byte
    b3 = bytearray(ssk)
    b3[-10] ^= 0x01
    with pytest.raises(SSKFormatError):
        read_ssk_bytes(bytes(b3), verify_crc=True)

    # 4. Truncated file
    with pytest.raises(SSKFormatError):
        read_ssk_bytes(ssk[:-1], verify_crc=True)


def test_every_single_byte_flip_detected_raw_frames() -> None:
    """Flip 1 bit at sampled positions across EVERY section (incl. SSCK headers & dedup) and verify 100% detection."""
    frames, fps, fname = build_raw_frame_sample("animation_ui_raw")
    res = optimize_raw_frames(frames, fps=fps, filename=fname, profile="standard")
    ssk = res["ssk_bytes"]
    # Exhaustively flip EVERY byte in the first 512 bytes, middle, and last 128 bytes
    positions = list(range(min(len(ssk), 512))) + list(range(max(0, len(ssk) // 2 - 64), min(len(ssk), len(ssk) // 2 + 64))) + list(range(max(0, len(ssk) - 128), len(ssk)))
    for pos in set(positions):
        corrupted = bytearray(ssk)
        corrupted[pos] ^= 0x01
        with pytest.raises(SSKFormatError):
            read_ssk_bytes(bytes(corrupted), verify_crc=True)


def test_zstd22_btultra2_roundtrip() -> None:
    raw = b"SSK-ULTRA-LOSSLESS-" * 2000
    comp = compress_payload(raw, "zstd22")
    assert decompress_payload(comp, "zstd22") == raw
    assert len(comp) < len(raw)


def test_streaming_encode_pause_resume_and_dedup() -> None:
    blk = os.urandom(16384)
    # Construct file with duplicate chunks to verify streaming dedup + pause/resume
    content = blk + (b"SSK-STREAM-" * 1500)[:16384] + blk + (b"Z" * 16384) + blk
    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "src.bin")
        dst = os.path.join(td, "out.ssk")
        rec = os.path.join(td, "rec.bin")
        with open(src, "wb") as f:
            f.write(content)

        # Pause after 2 chunks
        p1 = stream_encode_file(src, dst, chunk_size=16384, codec="zstd19", stop_after_chunks=2)
        assert p1["status"] == "PAUSED_CHECKPOINT"
        assert p1["completed_chunks"] == 2

        # Resume to completion
        p2 = stream_encode_file(src, dst, chunk_size=16384, codec="zstd19")
        assert p2["status"] == "COMPLETED"
        assert p2["resumed"] is True
        assert p2["dedup_hits"] == 2

        dec = stream_decode_file(dst, rec)
        assert dec["verified"] is True
        with open(rec, "rb") as f:
            assert f.read() == content


def test_entropy_analyzer() -> None:
    zeros = analyze_bytes(b"\x00" * 4096)
    assert zeros["h0"] == 0.0
    rnd = analyze_bytes(np.random.default_rng(1).bytes(65536))
    assert rnd["h0"] > 7.9


def test_crc32c_standard_vector() -> None:
    # RFC 3720 Castagnoli test vector for ASCII "123456789" == 0xe3069283
    assert crc32c(b"123456789") == 0xE3069283


def test_fastapi_endpoints() -> None:
    client = TestClient(app)
    assert client.get("/").status_code == 200
    sys_r = client.get("/api/system")
    assert sys_r.status_code == 200
    assert sys_r.json()["ssk_version"] == "1.0.0"

    samples = client.get("/api/samples").json()["samples"]
    assert len(samples) >= 6

    enc = client.post("/api/sample/telemetry_binary/encode?profile=standard")
    assert enc.status_code == 200
    body = enc.json()
    assert body["strict_smaller_accepted"] is True
    job_id = body["job_id"]

    dl_ssk = client.get(f"/api/job/{job_id}/download")
    assert dl_ssk.status_code == 200
    assert dl_ssk.content[:4] == b"SSK\x01"

    dl_dec = client.get(f"/api/job/{job_id}/decoded")
    assert dl_dec.status_code == 200
    assert dl_dec.headers["x-ssk-verified"] == "true"

    corrupt = client.post(f"/api/job/{job_id}/corrupt-test?target=payload")
    assert corrupt.status_code == 200
    assert corrupt.json()["corruption_detected"] is True

    math_r = client.post("/api/math/transform", json={"input_mode": "preset_sine", "transform": "delta1"})
    assert math_r.status_code == 200
    assert math_r.json()["exact_inverse_match"] is True


def test_chunked_resumable_upload_range_download_and_security() -> None:
    import time
    client = TestClient(app)

    # 1. Live system telemetry endpoint
    m = client.get("/api/system/metrics")
    assert m.status_code == 200
    assert m.json()["disk_free_bytes"] > 0

    # 2. Build compressible 300 KB payload split across 3 x 100 KB chunks
    payload = (b'{"ssk":"lossless","seq":0,"pad":"AAAAAAAAAAAAAAAAAAAAAA"}\n' * 6000)[:300_000]
    chunk_sz = 100_000
    fp = f"test-fp-{sha256_hex(payload)[:16]}"

    init = client.post("/api/transfers/init", json={
        "filename": "telemetry_resume_test.jsonl",
        "file_size": len(payload),
        "chunk_size": chunk_sz,
        "fingerprint": fp,
        "last_modified": 1700000000,
        "mode": "archival",
        "profile": "standard",
    })
    assert init.status_code == 200
    info = init.json()
    sid = info["session_id"]
    tok = info["token"]
    assert info["resumed"] is False
    assert info["total_chunks"] == 3

    # 3. Reject missing/invalid HMAC token
    bad_tok = client.put(f"/api/transfers/{sid}/chunk/0", content=payload[:chunk_sz], headers={"X-SSK-Token": "bad"})
    assert bad_tok.status_code == 403

    # 4. Reject tampered chunk SHA-256
    bad_sha = client.put(
        f"/api/transfers/{sid}/chunk/0",
        content=payload[:chunk_sz],
        headers={"X-SSK-Token": tok, "X-Chunk-SHA256": "0" * 64},
    )
    assert bad_sha.status_code == 422

    # 5. Upload chunk 0 only, then simulate browser refresh via init() -> MUST auto-resume!
    c0 = payload[:chunk_sz]
    r0 = client.put(
        f"/api/transfers/{sid}/chunk/0",
        content=c0,
        headers={"X-SSK-Token": tok, "X-Chunk-SHA256": sha256_hex(c0)},
    )
    assert r0.status_code == 200

    resumed = client.post("/api/transfers/init", json={
        "filename": "telemetry_resume_test.jsonl",
        "file_size": len(payload),
        "chunk_size": chunk_sz,
        "fingerprint": fp,
        "last_modified": 1700000000,
        "mode": "archival",
        "profile": "standard",
    })
    assert resumed.status_code == 200
    rinfo = resumed.json()
    assert rinfo["resumed"] is True
    assert rinfo["session_id"] == sid
    assert rinfo["completed_indices"] == [0]

    # 6. Upload remaining chunks 1 and 2
    for idx in (1, 2):
        part = payload[idx * chunk_sz : (idx + 1) * chunk_sz]
        ru = client.put(
            f"/api/transfers/{sid}/chunk/{idx}",
            content=part,
            headers={"X-SSK-Token": tok, "X-Chunk-SHA256": sha256_hex(part)},
        )
        assert ru.status_code == 200

    # 7. Finalize & wait briefly for background compression + SHA-256 verify
    fin = client.post(f"/api/transfers/{sid}/complete", headers={"X-SSK-Token": tok})
    assert fin.status_code == 200

    final_meta = None
    for _ in range(40):
        st = client.get(f"/api/transfers/{sid}/status?token={tok}").json()
        if st["status"] in ("completed", "failed"):
            final_meta = st
            break
        time.sleep(0.1)
    assert final_meta is not None and final_meta["status"] == "completed"
    res = final_meta["result"]
    assert res["strict_lossless_verified"] is True
    assert res["strict_smaller_accepted"] is True
    dl_url = res["download_url"]
    dec_url = res["decoded_url"]

    # 8. Test HTTP Range (206 Partial Content) on .ssk download
    full_ssk = client.get(dl_url)
    assert full_ssk.status_code == 200
    assert full_ssk.headers["accept-ranges"] == "bytes"
    assert full_ssk.content[:4] == b"SSK\x01"
    part_ssk = client.get(dl_url, headers={"Range": "bytes=0-63"})
    assert part_ssk.status_code == 206
    assert part_ssk.content == full_ssk.content[:64]

    # 9. Verify exact reconstructed original download matches byte-for-byte
    full_dec = client.get(dec_url)
    assert full_dec.status_code == 200
    assert full_dec.content == payload

    # 10. Clean up session artifacts
    del_r = client.delete(f"/api/transfers/{sid}", headers={"X-SSK-Token": tok})
    assert del_r.status_code == 200
    assert client.get(dl_url).status_code == 404


def test_hardware_detection_and_fast_checksum_pruning() -> None:
    from ssk.checksums import crc32_fast
    from ssk.hardware import detect_hardware

    hw = detect_hardware(include_io_probe=False)
    assert hw["cpu_threads"] >= 1
    assert hw["recommended_opt_workers"] >= 1
    assert crc32_fast(b"123456789") == 0xCBF43926  # Standard IEEE CRC-32 vector

    # Verify early pruning cuts saturated CSPRNG maximum search dramatically without breaking lossless check
    rnd, rname = build_archival_sample("incompressible_control")
    res = optimize_archival(rnd, filename=rname, profile="maximum")
    assert res["strict_lossless_verified"] is True
    assert res["strict_smaller_accepted"] is False
    assert res["pruned_candidates"] > 0
    assert res["workers_used"] >= 1
    assert "stages" in res

    client = TestClient(app)
    hw_r = client.get("/api/hardware")
    assert hw_r.status_code == 200
    assert hw_r.json()["cpu_threads"] == hw["cpu_threads"]



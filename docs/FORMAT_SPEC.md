# SSK v1.0 Binary Format Specification

All multi-byte integer fields are **little-endian**. Every section is protected by Castagnoli **CRC-32C** (polynomial `0x82F63B78`, reflected), and the entire file terminates with a 256-bit **SHA-256** digest of the exact original input stream plus declared total file size.

## 1. Overall File Layout

```
[0x00 .. 0x3F]  Superblock Header (64 bytes, magic "SSK\x01")
[SSST Section]  Stream Descriptor Table (JSON + CRC32C)
[SSDC Section]  Optional Shared Dictionary (ZstdDict + CRC32C)
[SSCK Stream]   Chunk 0 .. Chunk N-1 (each 32B header + payload)
[SSIX Section]  Random-Access Keyframe/Chunk Index (20B/entry + CRC32C)
[SSMD Section]  Compact Metadata Manifest (raw or Zstd-compressed JSON + CRC32C)
[EOF-48 .. EOF] Trailer / Integrity Footer (48 bytes, magic "SSKE")
```

## 2. Superblock Header (64 bytes)

| Offset | Type | Field | Description |
|---:|---|---|---|
| `0x00` | `4s` | `magic` | `"SSK\x01"` (`53 53 4B 01`) |
| `0x04` | `u16` | `version` | `0x0100` (v1.0) |
| `0x06` | `u16` | `flags` | `0x01` archival, `0x02` raw_frames, `0x04` shared_dict, `0x08` keyframe_index, `0x10` dedup_table, `0x20` streaming_finalized, `0x40` fast_crc32 (C/SIMD `zlib.crc32`), `0x80` merkle_sha256 (`SSKE` stores binary SHA-256 Merkle root over chunk digests for 200 GB+ streaming) |
| `0x08` | `u32` | `profile` | `0=standard`, `1=advanced`, `2=maximum` |
| `0x0C` | `u32` | `stream_count` | Number of logical streams |
| `0x10` | `u64` | `original_size` | Exact byte count of original input |
| `0x18` | `u64` | `chunk_count` | Total number of `SSCK` chunks |
| `0x20` | `u64` | `index_offset` | Absolute offset of `SSIX` |
| `0x28` | `u64` | `meta_offset` | Absolute offset of `SSMD` |
| `0x30` | `u64` | `dict_offset` | Absolute offset of `SSDC` (`0` if absent) |
| `0x38` | `u32` | `recipe_id` | Reserved recipe identifier |
| `0x3C` | `u32` | `header_crc32c` | CRC-32C over bytes `0x00..0x3B` |

## 3. Chunk Header (`SSCK`, 32 bytes)

| Offset | Type | Field | Description |
|---:|---|---|---|
| `0x00` | `4s` | `tag` | `"SSCK"` |
| `0x04` | `u32` | `chunk_index` | 0-based sequential index |
| `0x08` | `u16` | `stream_id` | Target stream ID |
| `0x0A` | `u8` | `chunk_flags` | `0x01` keyframe, `0x02` dedup_ref, `0x04` temporal_delta, `0x08` solid_gop |
| `0x0B` | `u8` | `codec_id` | `0=raw`, `1=deflate`, `2=bzip2`, `3=lzma6`, `4=lzma9e`, `5=zstd`, `6=zstd19`, `7=zstd22`, `8=zstd_dict`, `9=brotli`, `10=ssk_rc_o0`, `11=ssk_rc_o1`, `12=ssk_cm2`, `13=lzma_delta`, `14=lzma_lc4` |
| `0x0C` | `u16` | `transform_chain_id` | Low byte = stage 1, high byte = stage 2 |
| `0x0E` | `u16` | `transform_param` | Stride/parameter (e.g. auto-stride width) |
| `0x10` | `u32` | `raw_size` | Exact uncompressed chunk bytes |
| `0x14` | `u32` | `stored_size` | Payload bytes following header (`4` if `dedup_ref`) |
| `0x18` | `u32` | `pts_ms` | Presentation timestamp in milliseconds |
| `0x1C` | `u32` | `payload_crc32c` | CRC-32C over header bytes `0x00..0x1B` + ALL payload bytes (incl. dedup refs) |

## 4. Random-Access Index (`SSIX`) & Trailer (`SSKE`)

- `SSIX`: `"SSIX"` (4B) + `count` (u32) + `count × 20B` entries (`file_offset u64, pts_ms u32, raw_size u32, flags u32`) + `crc32c` (u32). Enables O(log N) binary seek to nearest preceding keyframe.
- `SSKE` (48B fixed at EOF-48): `"SSKE"` (4B) + `original_sha256` (32B) + `total_file_size` (u64) + `footer_crc32c` (u32). Detects truncation, trailing injection, and silent bit rot.

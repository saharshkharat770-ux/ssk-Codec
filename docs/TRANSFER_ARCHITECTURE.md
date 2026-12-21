# SSK Transfer Architecture — Browser-Native Multi-GB Uploads & Downloads

## Active Capabilities on This Host (`http://127.0.0.1:8765`)

| Capability | Status | Implementation |
|---|---|---|
| Unlimited application file size | **LIVE** | Bounded only by real free SSD space (`shutil.disk_usage`) |
| Parallel chunked multipart upload | **LIVE** | Adaptive 4–64 MB slicing, 2–8 concurrent streams via `PUT /api/transfers/{sid}/chunk/{idx}` |
| Per-chunk integrity | **LIVE** | Browser `crypto.subtle.digest('SHA-256')` + server-verified `X-Chunk-SHA256` |
| Auto-resume across refreshes | **LIVE** | Persistent `localStorage` + server `session.json` + O(1) head/tail SHA-256 identity fingerprint |
| Pause / Resume / Cancel / Retry | **LIVE** | `AbortController` + exponential backoff retry + safe disk cleanup |
| Streaming reassembly & compression | **LIVE** | Bounded-RAM streaming (`> 64 MB` switches to `stream_encode_file` / `stream_decode_file`) |
| HTTP Range downloads (`206 Partial Content`) | **LIVE** | `Accept-Ranges: bytes` on both `.ssk` and decoded outputs |
| Direct-to-disk streaming downloads | **LIVE** | File System Access API (`showSaveFilePicker`) with graceful fallback |
| HMAC-SHA256 signed transfer tokens | **LIVE** | Expiring/scoped session auth verifying `upload` and `download` tokens |

## Cloud / Production Infrastructure Extensions

For global internet deployment with 100+ GB files and 85–90%+ WAN saturation:
1. Terminate TLS behind an **HTTP/3 (QUIC) + HTTP/2** edge proxy (e.g., Caddy, Cloudflare, Envoy, or nginx-quic).
2. Swap `ssk/transfers.py`'s local SSD chunk writer (`store_chunk`) with **S3/R2 Multipart Presigned URLs** so browser chunks travel directly to the nearest regional object-storage bucket instead of transiting the app server.
3. Attach a **Range-capable CDN** in front of completed `.ssk` objects for parallel multi-region downloads.

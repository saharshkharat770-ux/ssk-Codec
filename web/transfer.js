/* SSK Extreme-Speed Browser Upload & Streaming Download Engine
 *
 * - Zero artificial file-size limits (uses File.slice streaming; never loads whole file in RAM)
 * - Parallel multipart chunk uploading with adaptive concurrency (1..8) & adaptive chunk sizing (2..64 MB)
 * - Per-chunk WebCrypto SHA-256 verification (X-Chunk-SHA256)
 * - Persistent localStorage sessions surviving browser refreshes (O(1) head+tail fingerprint check)
 * - Real Pause / Resume / Cancel / Retry via XHR abort & exponential backoff
 * - Real wire-speed telemetry (no fake progress animations)
 * - Direct-to-disk streaming downloads via File System Access API + HTTP Range (206), with safe fallback
 */

const STORAGE_KEY = "ssk_resumable_sessions_v1";

function bufToHex(buffer) {
  const bytes = new Uint8Array(buffer);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

async function sha256Hex(arrayBuffer) {
  if (globalThis.crypto?.subtle) {
    const hash = await crypto.subtle.digest("SHA-256", arrayBuffer);
    return bufToHex(hash);
  }
  return "";
}

export function chooseInitialChunkSize(fileSize) {
  const MB = 1024 * 1024;
  if (fileSize < 8 * MB) return 2 * MB;
  if (fileSize < 64 * MB) return 4 * MB;
  if (fileSize < 512 * MB) return 16 * MB;
  if (fileSize < 4 * 1024 * MB) return 32 * MB;
  return 64 * MB;
}

export async function computeFileFingerprint(file) {
  const sliceLen = 64 * 1024;
  const head = await file.slice(0, Math.min(sliceLen, file.size)).arrayBuffer();
  const tailStart = Math.max(0, file.size - sliceLen);
  const tail = await file.slice(tailStart, file.size).arrayBuffer();
  const meta = new TextEncoder().encode(`${file.name}|${file.size}|${file.lastModified}|`);
  const merged = new Uint8Array(meta.byteLength + head.byteLength + tail.byteLength);
  merged.set(meta, 0);
  merged.set(new Uint8Array(head), meta.byteLength);
  merged.set(new Uint8Array(tail), meta.byteLength + head.byteLength);
  const h = await sha256Hex(merged.buffer);
  return h || `${file.name}-${file.size}-${file.lastModified}`;
}

export function loadSavedSessions() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
  } catch {
    return [];
  }
}

function saveSessionsList(list) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(list.slice(0, 20)));
  } catch {
    /* ignore storage quota errors */
  }
}

function upsertSavedSession(entry) {
  const list = loadSavedSessions().filter((s) => s.fingerprint !== entry.fingerprint || s.sessionId !== entry.sessionId);
  list.unshift({ ...entry, savedAt: Date.now() });
  saveSessionsList(list);
}

export function removeSavedSession(sessionId) {
  saveSessionsList(loadSavedSessions().filter((s) => s.sessionId !== sessionId));
}

export class SSKTransferItem {
  constructor(file, mode, profile, onChange, onComplete) {
    this.id = `tx_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    this.file = file;
    this.mode = mode;
    this.profile = profile;
    this.onChange = onChange;
    this.onComplete = onComplete;

    this.sessionId = null;
    this.token = null;
    this.chunkSize = chooseInitialChunkSize(file.size);
    this.totalChunks = Math.max(1, Math.ceil(file.size / this.chunkSize));
    this.completedSet = new Set();
    this.inFlightBytes = new Map(); // idx -> bytes uploaded on wire
    this.activeXhrs = new Map();    // idx -> XMLHttpRequest
    this.pendingQueue = [];

    this.status = "initializing"; // initializing | uploading | paused | processing | completed | failed | cancelled
    this.phaseLabel = "Computing file fingerprint…";
    this.resumed = false;
    this.failedAttempts = 0;
    this.activeChunks = 0;
    this.concurrency = file.size < 16 * 1024 * 1024 ? 2 : 4;
    this.maxConcurrency = 8;
    this.lastSpeedSamples = []; // [{t, bytes}]
    this.avgSpeedMbps = 0;
    this.curSpeedMbps = 0;
    this.peakSpeedMbps = 0;
    this.rttMs = 0;
    this.etaSec = null;
    this.startTime = 0;
    this.completedBytesPrev = 0;
    this.result = null;
    this.error = null;
    this.processProgress = null;
    this._pollTimer = null;
    this._destroyed = false;
    this._prevThroughput = 0;
    this._streakOk = 0;
    this._emitTimer = null;
  }

  getUploadedBytes() {
    let base = 0;
    for (const idx of this.completedSet) {
      const start = idx * this.chunkSize;
      base += Math.min(this.chunkSize, Math.max(0, this.file.size - start));
    }
    let flying = 0;
    for (const b of this.inFlightBytes.values()) flying += b;
    return Math.min(this.file.size, base + flying);
  }

  _scheduleEmit(immediate = false) {
    if (this._destroyed) return;
    if (immediate) {
      if (this._emitTimer) {
        clearTimeout(this._emitTimer);
        this._emitTimer = null;
      }
      this._recalcSpeeds();
      this.onChange(this);
      return;
    }
    if (!this._emitTimer) {
      this._emitTimer = setTimeout(() => {
        this._emitTimer = null;
        this._recalcSpeeds();
        this.onChange(this);
      }, 90);
    }
  }

  _recalcSpeeds() {
    const now = performance.now();
    const curBytes = this.getUploadedBytes();
    if (this.status === "uploading") {
      this.lastSpeedSamples.push({ t: now, bytes: curBytes });
      const cutoff = now - 2500;
      while (this.lastSpeedSamples.length > 2 && this.lastSpeedSamples[0].t < cutoff) {
        this.lastSpeedSamples.shift();
      }
      const first = this.lastSpeedSamples[0];
      const dt = (now - first.t) / 1000;
      if (dt > 0.15) {
        this.curSpeedMbps = Math.max(0, (curBytes - first.bytes) / 1e6 / dt);
        if (this.curSpeedMbps > this.peakSpeedMbps) this.peakSpeedMbps = this.curSpeedMbps;
      }
      const totalDt = Math.max(0.15, (now - this.startTime) / 1000);
      this.avgSpeedMbps = Math.max(0, (curBytes - this.completedBytesPrev) / 1e6 / totalDt);
      const rem = Math.max(0, this.file.size - curBytes);
      const rate = this.curSpeedMbps > 0.05 ? this.curSpeedMbps : this.avgSpeedMbps;
      this.etaSec = rate > 0.01 ? rem / 1e6 / rate : null;
    }
  }

  async start() {
    try {
      this.status = "initializing";
      this._scheduleEmit(true);
      const fp = await computeFileFingerprint(this.file);
      const initRes = await fetch("/api/transfers/init", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filename: this.file.name,
          file_size: this.file.size,
          chunk_size: this.chunkSize,
          fingerprint: fp,
          last_modified: this.file.lastModified,
          mode: this.mode,
          profile: this.profile,
        }),
      });
      const data = await initRes.json();
      if (!initRes.ok) throw new Error(data.detail || "Failed to initialize transfer session.");

      this.sessionId = data.session_id;
      this.token = data.token;
      this.chunkSize = data.chunk_size;
      this.totalChunks = data.total_chunks;
      this.resumed = Boolean(data.resumed);
      this.completedSet = new Set(data.completed_indices || []);
      this.completedBytesPrev = this.getUploadedBytes();

      upsertSavedSession({
        sessionId: this.sessionId,
        filename: this.file.name,
        fileSize: this.file.size,
        fingerprint: fp,
        mode: this.mode,
        profile: this.profile,
        completedCount: this.completedSet.size,
        totalChunks: this.totalChunks,
      });

      this.pendingQueue = [];
      for (let i = 0; i < this.totalChunks; i++) {
        if (!this.completedSet.has(i)) this.pendingQueue.push(i);
      }

      if (this.pendingQueue.length === 0) {
        await this._finalize();
        return;
      }

      this.status = "uploading";
      this.phaseLabel = this.resumed
        ? `Resumed from chunk ${this.completedSet.size}/${this.totalChunks}`
        : `Streaming ${this.totalChunks} chunk${this.totalChunks === 1 ? "" : "s"} in parallel`;
      this.startTime = performance.now();
      this.lastSpeedSamples = [{ t: this.startTime, bytes: this.completedBytesPrev }];
      this._scheduleEmit(true);
      this._pump();
    } catch (err) {
      this.status = "failed";
      this.error = err.message;
      this.phaseLabel = err.message;
      this._scheduleEmit(true);
    }
  }

  _pump() {
    if (this.status !== "uploading") return;
    while (this.activeChunks < this.concurrency && this.pendingQueue.length > 0) {
      const idx = this.pendingQueue.shift();
      this._uploadChunk(idx, 0);
    }
    if (this.activeChunks === 0 && this.pendingQueue.length === 0 && this.completedSet.size >= this.totalChunks) {
      this._finalize();
    }
  }

  async _uploadChunk(idx, attempt) {
    this.activeChunks += 1;
    this.inFlightBytes.set(idx, 0);
    this._scheduleEmit();

    const start = idx * this.chunkSize;
    const end = Math.min(this.file.size, start + this.chunkSize);
    const blob = this.file.slice(start, end);

    let chunkSha = "";
    try {
      const ab = await blob.arrayBuffer();
      chunkSha = await sha256Hex(ab);
      if (this.status !== "uploading") {
        this.activeChunks -= 1;
        this.inFlightBytes.delete(idx);
        this.pendingQueue.unshift(idx);
        return;
      }

      const t0 = performance.now();
      await new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        this.activeXhrs.set(idx, xhr);
        xhr.open("PUT", `/api/transfers/${encodeURIComponent(this.sessionId)}/chunk/${idx}`, true);
        xhr.setRequestHeader("X-SSK-Token", this.token);
        if (chunkSha) xhr.setRequestHeader("X-Chunk-SHA256", chunkSha);
        xhr.setRequestHeader("Content-Type", "application/octet-stream");

        xhr.upload.onprogress = (ev) => {
          if (ev.lengthComputable) {
            this.inFlightBytes.set(idx, ev.loaded);
            this._scheduleEmit();
          }
        };
        xhr.onload = () => {
          this.activeXhrs.delete(idx);
          if (xhr.status >= 200 && xhr.status < 300) {
            resolve();
          } else {
            reject(new Error(`HTTP ${xhr.status}: ${xhr.responseText || "Chunk rejected"}`));
          }
        };
        xhr.onerror = () => {
          this.activeXhrs.delete(idx);
          reject(new Error("Network interruption during chunk upload"));
        };
        xhr.onabort = () => {
          this.activeXhrs.delete(idx);
          reject(Object.assign(new Error("aborted"), { isAbort: true }));
        };
        xhr.send(ab);
      });

      const dt = Math.max(1, performance.now() - t0);
      this.rttMs = this.rttMs ? Math.round(this.rttMs * 0.65 + dt * 0.35) : Math.round(dt);
      const chunkMbps = ((end - start) / 1e6) / (dt / 1000);

      this.completedSet.add(idx);
      this.inFlightBytes.delete(idx);
      this.activeChunks -= 1;

      // Adaptive concurrency control (increase gently when healthy & improving)
      this._streakOk += 1;
      if (this._streakOk >= 2 && this.concurrency < this.maxConcurrency && chunkMbps >= this._prevThroughput * 0.9) {
        this.concurrency += 1;
        this._streakOk = 0;
      }
      this._prevThroughput = chunkMbps;
      this.phaseLabel = `Uploading · ${this.completedSet.size}/${this.totalChunks} chunks verified`;
      this._scheduleEmit(true);
      this._pump();
    } catch (err) {
      this.inFlightBytes.delete(idx);
      this.activeChunks -= 1;
      if (err.isAbort || this.status === "paused" || this.status === "cancelled") {
        if (this.status !== "cancelled") this.pendingQueue.unshift(idx);
        this._scheduleEmit(true);
        return;
      }

      // Congestion / failure backoff
      this.failedAttempts += 1;
      this._streakOk = 0;
      if (this.concurrency > 1) this.concurrency = Math.max(1, this.concurrency - 1);

      if (attempt < 4 && this.status === "uploading") {
        const delay = Math.min(5000, 400 * Math.pow(2.2, attempt));
        this.phaseLabel = `Retrying chunk ${idx} (${attempt + 1}/4) in ${(delay / 1000).toFixed(1)}s…`;
        this._scheduleEmit(true);
        setTimeout(() => {
          if (this.status === "uploading") {
            this.pendingQueue.unshift(idx);
            this._pump();
          }
        }, delay);
      } else {
        this.status = "failed";
        this.error = `Chunk ${idx} failed: ${err.message}`;
        this.phaseLabel = this.error;
        this._scheduleEmit(true);
      }
    }
  }

  pause() {
    if (this.status !== "uploading") return;
    this.status = "paused";
    this.phaseLabel = `Paused at ${this.completedSet.size}/${this.totalChunks} chunks (safe to refresh)`;
    this.curSpeedMbps = 0;
    for (const xhr of this.activeXhrs.values()) xhr.abort();
    this.activeXhrs.clear();
    this._scheduleEmit(true);
  }

  resume() {
    if (this.status !== "paused" && this.status !== "failed") return;
    if (!this.sessionId) {
      this.start();
      return;
    }
    this.error = null;
    this.status = "uploading";
    this.phaseLabel = `Resuming ${this.pendingQueue.length} remaining chunks…`;
    this.startTime = performance.now();
    this.completedBytesPrev = this.getUploadedBytes();
    this.lastSpeedSamples = [{ t: this.startTime, bytes: this.completedBytesPrev }];
    this._scheduleEmit(true);
    this._pump();
  }

  async cancel() {
    this.status = "cancelled";
    this.phaseLabel = "Cancelled — temporary files removed";
    if (this._pollTimer) clearInterval(this._pollTimer);
    for (const xhr of this.activeXhrs.values()) xhr.abort();
    this.activeXhrs.clear();
    if (this.sessionId && this.token) {
      removeSavedSession(this.sessionId);
      try {
        await fetch(`/api/transfers/${encodeURIComponent(this.sessionId)}/cancel`, {
          method: "POST",
          headers: { "X-SSK-Token": this.token },
        });
      } catch {
        /* ignore */
      }
    }
    this._scheduleEmit(true);
  }

  async _finalize() {
    this.status = "processing";
    this.curSpeedMbps = 0;
    this.phaseLabel = "All chunks verified — initiating streaming reassembly & SSK engine…";
    this._scheduleEmit(true);
    try {
      const res = await fetch(`/api/transfers/${encodeURIComponent(this.sessionId)}/complete`, {
        method: "POST",
        headers: { "X-SSK-Token": this.token },
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Finalize failed.");
      this._pollStatus();
    } catch (err) {
      this.status = "failed";
      this.error = err.message;
      this.phaseLabel = err.message;
      this._scheduleEmit(true);
    }
  }

  _pollStatus() {
    if (this._pollTimer) clearInterval(this._pollTimer);
    this._pollTimer = setInterval(async () => {
      if (this._destroyed || this.status === "cancelled") {
        clearInterval(this._pollTimer);
        return;
      }
      try {
        const res = await fetch(`/api/transfers/${encodeURIComponent(this.sessionId)}/status?token=${encodeURIComponent(this.token)}`);
        const d = await res.json();
        this.processProgress = d.progress || null;
        if (d.progress?.message) this.phaseLabel = d.progress.message;
        if (d.status === "completed") {
          clearInterval(this._pollTimer);
          this.status = "completed";
          this.result = d.result;
          removeSavedSession(this.sessionId);
          this._scheduleEmit(true);
          if (this.onComplete) this.onComplete(this.result, this);
        } else if (d.status === "failed") {
          clearInterval(this._pollTimer);
          this.status = "failed";
          this.error = d.error || "Processing failed.";
          this.phaseLabel = this.error;
          this._scheduleEmit(true);
        } else {
          this._scheduleEmit(true);
        }
      } catch {
        /* transient poll miss; keep trying */
      }
    }, 350);
  }
}

/* ── Streaming HTTP Range / File System Access API Download Engine ── */

export async function streamingDownload(url, suggestedName, onProgress) {
  const supportsFS = typeof window.showSaveFilePicker === "function";

  // Probe total size & Range support
  const head = await fetch(url, { method: "GET", headers: { Range: "bytes=0-0" } });
  if (!head.ok && head.status !== 206) {
    throw new Error(`Download probe failed (HTTP ${head.status})`);
  }
  const contentRange = head.headers.get("content-range") || "";
  const match = contentRange.match(/\/(\d+)$/);
  const totalBytes = match ? parseInt(match[1], 10) : parseInt(head.headers.get("content-length") || "0", 10);
  const acceptsRange = head.status === 206 || (head.headers.get("accept-ranges") || "").includes("bytes");
  const t0 = performance.now();

  if (supportsFS && totalBytes > 0) {
    let handle;
    try {
      handle = await window.showSaveFilePicker({ suggestedName });
    } catch (err) {
      if (err.name === "AbortError") return { cancelled: true };
      throw err;
    }
    const writable = await handle.createWritable();
    const rangeSize = totalBytes >= 32 * 1024 * 1024 ? 16 * 1024 * 1024 : 4 * 1024 * 1024;
    let downloaded = 0;

    try {
      if (acceptsRange && totalBytes > rangeSize) {
        // Sequential ordered batches of 4 parallel Range fetches -> zero unbounded RAM!
        const ranges = [];
        for (let off = 0; off < totalBytes; off += rangeSize) {
          ranges.push([off, Math.min(totalBytes - 1, off + rangeSize - 1)]);
        }
        const batchSize = 4;
        for (let i = 0; i < ranges.length; i += batchSize) {
          const batch = ranges.slice(i, i + batchSize);
          const buffers = await Promise.all(
            batch.map(async ([s, e]) => {
              const r = await fetch(url, { headers: { Range: `bytes=${s}-${e}` } });
              if (!r.ok && r.status !== 206) throw new Error(`Range HTTP ${r.status}`);
              return r.arrayBuffer();
            })
          );
          for (const buf of buffers) {
            await writable.write(buf);
            downloaded += buf.byteLength;
            const dt = Math.max(0.05, (performance.now() - t0) / 1000);
            onProgress?.({
              downloaded,
              total: totalBytes,
              speedMbps: (downloaded / 1e6) / dt,
              method: "FS Access + Parallel Range (4×)",
            });
          }
        }
      } else {
        const resp = await fetch(url);
        const reader = resp.body.getReader();
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          await writable.write(value);
          downloaded += value.byteLength;
          const dt = Math.max(0.05, (performance.now() - t0) / 1000);
          onProgress?.({
            downloaded,
            total: totalBytes,
            speedMbps: (downloaded / 1e6) / dt,
            method: "FS Access Direct Stream",
          });
        }
      }
      await writable.close();
      return { ok: true, bytes: downloaded, method: "direct-to-disk" };
    } catch (err) {
      await writable.abort();
      throw err;
    }
  }

  // Graceful fallback for browsers without File System Access API (Firefox / Safari):
  // For files <= 256 MB stream into progress-tracked Blob; for huge files trigger native browser download stream
  if (totalBytes > 256 * 1024 * 1024) {
    const a = document.createElement("a");
    a.href = url;
    a.download = suggestedName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    return { ok: true, bytes: totalBytes, method: "native-browser-stream" };
  }

  const resp = await fetch(url);
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  const reader = resp.body.getReader();
  const chunks = [];
  let downloaded = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    downloaded += value.byteLength;
    const dt = Math.max(0.05, (performance.now() - t0) / 1000);
    onProgress?.({
      downloaded,
      total: totalBytes || downloaded,
      speedMbps: (downloaded / 1e6) / dt,
      method: "Streamed Fallback",
    });
  }
  const blob = new Blob(chunks, { type: "application/octet-stream" });
  const objUrl = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = objUrl;
  a.download = suggestedName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(objUrl), 5000);
  return { ok: true, bytes: downloaded, method: "blob-fallback" };
}

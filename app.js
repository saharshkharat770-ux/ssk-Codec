/* SSK Studio — 100% Browser-Embedded Client (Zero Backend Required!)
 * Works identically on GitHub Pages, localhost, and offline.
 */

import {
  SAMPLE_CATALOG,
  applyTransform,
  buildDiffPreview,
  compressPayload,
  corruptTestBytes,
  decodeSskArchival,
  decodeSskRawFrames,
  decompressPayload,
  extractVideoFramesInBrowser,
  generateSampleBinary,
  generateSampleFrames,
  inspectSskBytes,
  inspectSskFileSlice,
  invertTransform,
  optimizeArchival,
  optimizeRawFrames,
  runBrowserBenchmarkSuite,
  runBrowserTurboTest,
  saveBytesDirectly,
  sha256Hex,
  shannonH0,
  streamEncodeFileInBrowser,
} from "./ssk-engine.js?v=20261222c";

const state = {
  profile: "advanced",
  uploadMode: "archival",
  activeJob: null,
  activeSampleId: null,
  transfers: [],
  benchmarksLoaded: false,
  specLoaded: false,
  samplePreviews: new Map(),
};

const fmtBytes = (n) => {
  if (n === null || n === undefined || Number.isNaN(n)) return "—";
  const sign = n < 0 ? "-" : "";
  const abs = Math.abs(n);
  if (abs < 1024) return `${sign}${abs.toLocaleString()} B`;
  if (abs < 1024 ** 2) return `${sign}${(abs / 1024).toFixed(2)} KB`;
  if (abs < 1024 ** 3) return `${sign}${(abs / 1024 ** 2).toFixed(2)} MB`;
  return `${sign}${(abs / 1024 ** 3).toFixed(2)} GB`;
};

const esc = (s) =>
  String(s ?? "").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

// ── Ambient Canvas ───────────────────────────────────────────────────────────
function initHeroCanvas() {
  const canvas = document.getElementById("heroCanvas");
  if (!canvas?.getContext) return;
  const ctx = canvas.getContext("2d");
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  let w = 0, h = 0;
  const resize = () => {
    const r = canvas.parentElement.getBoundingClientRect();
    w = Math.max(1, r.width); h = Math.max(1, r.height);
    canvas.width = w * dpr; canvas.height = h * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  };
  resize();
  window.addEventListener("resize", resize);
  const pts = Array.from({ length: 42 }, (_, i) => ({
    x: Math.random() * w, y: Math.random() * h, vx: 0.18 + Math.random() * 0.45,
    r: 1 + Math.random() * 1.6,
    tone: i % 3 === 0 ? "rgba(201,169,110," : i % 3 === 1 ? "rgba(139,126,240," : "rgba(237,240,245,",
    alpha: 0.16 + Math.random() * 0.3,
  }));
  const tick = () => {
    ctx.clearRect(0, 0, w, h);
    ctx.strokeStyle = "rgba(201,169,110,0.08)"; ctx.lineWidth = 1;
    ctx.beginPath(); ctx.arc(w * 0.72, h * 0.48, Math.min(w, h) * 0.56, 0, Math.PI * 2); ctx.stroke();
    ctx.strokeStyle = "rgba(139,126,240,0.06)";
    ctx.beginPath(); ctx.arc(w * 0.72, h * 0.48, Math.min(w, h) * 0.38, 0, Math.PI * 2); ctx.stroke();
    for (const p of pts) {
      p.x += p.vx;
      if (p.x > w + 20) { p.x = -20; p.y = Math.random() * h; }
      ctx.fillStyle = `${p.tone}${p.alpha})`;
      ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2); ctx.fill();
    }
    requestAnimationFrame(tick);
  };
  if (!window.matchMedia("(prefers-reduced-motion: reduce)").matches) requestAnimationFrame(tick);
}

// ── Navigation ───────────────────────────────────────────────────────────────
function switchView(name) {
  document.querySelectorAll(".nav-tab").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${name}`));
  if (name === "benchmarks" && !state.benchmarksLoaded) loadBenchmarks(false);
  if (name === "spec" && !state.specLoaded) loadSystemMatrix();
  if (name === "inspector" && state.activeJob?.inspection) renderInspector(state.activeJob.inspection, state.activeJob);
  if (name === "transfers") renderTransfers();
}

document.querySelectorAll(".nav-tab").forEach((btn) => btn.addEventListener("click", () => switchView(btn.dataset.view)));
document.getElementById("brandHomeLink")?.addEventListener("click", (e) => { e.preventDefault(); switchView("studio"); });
document.getElementById("viewAllTransfersBtn")?.addEventListener("click", () => switchView("transfers"));

document.querySelectorAll("#profileGroup .seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.profile = btn.dataset.profile;
    document.querySelectorAll("#profileGroup .seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
  });
});
document.querySelectorAll("#uploadModeGroup .seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.uploadMode = btn.dataset.mode;
    document.querySelectorAll("#uploadModeGroup .seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
  });
});

// ── Direct Browser Hardware Telemetry ────────────────────────────────────────
async function refreshTelemetry() {
  const threads = navigator.hardwareConcurrency || 1;
  document.getElementById("sysCpu").textContent = `${threads} Threads`;
  document.getElementById("sysRam").textContent = navigator.deviceMemory ? `~${navigator.deviceMemory} GB Hint` : "Browser Managed";
  if (navigator.storage?.estimate) {
    try {
      const est = await navigator.storage.estimate();
      const free = Math.max(0, (est.quota || 0) - (est.usage || 0));
      document.getElementById("sysDisk").textContent = `${fmtBytes(free)} quota`;
    } catch {
      document.getElementById("sysDisk").textContent = "Local Disk API";
    }
  } else {
    document.getElementById("sysDisk").textContent = "Direct Disk";
  }
}

// ── Direct-to-Disk Save Helper (FS Access API + Fallback) ────────────────────
async function saveWithProgress(bytes, filename) {
  const panel = document.getElementById("dlProgressPanel");
  const bar = document.getElementById("dlBar");
  const nameEl = document.getElementById("dlName");
  const metaEl = document.getElementById("dlMeta");
  const methodEl = document.getElementById("dlMethod");
  panel.classList.remove("hidden");
  nameEl.textContent = `Saving ${filename}`;
  const t0 = performance.now();

  if (typeof window.showSaveFilePicker === "function") {
    try {
      const handle = await window.showSaveFilePicker({ suggestedName: filename });
      const w = await handle.createWritable();
      methodEl.textContent = "FS Access Direct";
      const step = 4 * 1024 * 1024;
      for (let off = 0; off < bytes.length; off += step) {
        const end = Math.min(bytes.length, off + step);
        await w.write(bytes.subarray(off, end));
        const pct = (end / Math.max(1, bytes.length)) * 100;
        bar.style.width = `${pct.toFixed(1)}%`;
        metaEl.textContent = `${fmtBytes(end)} / ${fmtBytes(bytes.length)}`;
      }
      await w.close();
      bar.style.width = "100%"; bar.classList.add("done");
      const dt = Math.max(0.001, (performance.now() - t0) / 1000);
      metaEl.textContent = `Saved ${fmtBytes(bytes.length)} directly to disk · ${(bytes.length / 1e6 / dt).toFixed(1)} MB/s`;
      return;
    } catch (err) {
      if (err.name === "AbortError") { metaEl.textContent = "Save cancelled."; return; }
    }
  }
  methodEl.textContent = "Blob Stream Fallback";
  saveBytesDirectly(bytes, filename);
  bar.style.width = "100%"; bar.classList.add("done");
  metaEl.textContent = `Downloaded ${fmtBytes(bytes.length)} cleanly from browser memory.`;
}

// ── File Upload / Processing Queue (100% Local in Browser!) ──────────────────
const vault = document.getElementById("uploadVault");
const vaultDrop = document.getElementById("vaultDrop");
const fileInput = document.getElementById("fileInput");

vaultDrop.addEventListener("click", (e) => { if (e.target.id !== "browseBtn") fileInput.click(); });
document.getElementById("browseBtn").addEventListener("click", (e) => { e.stopPropagation(); fileInput.click(); });
document.getElementById("transferAddFilesBtn").addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", () => { if (fileInput.files?.length) enqueueFiles(fileInput.files); fileInput.value = ""; });

["dragenter", "dragover"].forEach((ev) => vault.addEventListener(ev, (e) => { e.preventDefault(); vault.classList.add("dragover"); }));
["dragleave", "drop"].forEach((ev) => vault.addEventListener(ev, (e) => { e.preventDefault(); vault.classList.remove("dragover"); }));
vault.addEventListener("drop", (e) => { if (e.dataTransfer?.files?.length) enqueueFiles(e.dataTransfer.files); });

const STREAM_MODE_THRESHOLD = 64 * 1024 * 1024; // Files > 64 MB stream directly to disk (handles 200 GB+!)

async function enqueueFiles(fileList) {
  const files = Array.from(fileList);
  for (const file of files) {
    const useStreaming = state.uploadMode === "archival" && file.size > STREAM_MODE_THRESHOLD;
    let writable = null;
    let outName = `${file.name.replace(/\.[^/.]+$/, "") || file.name}.ssk`;

    if (useStreaming) {
      if (typeof window.showSaveFilePicker !== "function") {
        const failJob = {
          id: `tx_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
          name: file.name, size: file.size, mode: "archival_stream", profile: state.profile,
          status: "failed", pct: 0, speedMbps: 0,
          phase: "Files > 64 MB require Chrome or Edge (File System Access API) to stream directly to disk without crashing browser RAM, or use python cli.py encode --stream.",
          result: null, error: "showSaveFilePicker unavailable",
        };
        state.transfers.unshift(failJob);
        renderTransfers();
        continue;
      }
      // Call showSaveFilePicker IMMEDIATELY inside the user gesture so browser never blocks it!
      try {
        const handle = await window.showSaveFilePicker({ suggestedName: outName });
        writable = await handle.createWritable();
        outName = handle.name || outName;
      } catch (err) {
        if (err.name === "AbortError") continue;
        throw err;
      }
    }

    const job = {
      id: `tx_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      name: file.name, size: file.size, mode: useStreaming ? "archival_stream" : state.uploadMode, profile: state.profile,
      status: "processing", pct: 0, speedMbps: 0, phase: useStreaming ? "Streaming chunks directly to disk…" : "Reading file directly in browser…",
      result: null, error: null, cancelled: false,
    };
    state.transfers.unshift(job);
    renderTransfers();

    (async () => {
      const t0 = performance.now();
      try {
        let res;
        if (useStreaming) {
          res = await streamEncodeFileInBrowser(file, writable, job.profile, {
            isCancelled: () => job.cancelled,
            onProgress: (p) => {
              job.pct = p.pct;
              job.speedMbps = p.speedMbps;
              const eta = p.etaSec < 60 ? `${Math.ceil(p.etaSec)}s` : `${Math.floor(p.etaSec / 60)}m ${Math.ceil(p.etaSec % 60)}s`;
              job.phase = `Chunk ${p.chunkIndex}/${p.totalChunks} · ${fmtBytes(p.bytesRead)} / ${fmtBytes(p.totalBytes)} · H₀=${p.h0.toFixed(2)} · ETA ${eta} · ${p.deflateChunks}Δ/${p.rawChunks}R`;
              renderTransfers();
            },
          });
          res.output_filename = outName;
        } else if (job.mode === "raw_frames") {
          job.phase = "Decoding video frames via HTML5 <video>/<canvas>…"; renderTransfers();
          const { frames, w, h, fps, previews } = await extractVideoFramesInBrowser(file, 12, 256);
          job.pct = 45; job.phase = "Optimizing SSK-APT Spatial + Solid-GOP…"; renderTransfers();
          res = await optimizeRawFrames(frames, w, h, fps, file.name, job.profile);
          res.frame_previews = previews;
          if (frames.length >= 2) res.temporal_diff_preview = buildDiffPreview(frames[0], frames[1], w, h);
        } else {
          // <= 64 MB archival: read via File.slice() cleanly, run full multi-algorithm optimizer
          const ab = await file.arrayBuffer();
          const buf = new Uint8Array(ab);
          job.pct = 45; job.phase = `Running SSK ${job.profile.toUpperCase()} optimizer & SHA-256 verify…`; renderTransfers();
          res = await optimizeArchival(buf, file.name, job.profile);
        }
        job.status = "completed"; job.pct = 100;
        job.speedMbps = (file.size / 1e6) / Math.max(0.001, (performance.now() - t0) / 1000);
        job.phase = res.strict_smaller_accepted
          ? `Verified · saved ${res.winner.saving_pct.toFixed(2)}%${res.saved_directly_to_disk ? " (saved to disk)" : ""}`
          : `Verified lossless · refused ≥ original${res.saved_directly_to_disk ? " (saved to disk)" : ""}`;
        job.result = res;
        state.activeJob = res;
        renderResults(res);
      } catch (err) {
        job.status = job.cancelled ? "cancelled" : "failed";
        job.error = err.message;
        job.phase = err.message;
      }
      renderTransfers();
    })();
  }
}

function renderTransfers() {
  const active = state.transfers.filter((t) => t.status === "processing");
  const agg = active.reduce((s, t) => s + t.speedMbps, 0);
  document.getElementById("txAggActive").textContent = String(active.length);
  document.getElementById("txAggSpeed").textContent = `${agg.toFixed(1)} MB/s`;
  document.getElementById("txFsSupport").textContent = typeof window.showSaveFilePicker === "function" ? "FS Access Direct" : "Blob Stream";
  document.getElementById("txSavedCount").textContent = "0 (Local)";

  const inlinePanel = document.getElementById("inlineTransferPanel");
  const inlineList = document.getElementById("inlineTransferList");
  const fullList = document.getElementById("fullTransferList");
  if (!state.transfers.length) { inlinePanel.classList.add("hidden"); return; }

  const card = (t) => {
    const cls = t.status === "completed" ? "emerald" : t.status === "failed" ? "crimson" : "gold";
    return `<div class="transfer-card">
      <div class="tx-top">
        <div><div class="tx-name">${esc(t.name)}</div><div class="tx-sub">${esc(t.phase)} · ${esc(t.mode)} · ${esc(t.profile)}</div></div>
        <div style="display:flex;gap:8px;align-items:center">
          <span class="badge ${cls}">${esc(t.status)}</span>
          ${t.status === "processing" && t.mode === "archival_stream" ? `<button class="btn danger sm" data-cjob="${t.id}">Cancel</button>` : ""}
          ${t.result ? `<button class="btn emerald sm" data-vjob="${t.id}">View</button>${t.result.ssk_bytes ? `<button class="btn gold sm" data-djob="${t.id}">Save .ssk</button>` : `<span class="badge gold">SAVED TO DISK</span>`}` : ""}
        </div>
      </div>
      <div class="tx-bar-wrap"><div class="tx-bar-fill ${t.status === "completed" ? "done" : ""}" style="width:${t.pct.toFixed(1)}%"></div></div>
      <div class="tx-metrics">
        <div class="tx-m"><div class="tx-m-k">File Size</div><div class="tx-m-v">${fmtBytes(t.size)}</div></div>
        <div class="tx-m"><div class="tx-m-k">Speed</div><div class="tx-m-v" style="color:var(--gold-bright)">${t.speedMbps.toFixed(1)} MB/s</div></div>
        <div class="tx-m"><div class="tx-m-k">Runtime</div><div class="tx-m-v">Zero-Server JS</div></div>
        <div class="tx-m"><div class="tx-m-k">Compression</div><div class="tx-m-v">${t.result?.winner ? t.result.winner.compression_ratio.toFixed(2) + "×" : "—"}</div></div>
        <div class="tx-m"><div class="tx-m-k">Output .ssk</div><div class="tx-m-v">${t.result?.winner ? fmtBytes(t.result.winner.ssk_size) : "—"}</div></div>
        <div class="tx-m"><div class="tx-m-k">SHA-256</div><div class="tx-m-v" style="color:var(--emerald)">${t.result?.strict_lossless_verified ? "EXACT" : "—"}</div></div>
      </div>
    </div>`;
  };
  inlinePanel.classList.remove("hidden");
  inlineList.innerHTML = state.transfers.slice(0, 3).map(card).join("");
  fullList.innerHTML = state.transfers.map(card).join("");
  const bind = (root) => {
    root.querySelectorAll("[data-cjob]").forEach((b) => b.onclick = () => {
      const tx = state.transfers.find((x) => x.id === b.dataset.cjob);
      if (tx) { tx.cancelled = true; tx.phase = "Cancelling after current chunk…"; renderTransfers(); }
    });
    root.querySelectorAll("[data-vjob]").forEach((b) => b.onclick = () => {
      const tx = state.transfers.find((x) => x.id === b.dataset.vjob);
      if (tx?.result) { state.activeJob = tx.result; renderResults(tx.result); switchView("studio"); }
    });
    root.querySelectorAll("[data-djob]").forEach((b) => b.onclick = () => {
      const tx = state.transfers.find((x) => x.id === b.dataset.djob);
      if (tx?.result?.ssk_bytes) saveWithProgress(tx.result.ssk_bytes, tx.result.output_filename);
    });
  };
  bind(inlineList); bind(fullList);
}

// ── Live Samples ─────────────────────────────────────────────────────────────
function setWbLoading(active, msg = "") {
  const el = document.getElementById("workbenchLoading");
  el.classList.toggle("active", active);
  if (msg) document.getElementById("workbenchLoadingText").textContent = msg;
}

function renderSampleGrid() {
  const grid = document.getElementById("sampleGrid");
  grid.innerHTML = SAMPLE_CATALOG.map((s) => {
    const badgeCls = s.badge === "Refusal Gate" ? "amber" : (s.badge === "Extreme Gain" || s.badge === "High Gain") ? "emerald" : s.badge === "Stress Test" ? "crimson" : "violet";
    let thumb = `<div class="sample-thumb" style="display:grid;place-items:center;font-family:var(--font-mono);font-size:10.5px;color:var(--gold);letter-spacing:0.1em">BINARY ARCHIVAL</div>`;
    if (s.mode === "raw_frames") {
      if (!state.samplePreviews.has(s.id)) {
        const g = generateSampleFrames(s.id);
        state.samplePreviews.set(s.id, g.previews[1] || g.previews[0]);
      }
      thumb = `<img class="sample-thumb" src="${state.samplePreviews.get(s.id)}" alt="${esc(s.title)}" />`;
    }
    return `<button class="sample-card ${state.activeSampleId === s.id ? "active" : ""}" data-sample="${esc(s.id)}">
      ${thumb}
      <div class="sample-top"><span class="sample-title">${esc(s.title)}</span><span class="badge ${badgeCls}">${esc(s.badge)}</span></div>
      <div class="sample-spec">${esc(s.spec)}</div>
      <div class="sample-desc">${esc(s.description)}</div>
    </button>`;
  }).join("");
  grid.querySelectorAll(".sample-card").forEach((c) => c.addEventListener("click", () => runSample(c.dataset.sample)));
}

async function runSample(sampleId) {
  state.activeSampleId = sampleId;
  renderSampleGrid();
  setWbLoading(true, `Running embedded browser SSK engine on "${sampleId}" (${state.profile.toUpperCase()})…`);
  document.getElementById("corruptResult").classList.add("hidden");
  await new Promise((r) => setTimeout(r, 15));
  try {
    const meta = SAMPLE_CATALOG.find((s) => s.id === sampleId);
    let res;
    if (meta.mode === "raw_frames") {
      const { frames, w, h, fps, filename, previews } = generateSampleFrames(sampleId);
      res = await optimizeRawFrames(frames, w, h, fps, filename, state.profile);
      res.frame_previews = previews;
      res.temporal_diff_preview = buildDiffPreview(frames[0], frames[1], w, h);
    } else {
      const { data, filename } = generateSampleBinary(sampleId);
      res = await optimizeArchival(data, filename, state.profile);
    }
    state.activeJob = res;
    renderResults(res);
  } finally {
    setWbLoading(false);
  }
}

function renderResults(data) {
  document.getElementById("resultsWrap").classList.remove("hidden");
  const accepted = Boolean(data.strict_smaller_accepted);
  const win = data.winner;
  const ver = data.verification || {};
  const origSz = data.original_size;
  const sskSz = win ? win.ssk_size : 0;
  const saved = win ? win.bytes_saved : 0;
  const overhead = win ? win.overhead_bytes : 0;

  document.getElementById("compareHero").innerHTML = `
    <div>
      <div class="compare-side-label">ORIGINAL SOURCE · ${esc(data.filename)}</div>
      <div class="compare-size">${origSz.toLocaleString()} <span style="font-size:13px;color:var(--mist)">B</span></div>
      <div class="mono" style="font-size:11.5px;color:var(--silver)">${fmtBytes(origSz)} · ${esc(data.mode)} · IN-BROWSER</div>
    </div>
    <div class="compare-arrow">
      ${win ? `${win.compression_ratio.toFixed(2)}×` : "—"}<br/>
      <span style="font-size:10px;color:${saved > 0 ? "var(--emerald)" : "var(--amber)"}">${win ? (win.saving_pct >= 0 ? "−" : "+") + Math.abs(win.saving_pct).toFixed(2) + "%" : "—"}</span>
    </div>
    <div style="text-align:right">
      <div class="compare-side-label">VERIFIED .SSK v1.0 OUTPUT</div>
      <div class="compare-size" style="color:${accepted ? "var(--gold-bright)" : "var(--amber)"}">${sskSz.toLocaleString()} <span style="font-size:13px;color:var(--mist)">B</span></div>
      <div class="mono" style="font-size:11.5px;color:var(--silver)">${fmtBytes(sskSz)} · ${saved >= 0 ? saved.toLocaleString() + " B saved" : Math.abs(saved).toLocaleString() + " B bloated"}</div>
    </div>`;

  const banner = document.getElementById("verdictBanner");
  banner.className = `verdict ${accepted ? "accepted" : "rejected"}`;
  document.getElementById("verdictTitle").textContent = accepted ? `ACCEPTED · ZERO-LOSS VERIFIED (${data.mode.toUpperCase()})` : `REFUSED · NO SMALLER LOSSLESS REPRESENTATION FOUND`;
  document.getElementById("verdictMsg").textContent = data.status_message;

  const dlSsk = document.getElementById("downloadSskBtn");
  const dlDec = document.getElementById("downloadDecodedBtn");
  const corruptBtn = document.getElementById("corruptTestBtn");
  if (data.saved_directly_to_disk) {
    dlSsk.textContent = "Saved Directly to Disk";
    dlSsk.disabled = true;
    dlDec.classList.add("hidden");
    corruptBtn.classList.add("hidden");
  } else {
    dlSsk.disabled = false;
    dlDec.classList.remove("hidden");
    corruptBtn.classList.remove("hidden");
    dlSsk.textContent = accepted ? "Save .ssk to Disk" : "Save .ssk (Larger)";
    dlSsk.onclick = () => data.ssk_bytes && saveWithProgress(data.ssk_bytes, data.output_filename);
    dlDec.onclick = () => data.decoded_bytes && saveWithProgress(data.decoded_bytes, data.filename);
    corruptBtn.onclick = () => {
      const d = corruptTestBytes(data.ssk_bytes, "payload");
      const el = document.getElementById("corruptResult");
      el.classList.remove("hidden");
      el.innerHTML = `<div class="verdict ${d.corruption_detected ? "accepted" : "rejected"}" style="margin:0"><div>
        <div class="verdict-title">${d.corruption_detected ? "PASS · 1-BIT CORRUPTION DETECTED & REJECTED" : "ALERT · NOT DETECTED"}</div>
        <div class="verdict-msg mono" style="font-size:12px">Flipped 1 bit at offset ${esc(d.flipped_offset)} (${esc(d.before_hex)} → ${esc(d.after_hex)}) · "${esc(d.error_reported)}"</div>
      </div></div>`;
    };
  }
  document.getElementById("openInspectorBtn").onclick = () => switchView("inspector");

  document.getElementById("kpiGrid").innerHTML = `
    <div class="kpi"><div class="kpi-label">Original Size</div><div class="kpi-value">${origSz.toLocaleString()}</div><div class="kpi-sub">bytes · exact</div></div>
    <div class="kpi"><div class="kpi-label">Total .ssk Size</div><div class="kpi-value" style="color:${accepted ? "var(--gold-bright)" : "var(--amber)"}">${sskSz.toLocaleString()}</div><div class="kpi-sub">incl. ${overhead.toLocaleString()} B overhead</div></div>
    <div class="kpi"><div class="kpi-label">Ratio</div><div class="kpi-value" style="color:#c4bdfa">${win ? win.compression_ratio.toFixed(3) : "—"}×</div><div class="kpi-sub">orig / total .ssk</div></div>
    <div class="kpi"><div class="kpi-label">Storage Saved</div><div class="kpi-value" style="color:${saved > 0 ? "var(--emerald)" : "var(--amber)"}">${win ? (win.saving_pct >= 0 ? "+" : "") + win.saving_pct.toFixed(2) + "%" : "—"}</div><div class="kpi-sub">${fmtBytes(Math.abs(saved))} ${saved >= 0 ? "saved" : "bloated"}</div></div>
    <div class="kpi"><div class="kpi-label">Search Budget</div><div class="kpi-value">${data.verified_candidates}/${data.total_candidates}</div><div class="kpi-sub">${data.optimization_ms.toFixed(0)} ms${data.pruned_candidates ? ` · ${data.pruned_candidates} pruned` : ""}</div></div>
    <div class="kpi"><div class="kpi-label">Winner Codec</div><div class="kpi-value" style="font-size:13px">${esc(win?.codec || "—")}</div><div class="kpi-sub">${esc(win?.transform || "—")}</div></div>`;

  const stPanel = document.getElementById("stageTelemetryPanel");
  if (data.stages) {
    stPanel.classList.remove("hidden");
    document.getElementById("stageWorkerBadge").textContent = `IN-BROWSER ENGINE · ${data.pruned_candidates || 0} PRUNED`;
    document.getElementById("stageMetricsGrid").innerHTML = `
      <div class="tx-m"><div class="tx-m-k">Analyze</div><div class="tx-m-v">${data.stages.analyze_ms.toFixed(1)} ms</div></div>
      <div class="tx-m"><div class="tx-m-k">Optimize Search</div><div class="tx-m-v">${data.stages.search_parallel_ms.toFixed(1)} ms</div></div>
      <div class="tx-m"><div class="tx-m-k">Round-Trip Verify</div><div class="tx-m-v" style="color:var(--emerald)">${data.stages.verify_ms.toFixed(1)} ms</div></div>
      <div class="tx-m"><div class="tx-m-k">Throughput</div><div class="tx-m-v" style="color:var(--gold-bright)">${data.stages.throughput_mbps.toFixed(2)} MB/s</div></div>
      <div class="tx-m"><div class="tx-m-k">Checksum Path</div><div class="tx-m-v">CRC32 + WebCrypto</div></div>`;
  }

  document.getElementById("candMeta").textContent = `${data.filename} · Profile: ${data.profile.toUpperCase()} · Executed 100% locally in your browser (zero server upload)`;
  const maxBar = Math.max(origSz, ...data.candidates.filter((c) => c.ssk_size > 0).map((c) => c.ssk_size));
  document.getElementById("candidatesBody").innerHTML = data.candidates.map((c, idx) => {
    if (!c.verified) return `<tr><td>${esc(c.label)}</td><td class="mono">${esc(c.transform)}</td><td class="mono">${esc(c.codec)}</td><td colspan="6" style="color:var(--crimson)">${esc(c.error || "Failed")}</td><td><span class="badge crimson">DISCARD</span></td></tr>`;
    const isWin = idx === 0 && c.accepted;
    const pctW = Math.min(100, (c.ssk_size / Math.max(1, maxBar)) * 100);
    return `<tr class="${isWin ? "winner-row" : ""}">
      <td><strong>${esc(c.label)}</strong>${c.dedup_hits ? ` <span class="badge violet">${c.dedup_hits} dedup</span>` : ""}${c.temporal_frames ? ` <span class="badge">${c.temporal_frames} Δf</span>` : ""}</td>
      <td class="mono" style="color:var(--silver)">${esc(c.transform)}</td>
      <td class="mono">${esc(c.codec)}</td>
      <td class="mono"><strong>${c.ssk_size.toLocaleString()}</strong></td>
      <td class="mono" style="color:var(--mist)">${c.overhead_bytes.toLocaleString()} B</td>
      <td class="mono">${c.compression_ratio.toFixed(2)}×</td>
      <td class="mono" style="color:${c.saving_pct > 0 ? "var(--emerald)" : "var(--amber)"}">${c.saving_pct.toFixed(2)}%</td>
      <td><div class="bar-track"><div class="bar-fill ${isWin ? "gold" : c.accepted ? "" : "amber"}" style="width:${pctW.toFixed(1)}%"></div></div></td>
      <td class="mono" style="color:var(--mist)">${c.encode_ms.toFixed(0)}/${c.decode_ms.toFixed(0)} ms</td>
      <td>${isWin ? `<span class="badge gold">WINNER</span>` : c.accepted ? `<span class="badge violet">VALID</span>` : `<span class="badge amber">≥ ORIG</span>`}</td>
    </tr>`;
  }).join("");

  const fpPanel = document.getElementById("framePreviewPanel");
  if (data.frame_previews?.length) {
    fpPanel.classList.remove("hidden");
    const labels = ["Frame 0 (Keyframe)", "Mid Frame", "Final Frame"];
    let html = data.frame_previews.map((src, i) => `<div class="frame-card"><img src="${src}" alt="${labels[i] || "Frame"}" /><span>${labels[i] || `Frame ${i}`}</span></div>`).join("");
    if (data.temporal_diff_preview) html += `<div class="frame-card"><img src="${data.temporal_diff_preview}" alt="Temporal residual" /><span style="color:var(--gold-bright)">|F₁ − F₀| × 4 Residual</span></div>`;
    document.getElementById("frameStrip").innerHTML = html;
  } else fpPanel.classList.add("hidden");

  const an = data.analysis || {};
  document.getElementById("analysisClass").textContent = an.classification || "Analyzed";
  document.getElementById("entropyStats").innerHTML = `
    <div class="kpi"><div class="kpi-label">Shannon H₀</div><div class="kpi-value" style="font-size:15px">${an.h0?.toFixed(3) ?? "—"}</div><div class="kpi-sub">bits/byte</div></div>
    <div class="kpi"><div class="kpi-label">Markov H₁</div><div class="kpi-value" style="font-size:15px">${an.h1?.toFixed(3) ?? "—"}</div><div class="kpi-sub">H(Xₜ|Xₜ₋₁)</div></div>
    <div class="kpi"><div class="kpi-label">Best Stride</div><div class="kpi-value" style="font-size:15px">${an.best_stride ?? "—"} B</div><div class="kpi-sub">ΔH₀ ${an.best_stride_h0?.toFixed(2) ?? "—"}</div></div>
    <div class="kpi"><div class="kpi-label">Dup Blocks</div><div class="kpi-value" style="font-size:15px">${((an.duplicate_block_ratio || 0) * 100).toFixed(1)}%</div><div class="kpi-sub">exact matches</div></div>
    <div class="kpi"><div class="kpi-label">Zero Ratio</div><div class="kpi-value" style="font-size:15px">${((an.zero_ratio || 0) * 100).toFixed(1)}%</div><div class="kpi-sub">0x00 density</div></div>
    <div class="kpi"><div class="kpi-label">H₁ Floor</div><div class="kpi-value" style="font-size:15px">${fmtBytes(an.h1_min_bytes)}</div><div class="kpi-sub">est. minimum</div></div>`;
  drawBarChart("chunkEntropySvg", (an.chunk_profile || []).map((c) => c.h0), 8.0, "#8b7ef0", "bits/byte (0..8)");
  drawBarChart("histogramSvg", an.histogram || [], Math.max(1, ...(an.histogram || [1])), "#c9a96e", "byte density 0x00..0xFF");
  drawBarChart("autocorrSvg", (an.autocorr || []).map((a) => 8.0 - a.delta_h0), 8.0, "#22c58b", "delta gain (8 - H₀) lags 1..32");

  const vb = document.getElementById("verifyBadge");
  if (!data.strict_lossless_verified) { vb.className = "badge crimson"; vb.textContent = "FAILED"; }
  else if (accepted) { vb.className = "badge emerald"; vb.textContent = "ALL CHECKS PASSED"; }
  else { vb.className = "badge amber"; vb.textContent = "ZERO-LOSS OK · REFUSED ≥ ORIG"; }

  const checks = [
    ["SHA-256 Match", ver.sha256_match],
    ["Byte-for-Byte Exact", data.mode === "raw_frames" ? ver.max_pixel_error === 0 : ver.exact_byte_match],
    ["CRC-32 (hdr+data)", ver.container_crc_ok],
    ["Header/Footer Integrity", ver.header_footer_ok],
    ["Size / Frame Count", data.mode === "raw_frames" ? ver.frame_count_ok : ver.size_match],
    ["Condition B (S < S₀)", accepted],
  ];
  document.getElementById("verifyList").innerHTML = checks.map(([lbl, ok]) =>
    `<div class="verify-item"><span>${esc(lbl)}</span><span class="badge ${ok ? "emerald" : "amber"}">${ok ? "PASS" : lbl.includes("Condition B") ? "REFUSED" : "FAIL"}</span></div>`
  ).join("");
  document.getElementById("shaBox").innerHTML =
    `<span style="color:var(--mist)">ORIG SHA-256:</span> <span style="color:var(--platinum)">${esc(ver.sha256_original)}</span><br/>` +
    `<span style="color:var(--mist)">DEC&nbsp; SHA-256:</span> <span style="color:${ver.sha256_match ? "var(--emerald)" : "var(--crimson)"}">${esc(ver.sha256_decoded)}</span>`;
}

function drawBarChart(svgId, values, maxVal, color, caption) {
  const svg = document.getElementById(svgId);
  if (!svg) return;
  const W = 460, H = 140, padB = 18, plotH = H - padB - 6;
  if (!values?.length) { svg.innerHTML = `<text x="230" y="72" text-anchor="middle" fill="#697284" font-family="monospace" font-size="11">No data</text>`; return; }
  const n = values.length, bw = W / n;
  const bars = values.map((v, i) => {
    const h = Math.max(0.6, (Math.max(0, v) / Math.max(maxVal, 1e-6)) * plotH);
    return `<rect x="${(i * bw).toFixed(2)}" y="${(6 + plotH - h).toFixed(2)}" width="${Math.max(0.7, bw - (n > 80 ? 0.1 : 1.0)).toFixed(2)}" height="${h.toFixed(2)}" fill="${color}" fill-opacity="0.82"/>`;
  }).join("");
  svg.innerHTML = `<line x1="0" y1="${6 + plotH}" x2="${W}" y2="${6 + plotH}" stroke="rgba(255,255,255,0.10)"/>${bars}<text x="${W - 4}" y="${H - 4}" text-anchor="end" fill="#697284" font-family="monospace" font-size="9.5">${esc(caption)}</text>`;
}

// ── Math Lab (100% Client-Side!) ─────────────────────────────────────────────
let mathInputMode = "text";
document.querySelectorAll("[data-math-preset]").forEach((btn) => {
  btn.addEventListener("click", () => {
    mathInputMode = btn.dataset.mathPreset;
    if (mathInputMode === "preset_sine") {
      document.getElementById("mathTransformSelect").value = "delta2";
      document.getElementById("mathInput").value = "[Binary preset active: 512 smooth uint16 sine samples (1,024 B)]";
    } else if (mathInputMode === "preset_log") {
      document.getElementById("mathTransformSelect").value = "bwt_mtf_rle0";
      document.getElementById("mathInput").value = "[Binary preset active: 16 repeated JSON telemetry frames]";
    } else {
      document.getElementById("mathTransformSelect").value = "delta1";
      document.getElementById("mathInput").value = "[Binary preset active: 1,024 CSPRNG bytes — entropy control]";
    }
    runMathLab();
  });
});
document.getElementById("mathInput").addEventListener("input", () => { mathInputMode = "text"; });
document.getElementById("runMathBtn").addEventListener("click", runMathLab);
document.getElementById("mathTransformSelect").addEventListener("change", runMathLab);

async function runMathLab() {
  const transform = document.getElementById("mathTransformSelect").value;
  const out = document.getElementById("mathResults");
  let data;
  if (mathInputMode === "preset_sine") {
    data = new Uint8Array(1024); const dv = new DataView(data.buffer);
    for (let i = 0; i < 512; i++) dv.setUint16(i * 2, Math.round(32768 + 20000 * Math.sin(i * 0.08)), true);
  } else if (mathInputMode === "preset_log") {
    data = new TextEncoder().encode('{"frame":1,"codec":"SSK","mode":"lossless","pred":"MED","crc":"ok"}\n'.repeat(16));
  } else if (mathInputMode === "preset_random") {
    data = new Uint8Array(1024);
    crypto.getRandomValues(data);
  } else {
    data = new TextEncoder().encode(document.getElementById("mathInput").value);
  }
  if (!data.length) return;
  const tOut = applyTransform(data, transform, 4);
  const restored = invertTransform(tOut, transform, 4);
  const exact = restored.length === data.length && restored.every((v, i) => v === data[i]);
  const h0b = shannonH0(data), h0a = shannonH0(tOut);
  const coders = ["deflate", "gzip", "ssk_rc_o0", "ssk_rc_o1"];
  if (data.length <= 4096) coders.push("ssk_cm2");
  const rows = [];
  for (const c of coders) {
    const rc = await compressPayload(data, c);
    const tc = await compressPayload(tOut, c);
    const d1 = await decompressPayload(rc, c);
    const d2 = invertTransform(await decompressPayload(tc, c), transform, 4);
    const ok = d1.every((v, i) => v === data[i]) && d2.every((v, i) => v === data[i]);
    rows.push({ codec: c, raw: rc.length, tr: tc.length, gain: rc.length - tc.length, ok });
  }
  rows.sort((a, b) => Math.min(a.raw, a.tr) - Math.min(b.raw, b.tr));
  const maxB = Math.max(data.length, ...rows.map((r) => Math.max(r.raw, r.tr)));
  const hex64 = (b) => Array.from(b.subarray(0, 64)).map((x) => x.toString(16).padStart(2, "0")).join(" ");
  out.innerHTML = `
    <div class="kpi-grid" style="grid-template-columns:repeat(5,minmax(0,1fr))">
      <div class="kpi"><div class="kpi-label">Input Size</div><div class="kpi-value">${data.length.toLocaleString()} B</div></div>
      <div class="kpi"><div class="kpi-label">Transformed</div><div class="kpi-value">${tOut.length.toLocaleString()} B</div></div>
      <div class="kpi"><div class="kpi-label">H₀ Before</div><div class="kpi-value" style="color:#c4bdfa">${h0b.toFixed(3)}</div><div class="kpi-sub">bits/byte</div></div>
      <div class="kpi"><div class="kpi-label">H₀ After</div><div class="kpi-value" style="color:${h0b - h0a > 0 ? "var(--emerald)" : "var(--amber)"}">${h0a.toFixed(3)}</div><div class="kpi-sub">Δ ${(h0b - h0a) >= 0 ? "-" : "+"}${Math.abs(h0b - h0a).toFixed(3)} bpb</div></div>
      <div class="kpi"><div class="kpi-label">Inverse Proof</div><div class="kpi-value" style="color:${exact ? "var(--emerald)" : "var(--crimson)"}">${exact ? "EXACT" : "FAIL"}</div><div class="kpi-sub">100% browser verified</div></div>
    </div>
    <div class="grid-2" style="margin-bottom:14px">
      <div class="sha-box"><span style="color:var(--gold)">RAW HEX (64B):</span><br/>${hex64(data)}</div>
      <div class="sha-box"><span style="color:var(--emerald)">TRANSFORMED (${esc(transform)}):</span><br/>${hex64(tOut)}</div>
    </div>
    <div class="table-wrap"><table>
      <thead><tr><th>Browser Coder</th><th>Raw</th><th>After ${esc(transform)}</th><th>Delta</th><th>Comparison</th><th>Inverse</th></tr></thead>
      <tbody>${rows.map((r) => `<tr>
        <td class="mono"><strong>${esc(r.codec)}</strong></td>
        <td class="mono">${r.raw.toLocaleString()} B</td>
        <td class="mono" style="color:${r.gain > 0 ? "var(--emerald)" : "var(--platinum)"}"><strong>${r.tr.toLocaleString()} B</strong></td>
        <td class="mono" style="color:${r.gain > 0 ? "var(--emerald)" : r.gain < 0 ? "var(--amber)" : "var(--mist)"}">${r.gain >= 0 ? "-" : "+"}${Math.abs(r.gain)} B</td>
        <td style="min-width:140px"><div class="bar-track" style="margin-bottom:3px"><div class="bar-fill muted" style="width:${(r.raw / maxB * 100).toFixed(1)}%"></div></div><div class="bar-track"><div class="bar-fill ${r.gain > 0 ? "gold" : ""}" style="width:${(r.tr / maxB * 100).toFixed(1)}%"></div></div></td>
        <td><span class="badge ${r.ok ? "emerald" : "crimson"}">${r.ok ? "EXACT" : "FAIL"}</span></td>
      </tr>`).join("")}</tbody>
    </table></div>`;
}

// ── Binary Inspector (100% Client-Side!) ─────────────────────────────────────
document.getElementById("uploadSskBtn").addEventListener("click", () => document.getElementById("inspectFileInput").click());
document.getElementById("inspectFileInput").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  try {
    if (file.size > STREAM_MODE_THRESHOLD) {
      const ins = await inspectSskFileSlice(file);
      renderInspector(ins, { filename: file.name.replace(/\.ssk$/i, "") });
    } else {
      const buf = new Uint8Array(await file.arrayBuffer());
      const ins = inspectSskBytes(buf);
      const decoded = ins.mode === "archival" ? await decodeSskArchival(buf) : null;
      renderInspector(ins, { ssk_bytes: buf, output_filename: file.name, decoded_bytes: decoded, filename: file.name.replace(/\.ssk$/i, "") });
    }
  } catch (err) {
    document.getElementById("inspectorContent").innerHTML = `<div class="verdict rejected"><div><div class="verdict-title">INVALID OR CORRUPTED .SSK CONTAINER</div><div class="verdict-msg mono">${esc(err.message)}</div></div></div>`;
  }
});

const SEC_COLORS = { SUPER: "#e6cca0", SSST: "#8b7ef0", SSCK: "#22c58b", SSIX: "#c9a96e", SSMD: "#64748b", SSKE: "#e55c6c" };
function renderInspector(ins, job) {
  const total = Math.max(1, ins.total_size);
  const segs = ins.sections.map((s) => `<div class="section-seg" style="width:${Math.max(3, (s.size / total) * 100).toFixed(2)}%;background:${SEC_COLORS[s.tag] || "#64748b"}" title="${esc(s.name)}">${esc(s.tag)}</div>`).join("");
  const hexRows = (rows) => rows.map((r) => `<div class="hex-row"><span class="hex-off">${esc(r.offset)}</span><span class="hex-bytes">${esc(r.hex)}</span><span class="hex-asc">${esc(r.ascii)}</span></div>`).join("");
  document.getElementById("inspectorContent").innerHTML = `
    <div class="verdict accepted">
      <div><div class="verdict-title">VALID .SSK v${esc(ins.version)} · ALL SECTION CRCs PASSED</div><div class="verdict-msg mono" style="font-size:12px">Mode: ${esc(ins.mode)} · Profile: ${esc(ins.profile)} · Chunks: ${ins.chunk_count} · Overhead: ${ins.overhead_bytes.toLocaleString()} B (${ins.overhead_pct}%)</div></div>
      <div class="verdict-actions">
        ${job?.ssk_bytes ? `<button class="btn gold sm" id="insDlSsk">Save .ssk</button>` : ""}
        ${job?.decoded_bytes ? `<button class="btn sm" id="insDlDec">Save Decoded</button>` : ""}
      </div>
    </div>
    <h3>Proportional Container Layout (${ins.total_size.toLocaleString()} bytes)</h3>
    <div class="section-bar">${segs}</div>
    <div class="grid-2" style="margin-bottom:16px">
      <div class="table-wrap"><table><thead><tr><th>Tag</th><th>Section</th><th>Offset</th><th>Size</th><th>CRC</th></tr></thead><tbody>${ins.sections.map((s) => `<tr><td><span class="badge" style="color:${SEC_COLORS[s.tag]};border-color:${SEC_COLORS[s.tag]}">${esc(s.tag)}</span></td><td>${esc(s.name)}</td><td class="mono">0x${s.offset.toString(16).padStart(4, "0")}</td><td class="mono">${s.size.toLocaleString()} B</td><td><span class="badge emerald">OK</span></td></tr>`).join("")}</tbody></table></div>
      <div class="sha-box" style="margin-top:0"><span style="color:var(--gold)">SUPERBLOCK CRC:</span> ${esc(ins.superblock_crc32c)}<br/><span style="color:var(--emerald)">ORIGINAL SHA-256:</span> ${esc(ins.original_sha256)}<br/><br/><span style="color:var(--mist)">SSST:</span> ${esc(JSON.stringify(ins.streams))}<br/><br/><span style="color:var(--mist)">SSMD:</span> ${esc(JSON.stringify(ins.metadata))}</div>
    </div>
    <h3>Chunk Table (${ins.chunks.length} / ${ins.chunk_count})</h3>
    <div class="table-wrap" style="margin-bottom:16px"><table><thead><tr><th>#</th><th>Offset</th><th>Codec</th><th>Transform</th><th>Raw → Stored</th><th>PTS</th><th>Flags</th><th>CRC</th></tr></thead><tbody>${ins.chunks.map((c) => `<tr><td class="mono">${c.index}</td><td class="mono">0x${c.offset.toString(16)}</td><td class="mono">${esc(c.codec)}</td><td class="mono">${esc(c.transform)}</td><td class="mono">${c.raw_size.toLocaleString()} → <strong>${c.stored_size.toLocaleString()}</strong></td><td class="mono">${c.pts_ms}</td><td>${c.keyframe ? `<span class="badge gold">KF</span> ` : ""}${c.temporal ? `<span class="badge violet">Δ</span> ` : ""}${c.dedup_ref ? `<span class="badge emerald">DEDUP</span>` : ""}</td><td class="mono" style="color:var(--mist)">${esc(c.crc32c)}</td></tr>`).join("")}</tbody></table></div>
    <div class="grid-2"><div><h3>Superblock Hex</h3><div class="hex-dump">${hexRows(ins.header_hex)}</div></div><div><h3>Footer Hex (SSKE)</h3><div class="hex-dump">${hexRows(ins.footer_hex)}</div></div></div>`;
  document.getElementById("insDlSsk")?.addEventListener("click", () => saveWithProgress(job.ssk_bytes, job.output_filename));
  document.getElementById("insDlDec")?.addEventListener("click", () => saveWithProgress(job.decoded_bytes, job.filename));
}

// ── Live Browser Benchmarks & Turbo Test ─────────────────────────────────────
document.getElementById("runBenchBtn").addEventListener("click", () => loadBenchmarks(true));
async function loadBenchmarks() {
  const profile = document.getElementById("benchProfileSelect").value;
  const loader = document.getElementById("benchLoading");
  loader.classList.add("active");
  try {
    const d = await runBrowserBenchmarkSuite(profile);
    state.benchmarksLoaded = true;
    const noteEl = document.getElementById("benchNote");
    noteEl.classList.remove("hidden");
    noteEl.textContent = `Executed 100% live inside your browser (${d.suite_elapsed_ms} ms) — zero server calls. For Zstd-22, LZMA2, BZip2, Brotli-11 & multi-GB streaming, run python cli.py locally.`;
    const keys = Array.from(new Set(d.results.flatMap((r) => Object.keys(r.baselines))));
    document.getElementById("benchContent").innerHTML = `
      <div class="table-wrap" style="margin-bottom:18px"><table>
        <thead><tr><th>Workload</th><th>Original</th><th>SSK Winner</th><th>Ratio</th>${keys.map((k) => `<th>${esc(k)}</th>`).join("")}<th>Recipe</th><th>Status</th></tr></thead>
        <tbody>${d.results.map((r) => {
          const bestB = Math.min(...Object.values(r.baselines));
          return `<tr>
            <td><strong>${esc(r.name)}</strong><br/><span class="mono" style="font-size:10px;color:var(--mist)">${esc(r.mode)} · ${r.candidates_tested} cands</span></td>
            <td class="mono">${fmtBytes(r.original_bytes)}</td>
            <td class="mono" style="color:${r.ssk_accepted ? "var(--gold-bright)" : "var(--amber)"}"><strong>${r.ssk_bytes.toLocaleString()} B</strong></td>
            <td class="mono">${r.ssk_ratio.toFixed(2)}×</td>
            ${keys.map((k) => `<td class="mono" style="color:var(--silver)">${r.baselines[k].toLocaleString()} B</td>`).join("")}
            <td class="mono" style="font-size:10.5px;color:var(--silver)">${esc(r.ssk_recipe)}</td>
            <td>${r.ssk_accepted ? `<span class="badge ${r.ssk_bytes <= bestB ? "gold" : "emerald"}">${r.ssk_bytes <= bestB ? "BEST" : "VERIFIED"}</span>` : `<span class="badge amber">REFUSED</span>`}</td>
          </tr>`;
        }).join("")}</tbody>
      </table></div>
      <div class="grid-2">${d.results.map((r) => {
        const entries = [["SSK v1.0 (total)", r.ssk_bytes, r.ssk_accepted ? "gold" : "amber"], ...Object.entries(r.baselines).map(([k, v]) => [k, v, "muted"])].sort((a, b) => a[1] - b[1]);
        const maxV = Math.max(...entries.map((e) => e[1]));
        return `<div class="panel" style="margin-bottom:0"><div class="panel-header" style="margin-bottom:10px"><strong style="font-size:13px">${esc(r.name)}</strong><span class="mono" style="font-size:11px;color:var(--mist)">orig: ${fmtBytes(r.original_bytes)}</span></div>${entries.map(([lbl, val, cls]) => `<div style="margin-bottom:6px"><div style="display:flex;justify-content:space-between;font-size:11.5px;margin-bottom:2px"><span class="mono" style="color:${cls === "gold" ? "var(--gold-bright)" : cls === "amber" ? "var(--amber)" : "var(--silver)"}">${esc(lbl)}</span><span class="mono">${val.toLocaleString()} B</span></div><div class="bar-track"><div class="bar-fill ${cls}" style="width:${Math.max(2, (val / maxV) * 100).toFixed(1)}%"></div></div></div>`).join("")}</div>`;
      }).join("")}</div>`;
  } finally { loader.classList.remove("active"); }
}

document.getElementById("runTurboBenchBtn")?.addEventListener("click", async () => {
  const loader = document.getElementById("turboLoading");
  const out = document.getElementById("turboContent");
  loader.classList.add("active");
  try {
    const res = await runBrowserTurboTest();
    out.innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>Size</th><th>Browser Threads</th><th>Encode Time</th><th>Encode Speed</th><th>Decode Time</th><th>Decode Speed</th><th>Compressed</th><th>Ratio</th><th>SHA-256</th></tr></thead>
      <tbody>${res.map((r) => `<tr>
        <td class="mono"><strong>${r.size_mb} MB</strong></td>
        <td class="mono">${r.workers}T</td>
        <td class="mono">${r.encode_ms.toFixed(1)} ms</td>
        <td class="mono" style="color:var(--gold-bright)"><strong>${r.encode_mbps.toFixed(1)} MB/s</strong></td>
        <td class="mono">${r.decode_ms.toFixed(1)} ms</td>
        <td class="mono" style="color:var(--emerald)"><strong>${r.decode_mbps.toFixed(1)} MB/s</strong></td>
        <td class="mono">${r.ssk_bytes.toLocaleString()} B</td>
        <td class="mono">${r.ratio.toFixed(2)}×</td>
        <td><span class="badge ${r.verified ? "emerald" : "crimson"}">${r.verified ? "EXACT" : "FAIL"}</span></td>
      </tr>`).join("")}</tbody></table></div>`;
  } finally { loader.classList.remove("active"); }
});

// ── Browser Hardware & Codec Matrix ──────────────────────────────────────────
function loadSystemMatrix() {
  state.specLoaded = true;
  document.getElementById("hwSimdBadge").textContent = "ZERO-SERVER CLIENT ENGINE";
  const threads = navigator.hardwareConcurrency || 1;
  document.getElementById("hardwareGrid").innerHTML = `
    <div class="kpi"><div class="kpi-label">Runtime</div><div class="kpi-value" style="font-size:13px;color:var(--emerald)">In-Browser ES6</div><div class="kpi-sub">Works offline &amp; GitHub Pages</div></div>
    <div class="kpi"><div class="kpi-label">CPU Threads</div><div class="kpi-value" style="font-size:14px">${threads} Logical</div><div class="kpi-sub">navigator.hardwareConcurrency</div></div>
    <div class="kpi"><div class="kpi-label">Crypto &amp; Streams</div><div class="kpi-value" style="font-size:12.5px;color:var(--gold-bright)">WebCrypto + zlib</div><div class="kpi-sub">CompressionStream native</div></div>
    <div class="kpi"><div class="kpi-label">File Saving</div><div class="kpi-value" style="font-size:12.5px">${typeof window.showSaveFilePicker === "function" ? "FS Access API" : "Blob Fallback"}</div><div class="kpi-sub">Direct-to-disk streaming</div></div>`;

  const sysRows = [
    ["SSK Binary Format v1.0", "Exact cross-compatible with Python CLI", true],
    ["CompressionStream (deflate/gzip)", typeof CompressionStream !== "undefined" ? "Native browser C/SIMD zlib" : "Unavailable", typeof CompressionStream !== "undefined"],
    ["WebCrypto SHA-256", Boolean(globalThis.crypto?.subtle) ? "Hardware accelerated" : "Pure-JS fallback", true],
    ["File System Access API", typeof window.showSaveFilePicker === "function" ? "Available (direct disk write)" : "Fallback Blob download", typeof window.showSaveFilePicker === "function"],
    ["HTML5 Video Frame Decoder", "Available (<video>/<canvas>)", true],
    ["Zstd-22 / LZMA2 / BZip2 / Brotli-11", "Run locally via python cli.py", false],
  ];
  document.getElementById("systemMatrix").innerHTML = `<div class="table-wrap"><table><tbody>${sysRows.map(([k, v, ok]) => `<tr><td><strong>${esc(k)}</strong></td><td class="mono" style="font-size:11px;color:var(--silver)">${esc(v)}</td><td style="text-align:right"><span class="badge ${ok ? "emerald" : "amber"}">${ok ? "LIVE" : "CLI"}</span></td></tr>`).join("")}</tbody></table></div>`;

  const codecs = [
    ["Deflate (Browser zlib)", "Native CompressionStream", true],
    ["SSK-APT RGB-G / YCoCg-R + MED/Paeth", "Bit-exact lifting + row prediction", true],
    ["Solid-GOP + Temporal Δ/XOR", "Cross-frame seekable GOPs", true],
    ["SSK-RC-O0 / SSK-RC-O1", "32-bit integer range coders", true],
    ["SSK-CM2", "O0+O1+O2 online context mixer", true],
    ["BWT + MTF + RLE0", "Exact suffix-array block transform", true],
    ["Delta-Stride / ByteShuffle / BitPlane", "Reversible pre-filters", true],
    ["SHA-256 Chunk Dedup", "Exact duplicate block elimination", true],
  ];
  document.getElementById("codecMatrix").innerHTML = `<div class="table-wrap"><table><thead><tr><th>Engine Module</th><th>Capability</th><th>Status</th></tr></thead><tbody>${codecs.map(([k, v, ok]) => `<tr><td><strong>${esc(k)}</strong></td><td class="mono" style="font-size:11px;color:var(--silver)">${esc(v)}</td><td><span class="badge emerald">LIVE</span></td></tr>`).join("")}</tbody></table></div>`;
}

// ── Boot ─────────────────────────────────────────────────────────────────────
async function init() {
  initHeroCanvas();
  document.getElementById("engineStatusPill").innerHTML = `<span class="dot-pulse"></span><span>IN-BROWSER v2 · 200GB</span>`;
  await refreshTelemetry();
  renderSampleGrid();
  runMathLab();
  await runSample("animation_ui_raw");
}
init();

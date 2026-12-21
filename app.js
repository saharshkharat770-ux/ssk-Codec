/* SSK Studio Luxury Client — Live Engine, Parallel Chunked Transfers, Streaming Downloads & Telemetry */

import {
  SSKTransferItem,
  loadSavedSessions,
  removeSavedSession,
  streamingDownload,
} from "/assets/transfer.js";

const state = {
  profile: "advanced",
  uploadMode: "archival",
  activeJob: null,
  samples: [],
  activeSampleId: null,
  transfers: [],
  benchmarksLoaded: false,
  specLoaded: false,
};

const fmtBytes = (n) => {
  if (n === null || n === undefined || Number.isNaN(n)) return "—";
  const sign = n < 0 ? "-" : "";
  const abs = Math.abs(n);
  if (abs < 1024) return `${sign}${abs.toLocaleString()} B`;
  if (abs < 1024 ** 2) return `${sign}${(abs / 1024).toFixed(2)} KB`;
  if (abs < 1024 ** 3) return `${sign}${(abs / 1024 ** 2).toFixed(2)} MB`;
  if (abs < 1024 ** 4) return `${sign}${(abs / 1024 ** 3).toFixed(2)} GB`;
  return `${sign}${(abs / 1024 ** 4).toFixed(2)} TB`;
};

const fmtEta = (sec) => {
  if (sec === null || sec === undefined || !Number.isFinite(sec) || sec < 0) return "—";
  if (sec < 60) return `${Math.ceil(sec)}s`;
  const m = Math.floor(sec / 60);
  const s = Math.ceil(sec % 60);
  return m < 60 ? `${m}m ${s}s` : `${Math.floor(m / 60)}h ${m % 60}m`;
};

const esc = (s) =>
  String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");

// ── Ambient Lightweight Hero Canvas (Bitstream Convergence) ──────────────────
function initHeroCanvas() {
  const canvas = document.getElementById("heroCanvas");
  if (!canvas || !canvas.getContext) return;
  const ctx = canvas.getContext("2d");
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  let w = 0, h = 0;

  const resize = () => {
    const rect = canvas.parentElement.getBoundingClientRect();
    w = Math.max(1, rect.width);
    h = Math.max(1, rect.height);
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  };
  resize();
  window.addEventListener("resize", resize);

  const count = 42;
  const particles = Array.from({ length: count }, (_, i) => ({
    x: Math.random() * w,
    y: Math.random() * h,
    vx: 0.18 + Math.random() * 0.45,
    r: 1 + Math.random() * 1.6,
    tone: i % 3 === 0 ? "rgba(201,169,110," : i % 3 === 1 ? "rgba(139,126,240," : "rgba(237,240,245,",
    alpha: 0.16 + Math.random() * 0.32,
  }));

  const tick = () => {
    ctx.clearRect(0, 0, w, h);
    // Subtle orbital focal arc
    ctx.save();
    ctx.strokeStyle = "rgba(201,169,110,0.08)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.arc(w * 0.72, h * 0.48, Math.min(w, h) * 0.56, 0, Math.PI * 2);
    ctx.stroke();
    ctx.strokeStyle = "rgba(139,126,240,0.06)";
    ctx.beginPath();
    ctx.arc(w * 0.72, h * 0.48, Math.min(w, h) * 0.38, 0, Math.PI * 2);
    ctx.stroke();
    ctx.restore();

    for (const p of particles) {
      p.x += p.vx;
      if (p.x > w + 20) {
        p.x = -20;
        p.y = Math.random() * h;
      }
      ctx.fillStyle = `${p.tone}${p.alpha})`;
      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fill();
    }
    requestAnimationFrame(tick);
  };
  if (!window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    requestAnimationFrame(tick);
  }
}

// ── Navigation ───────────────────────────────────────────────────────────────
function switchView(name) {
  document.querySelectorAll(".nav-tab").forEach((b) => {
    b.classList.toggle("active", b.dataset.view === name);
  });
  document.querySelectorAll(".view").forEach((v) => {
    v.classList.toggle("active", v.id === `view-${name}`);
  });
  if (name === "benchmarks" && !state.benchmarksLoaded) loadBenchmarks(false);
  if (name === "spec" && !state.specLoaded) loadSystemMatrix();
  if (name === "inspector" && state.activeJob?.inspection) {
    renderInspector(state.activeJob.inspection, state.activeJob.download_url, state.activeJob.decoded_url);
  }
  if (name === "transfers") renderTransfers();
}

document.querySelectorAll(".nav-tab").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.view));
});
document.getElementById("brandHomeLink")?.addEventListener("click", (e) => {
  e.preventDefault();
  switchView("studio");
});
document.getElementById("viewAllTransfersBtn")?.addEventListener("click", () => switchView("transfers"));

// ── Segmented Controls ───────────────────────────────────────────────────────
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

// ── Live System Metrics Polling ──────────────────────────────────────────────
async function refreshMetrics() {
  try {
    const res = await fetch("/api/system/metrics");
    const m = await res.json();
    document.getElementById("sysCpu").textContent = `${m.cpu_pct.toFixed(1)}%`;
    document.getElementById("sysRam").textContent = m.ram_total_bytes
      ? `${fmtBytes(m.ram_used_bytes)} (${m.ram_pct.toFixed(0)}%)`
      : "—";
    document.getElementById("sysDisk").textContent = `${fmtBytes(m.disk_free_bytes)} free`;
  } catch {
    /* ignore */
  }
}

// ── Initialize Studio ────────────────────────────────────────────────────────
async function init() {
  initHeroCanvas();
  document.getElementById("txFsSupport").textContent =
    typeof window.showSaveFilePicker === "function" ? "FS Access + Range" : "Stream Fallback";

  try {
    const sysRes = await fetch("/api/system");
    const sys = await sysRes.json();
    document.getElementById("engineStatusPill").innerHTML =
      `<span class="dot-pulse"></span><span>ZSTD ${esc(sys.zstd_version)} · ${sys.cpu_count}T</span>`;
  } catch {
    const p = document.getElementById("engineStatusPill");
    p.style.color = "var(--crimson)";
    p.textContent = "ENGINE OFFLINE";
  }

  refreshMetrics();
  setInterval(refreshMetrics, 3000);
  renderSavedResumeBanner();

  const sRes = await fetch("/api/samples");
  const sData = await sRes.json();
  state.samples = sData.samples || [];
  renderSampleGrid();
  await runSample("animation_ui_raw");
}

function renderSavedResumeBanner() {
  const saved = loadSavedSessions();
  document.getElementById("txSavedCount").textContent = String(saved.length);
  const banner = document.getElementById("resumeBanner");
  if (!saved.length) {
    banner.classList.add("hidden");
    return;
  }
  const latest = saved[0];
  banner.classList.remove("hidden");
  banner.innerHTML = `
    <div class="panel-header" style="margin:0">
      <div>
        <div class="badge gold" style="margin-bottom:6px">RESUMABLE SESSION DETECTED</div>
        <div style="font-size:13.5px;color:var(--platinum)">
          <strong>${esc(latest.filename)}</strong> (${fmtBytes(latest.fileSize)}) had ${latest.completedCount}/${latest.totalChunks} verified chunks. Re-select the exact file to resume instantly without re-uploading completed chunks.
        </div>
      </div>
      <div style="display:flex;gap:8px">
        <button class="btn gold sm" id="resumePickBtn" type="button">Re-select File to Resume</button>
        <button class="btn sm" id="dismissSavedBtn" type="button">Dismiss</button>
      </div>
    </div>`;
  document.getElementById("resumePickBtn").onclick = () => document.getElementById("fileInput").click();
  document.getElementById("dismissSavedBtn").onclick = () => {
    removeSavedSession(latest.sessionId);
    renderSavedResumeBanner();
  };
}

// ── File Upload Vault (Parallel Multipart Chunked Engine) ────────────────────
const vault = document.getElementById("uploadVault");
const vaultDrop = document.getElementById("vaultDrop");
const fileInput = document.getElementById("fileInput");

vaultDrop.addEventListener("click", (e) => {
  if (e.target.id !== "browseBtn") fileInput.click();
});
document.getElementById("browseBtn").addEventListener("click", (e) => {
  e.stopPropagation();
  fileInput.click();
});
document.getElementById("transferAddFilesBtn").addEventListener("click", () => fileInput.click());

fileInput.addEventListener("change", () => {
  if (fileInput.files?.length) enqueueFiles(fileInput.files);
  fileInput.value = "";
});

["dragenter", "dragover"].forEach((ev) => {
  vault.addEventListener(ev, (e) => {
    e.preventDefault();
    vault.classList.add("dragover");
  });
});
["dragleave", "drop"].forEach((ev) => {
  vault.addEventListener(ev, (e) => {
    e.preventDefault();
    vault.classList.remove("dragover");
  });
});
vault.addEventListener("drop", (e) => {
  if (e.dataTransfer?.files?.length) enqueueFiles(e.dataTransfer.files);
});

function enqueueFiles(fileList) {
  for (const file of Array.from(fileList)) {
    const item = new SSKTransferItem(
      file,
      state.uploadMode,
      state.profile,
      () => renderTransfers(),
      (result) => {
        state.activeJob = result;
        renderSavedResumeBanner();
        renderResults(result);
        renderTransfers();
      }
    );
    state.transfers.unshift(item);
    item.start();
  }
  renderTransfers();
}

function progressRingSvg(pct, status) {
  const r = 19;
  const c = 2 * Math.PI * r;
  const offset = c * (1 - Math.max(0, Math.min(100, pct)) / 100);
  const stroke =
    status === "completed" ? "#22c58b" : status === "failed" ? "#e55c6c" : status === "paused" ? "#e6a93c" : "#e6cca0";
  return `<svg class="tx-ring" viewBox="0 0 48 48">
    <circle cx="24" cy="24" r="${r}" fill="none" stroke="rgba(255,255,255,0.08)" stroke-width="3"/>
    <circle cx="24" cy="24" r="${r}" fill="none" stroke="${stroke}" stroke-width="3" stroke-linecap="round"
      stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}" transform="rotate(-90 24 24)"/>
    <text x="24" y="27.5" text-anchor="middle" fill="#edf0f5" font-family="monospace" font-size="9.5" font-weight="700">${Math.round(pct)}%</text>
  </svg>`;
}

function renderTransferCard(tx) {
  const uploaded = tx.getUploadedBytes();
  const total = tx.file.size;
  let pct = total > 0 ? (uploaded / total) * 100 : 0;
  if (tx.status === "processing" && tx.processProgress?.pct) {
    pct = Math.max(pct, tx.processProgress.pct);
  }
  if (tx.status === "completed") pct = 100;
  const rem = Math.max(0, total - uploaded);
  const badgeCls =
    tx.status === "completed" ? "emerald" : tx.status === "failed" ? "crimson" : tx.status === "paused" ? "amber" : tx.status === "processing" ? "violet" : "gold";

  const actions = [];
  if (tx.status === "uploading") actions.push(`<button class="btn sm" data-tx-act="pause" data-tx="${tx.id}">Pause</button>`);
  if (tx.status === "paused" || tx.status === "failed") actions.push(`<button class="btn gold sm" data-tx-act="resume" data-tx="${tx.id}">Resume</button>`);
  if (tx.status === "uploading" || tx.status === "paused" || tx.status === "failed") {
    actions.push(`<button class="btn danger sm" data-tx-act="cancel" data-tx="${tx.id}">Cancel</button>`);
  }
  if (tx.status === "completed" && tx.result) {
    actions.push(`<button class="btn emerald sm" data-tx-act="view" data-tx="${tx.id}">View Result</button>`);
    actions.push(`<button class="btn gold sm" data-tx-act="dl" data-tx="${tx.id}">Download .ssk</button>`);
  }

  return `
    <div class="transfer-card">
      <div class="tx-top">
        <div class="tx-identity">
          ${progressRingSvg(pct, tx.status)}
          <div>
            <div class="tx-name">${esc(tx.file.name)} ${tx.resumed ? `<span class="badge gold">RESUMED</span>` : ""}</div>
            <div class="tx-sub">${esc(tx.phaseLabel)} · ${esc(tx.mode)} · ${esc(tx.profile)}</div>
          </div>
        </div>
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
          <span class="badge ${badgeCls}">${esc(tx.status)}</span>
          ${actions.join("")}
        </div>
      </div>
      <div class="tx-bar-wrap"><div class="tx-bar-fill ${tx.status === "completed" ? "done" : ""}" style="width:${pct.toFixed(1)}%"></div></div>
      <div class="tx-metrics">
        <div class="tx-m"><div class="tx-m-k">Transferred</div><div class="tx-m-v">${fmtBytes(uploaded)} / ${fmtBytes(total)}</div></div>
        <div class="tx-m"><div class="tx-m-k">Remaining</div><div class="tx-m-v">${fmtBytes(rem)}</div></div>
        <div class="tx-m"><div class="tx-m-k">Wire / Avg Speed</div><div class="tx-m-v" style="color:var(--gold-bright)">${tx.curSpeedMbps.toFixed(2)} / ${tx.avgSpeedMbps.toFixed(2)} MB/s</div></div>
        <div class="tx-m"><div class="tx-m-k">Chunks</div><div class="tx-m-v">${tx.completedSet.size}/${tx.totalChunks} (${tx.activeChunks} active)</div></div>
        <div class="tx-m"><div class="tx-m-k">Concurrency / RTT</div><div class="tx-m-v">${tx.concurrency}× · ${tx.rttMs} ms · ${fmtBytes(tx.chunkSize)}</div></div>
        <div class="tx-m"><div class="tx-m-k">ETA / Retries</div><div class="tx-m-v">${tx.status === "completed" ? "Done" : fmtEta(tx.etaSec)} · ${tx.failedAttempts} retry</div></div>
      </div>
    </div>`;
}

function bindTransferActions(container) {
  container.querySelectorAll("[data-tx-act]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tx = state.transfers.find((t) => t.id === btn.dataset.tx);
      if (!tx) return;
      const act = btn.dataset.txAct;
      if (act === "pause") tx.pause();
      else if (act === "resume") tx.resume();
      else if (act === "cancel") tx.cancel();
      else if (act === "view" && tx.result) {
        state.activeJob = tx.result;
        renderResults(tx.result);
        switchView("studio");
        document.getElementById("resultsWrap").scrollIntoView({ behavior: "smooth" });
      } else if (act === "dl" && tx.result?.download_url) {
        launchDownload(tx.result.download_url, tx.result.output_filename || `${tx.file.name}.ssk`);
      }
    });
  });
}

function renderTransfers() {
  const active = state.transfers.filter((t) => ["initializing", "uploading", "processing"].includes(t.status));
  const aggSpeed = active.reduce((s, t) => s + t.curSpeedMbps, 0);
  document.getElementById("txAggActive").textContent = String(active.length);
  document.getElementById("txAggSpeed").textContent = `${aggSpeed.toFixed(2)} MB/s`;
  document.getElementById("txSavedCount").textContent = String(loadSavedSessions().length);

  const inlinePanel = document.getElementById("inlineTransferPanel");
  const inlineList = document.getElementById("inlineTransferList");
  const fullList = document.getElementById("fullTransferList");

  if (!state.transfers.length) {
    inlinePanel.classList.add("hidden");
    return;
  }
  inlinePanel.classList.remove("hidden");
  inlineList.innerHTML = state.transfers.slice(0, 3).map(renderTransferCard).join("");
  fullList.innerHTML = state.transfers.map(renderTransferCard).join("");
  bindTransferActions(inlineList);
  bindTransferActions(fullList);
}

// ── Streaming Download Helper ────────────────────────────────────────────────
async function launchDownload(url, filename) {
  const panel = document.getElementById("dlProgressPanel");
  const bar = document.getElementById("dlBar");
  const nameEl = document.getElementById("dlName");
  const metaEl = document.getElementById("dlMeta");
  const methodEl = document.getElementById("dlMethod");
  panel.classList.remove("hidden");
  nameEl.textContent = `Downloading ${filename}`;
  metaEl.textContent = "Probing HTTP Range 206 & File System Access API…";
  bar.style.width = "0%";
  try {
    const res = await streamingDownload(url, filename, (p) => {
      const pct = p.total > 0 ? Math.min(100, (p.downloaded / p.total) * 100) : 100;
      bar.style.width = `${pct.toFixed(1)}%`;
      methodEl.textContent = p.method;
      metaEl.textContent = `${fmtBytes(p.downloaded)} / ${fmtBytes(p.total)} · ${p.speedMbps.toFixed(2)} MB/s`;
    });
    if (res?.cancelled) {
      metaEl.textContent = "Save dialog cancelled.";
    } else {
      bar.style.width = "100%";
      bar.classList.add("done");
      metaEl.textContent = `Complete (${fmtBytes(res?.bytes || 0)}) · ${res?.method}`;
    }
  } catch (err) {
    metaEl.textContent = `Download error: ${err.message}`;
  }
}

// ── Samples & Live Studio Results ────────────────────────────────────────────
function setWbLoading(active, msg = "") {
  const el = document.getElementById("workbenchLoading");
  el.classList.toggle("active", active);
  if (msg) document.getElementById("workbenchLoadingText").textContent = msg;
}

function renderSampleGrid() {
  const grid = document.getElementById("sampleGrid");
  grid.innerHTML = state.samples
    .map((s) => {
      const badgeCls =
        s.badge === "Refusal Gate" ? "amber" : s.badge === "Extreme Gain" || s.badge === "High Gain" ? "emerald" : s.badge === "Stress Test" ? "crimson" : "violet";
      const thumb =
        s.mode === "raw_frames"
          ? `<img class="sample-thumb" src="/api/sample/${esc(s.id)}/preview.png" alt="${esc(s.title)}" loading="lazy" />`
          : `<div class="sample-thumb" style="display:grid;place-items:center;font-family:var(--font-mono);font-size:10.5px;color:var(--gold);letter-spacing:0.1em">BINARY ARCHIVAL</div>`;
      return `
        <button class="sample-card ${state.activeSampleId === s.id ? "active" : ""}" data-sample="${esc(s.id)}">
          ${thumb}
          <div class="sample-top"><span class="sample-title">${esc(s.title)}</span><span class="badge ${badgeCls}">${esc(s.badge)}</span></div>
          <div class="sample-spec">${esc(s.spec)}</div>
          <div class="sample-desc">${esc(s.description)}</div>
        </button>`;
    })
    .join("");
  grid.querySelectorAll(".sample-card").forEach((c) => {
    c.addEventListener("click", () => runSample(c.dataset.sample));
  });
}

async function runSample(sampleId) {
  state.activeSampleId = sampleId;
  renderSampleGrid();
  setWbLoading(true, `Optimizing "${sampleId}" (${state.profile.toUpperCase()}) with SHA-256 verification…`);
  document.getElementById("corruptResult").classList.add("hidden");
  try {
    const res = await fetch(`/api/sample/${encodeURIComponent(sampleId)}/encode?profile=${encodeURIComponent(state.profile)}`, { method: "POST" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Optimization failed");
    state.activeJob = data;
    renderResults(data);
  } catch (err) {
    alert("Error: " + err.message);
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

  // Luxury Side-by-Side Comparison Showcase
  document.getElementById("compareHero").innerHTML = `
    <div>
      <div class="compare-side-label">ORIGINAL SOURCE · ${esc(data.filename)}</div>
      <div class="compare-size">${origSz.toLocaleString()} <span style="font-size:13px;color:var(--mist)">B</span></div>
      <div class="mono" style="font-size:11.5px;color:var(--silver)">${fmtBytes(origSz)} · ${esc(data.mode)}</div>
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
  document.getElementById("verdictTitle").textContent = accepted
    ? `ACCEPTED · ZERO-LOSS VERIFIED & STRICTLY SMALLER (${data.mode.toUpperCase()})`
    : `REFUSED · NO SMALLER LOSSLESS REPRESENTATION FOUND`;
  document.getElementById("verdictMsg").textContent = data.status_message;

  const dlSsk = document.getElementById("downloadSskBtn");
  const dlDec = document.getElementById("downloadDecodedBtn");
  dlSsk.textContent = accepted ? "Stream Download .ssk" : "Download .ssk (Larger)";
  dlSsk.onclick = () => launchDownload(data.download_url, data.output_filename || `${data.filename}.ssk`);
  dlDec.onclick = () => launchDownload(data.decoded_url, data.filename);

  document.getElementById("corruptTestBtn").onclick = () => runCorruptTest(data);
  document.getElementById("openInspectorBtn").onclick = () => switchView("inspector");

  document.getElementById("kpiGrid").innerHTML = `
    <div class="kpi"><div class="kpi-label">Original Size</div><div class="kpi-value">${origSz.toLocaleString()}</div><div class="kpi-sub">bytes · exact</div></div>
    <div class="kpi"><div class="kpi-label">Total .ssk Size</div><div class="kpi-value" style="color:${accepted ? "var(--gold-bright)" : "var(--amber)"}">${sskSz.toLocaleString()}</div><div class="kpi-sub">incl. ${overhead.toLocaleString()} B overhead</div></div>
    <div class="kpi"><div class="kpi-label">Ratio</div><div class="kpi-value" style="color:#c4bdfa">${win ? win.compression_ratio.toFixed(3) : "—"}×</div><div class="kpi-sub">orig / total .ssk</div></div>
    <div class="kpi"><div class="kpi-label">Storage Saved</div><div class="kpi-value" style="color:${saved > 0 ? "var(--emerald)" : "var(--amber)"}">${win ? (win.saving_pct >= 0 ? "+" : "") + win.saving_pct.toFixed(2) + "%" : "—"}</div><div class="kpi-sub">${fmtBytes(Math.abs(saved))} ${saved >= 0 ? "saved" : "bloated"}</div></div>
    <div class="kpi"><div class="kpi-label">Search Budget</div><div class="kpi-value">${data.verified_candidates}/${data.total_candidates}</div><div class="kpi-sub">${(data.optimization_ms || 0).toFixed(0)} ms${data.pruned_candidates ? ` · ${data.pruned_candidates} pruned` : ""}</div></div>
    <div class="kpi"><div class="kpi-label">Winner Codec</div><div class="kpi-value" style="font-size:13px">${esc(win ? win.codec : "—")}</div><div class="kpi-sub">${esc(win ? win.transform : "—")}</div></div>
  `;

  const stPanel = document.getElementById("stageTelemetryPanel");
  if (data.stages) {
    stPanel.classList.remove("hidden");
    document.getElementById("stageWorkerBadge").textContent = `${data.workers_used || 1}T PARALLEL · ${data.pruned_candidates || 0} PRUNED`;
    document.getElementById("stageMetricsGrid").innerHTML = `
      <div class="tx-m"><div class="tx-m-k">Analyze</div><div class="tx-m-v">${(data.stages.analyze_ms ?? 0).toFixed(1)} ms</div></div>
      <div class="tx-m"><div class="tx-m-k">Parallel Search</div><div class="tx-m-v">${(data.stages.search_parallel_ms ?? 0).toFixed(1)} ms</div></div>
      <div class="tx-m"><div class="tx-m-k">Round-Trip Verify</div><div class="tx-m-v" style="color:var(--emerald)">${(data.stages.verify_ms ?? 0).toFixed(1)} ms</div></div>
      <div class="tx-m"><div class="tx-m-k">End-to-End Speed</div><div class="tx-m-v" style="color:var(--gold-bright)">${(data.stages.throughput_mbps ?? 0).toFixed(2)} MB/s</div></div>
      <div class="tx-m"><div class="tx-m-k">Checksum Path</div><div class="tx-m-v">CRC32 C/SIMD</div></div>
    `;
  } else {
    stPanel.classList.add("hidden");
  }

  const cands = data.candidates || [win].filter(Boolean);
  document.getElementById("candMeta").textContent = `${data.filename} · Profile: ${data.profile.toUpperCase()} · Streaming mode: ${data.streaming_mode ? "YES (bounded RAM)" : "NO (exhaustive search)"}`;
  const maxBar = Math.max(origSz, ...cands.filter((c) => c.ssk_size > 0).map((c) => c.ssk_size));
  document.getElementById("candidatesBody").innerHTML = cands
    .map((c, idx) => {
      if (!c.verified) {
        return `<tr><td>${esc(c.label)}</td><td class="mono">${esc(c.transform)}</td><td class="mono">${esc(c.codec)}</td><td colspan="6" style="color:var(--crimson)">${esc(c.error || "Verification failed")}</td><td><span class="badge crimson">DISCARD</span></td></tr>`;
      }
      const isWin = idx === 0 && c.accepted;
      const pctW = Math.min(100, (c.ssk_size / Math.max(1, maxBar)) * 100);
      const statusBadge = isWin ? `<span class="badge gold">WINNER</span>` : c.accepted ? `<span class="badge violet">VALID</span>` : `<span class="badge amber">≥ ORIG</span>`;
      return `
        <tr class="${isWin ? "winner-row" : ""}">
          <td><strong>${esc(c.label)}</strong>${c.dedup_hits ? ` <span class="badge violet">${c.dedup_hits} dedup</span>` : ""}${c.temporal_frames ? ` <span class="badge">${c.temporal_frames} Δf</span>` : ""}</td>
          <td class="mono" style="color:var(--silver)">${esc(c.transform)}</td>
          <td class="mono">${esc(c.codec)}</td>
          <td class="mono"><strong>${c.ssk_size.toLocaleString()}</strong></td>
          <td class="mono" style="color:var(--mist)">${c.overhead_bytes.toLocaleString()} B</td>
          <td class="mono">${c.compression_ratio.toFixed(2)}×</td>
          <td class="mono" style="color:${c.saving_pct > 0 ? "var(--emerald)" : "var(--amber)"}">${c.saving_pct.toFixed(2)}%</td>
          <td><div class="bar-track"><div class="bar-fill ${isWin ? "gold" : c.accepted ? "" : "amber"}" style="width:${pctW.toFixed(1)}%"></div></div></td>
          <td class="mono" style="color:var(--mist)">${(c.encode_ms || 0).toFixed(0)}/${(c.decode_ms || 0).toFixed(0)} ms</td>
          <td>${statusBadge}</td>
        </tr>`;
    })
    .join("");

  const fpPanel = document.getElementById("framePreviewPanel");
  if (data.frame_previews?.length) {
    fpPanel.classList.remove("hidden");
    const labels = ["Frame 0 (Keyframe)", "Mid Frame", "Final Frame"];
    let html = data.frame_previews
      .map((src, i) => `<div class="frame-card"><img src="${src}" alt="${labels[i] || "Frame"}" /><span>${labels[i] || `Frame ${i}`}</span></div>`)
      .join("");
    if (data.temporal_diff_preview) {
      html += `<div class="frame-card"><img src="${data.temporal_diff_preview}" alt="Temporal residual" /><span style="color:var(--gold-bright)">|F₁ − F₀| × 4 Residual</span></div>`;
    }
    document.getElementById("frameStrip").innerHTML = html;
  } else {
    fpPanel.classList.add("hidden");
  }

  const an = data.analysis || {};
  document.getElementById("analysisClass").textContent = an.classification || (data.streaming_mode ? "Streamed Archive" : "Analyzed");
  document.getElementById("entropyStats").innerHTML = `
    <div class="kpi"><div class="kpi-label">Shannon H₀</div><div class="kpi-value" style="font-size:15px">${an.h0?.toFixed(3) ?? "—"}</div><div class="kpi-sub">bits/byte</div></div>
    <div class="kpi"><div class="kpi-label">Markov H₁</div><div class="kpi-value" style="font-size:15px">${an.h1?.toFixed(3) ?? "—"}</div><div class="kpi-sub">H(Xₜ|Xₜ₋₁)</div></div>
    <div class="kpi"><div class="kpi-label">Best Stride</div><div class="kpi-value" style="font-size:15px">${an.best_stride ?? "—"} B</div><div class="kpi-sub">ΔH₀ ${an.best_stride_h0?.toFixed(2) ?? "—"}</div></div>
    <div class="kpi"><div class="kpi-label">Dup Blocks</div><div class="kpi-value" style="font-size:15px">${an.duplicate_block_ratio !== undefined ? (an.duplicate_block_ratio * 100).toFixed(1) + "%" : "—"}</div><div class="kpi-sub">exact matches</div></div>
    <div class="kpi"><div class="kpi-label">Zero Ratio</div><div class="kpi-value" style="font-size:15px">${an.zero_ratio !== undefined ? (an.zero_ratio * 100).toFixed(1) + "%" : "—"}</div><div class="kpi-sub">0x00 density</div></div>
    <div class="kpi"><div class="kpi-label">H₁ Floor</div><div class="kpi-value" style="font-size:15px">${an.h1_min_bytes !== undefined ? fmtBytes(an.h1_min_bytes) : "—"}</div><div class="kpi-sub">est. minimum</div></div>
  `;
  drawBarChart("chunkEntropySvg", (an.chunk_profile || []).map((c) => c.h0), 8.0, "#8b7ef0", "bits/byte (0..8)");
  drawBarChart("histogramSvg", an.histogram || [], Math.max(1, ...(an.histogram || [1])), "#c9a96e", "byte density 0x00..0xFF");
  drawBarChart("autocorrSvg", (an.autocorr || []).map((a) => 8.0 - a.delta_h0), 8.0, "#22c58b", "delta gain (8 - H₀) lags 1..32");

  const strictOk = Boolean(data.strict_lossless_verified);
  const vb = document.getElementById("verifyBadge");
  if (!strictOk) {
    vb.className = "badge crimson";
    vb.textContent = "VERIFICATION FAILED";
  } else if (accepted) {
    vb.className = "badge emerald";
    vb.textContent = "ALL CHECKS PASSED";
  } else {
    vb.className = "badge amber";
    vb.textContent = "ZERO-LOSS OK · REFUSED ≥ ORIG";
  }

  const checks = [
    ["SHA-256 Match", ver.sha256_match],
    ["Byte-for-Byte Exact", data.mode === "raw_frames" ? ver.max_pixel_error === 0 : ver.exact_byte_match],
    ["CRC-32C (hdr+data)", ver.container_crc_ok],
    ["Header/Footer Integrity", ver.header_footer_ok !== false],
    ["Size / Frame Count", data.mode === "raw_frames" ? ver.frame_count_ok : ver.size_match],
    ["Condition B (S < S₀)", accepted],
  ];
  document.getElementById("verifyList").innerHTML = checks
    .map(([lbl, ok]) => `<div class="verify-item"><span>${esc(lbl)}</span><span class="badge ${ok ? "emerald" : "amber"}">${ok ? "PASS" : lbl.includes("Condition B") ? "REFUSED" : "FAIL"}</span></div>`)
    .join("");
  document.getElementById("shaBox").innerHTML =
    `<span style="color:var(--mist)">ORIG SHA-256:</span> <span style="color:var(--platinum)">${esc(ver.sha256_original || data.original_sha256)}</span><br/>` +
    `<span style="color:var(--mist)">DEC&nbsp; SHA-256:</span> <span style="color:${ver.sha256_match ? "var(--emerald)" : "var(--crimson)"}">${esc(ver.sha256_decoded || "—")}</span>`;
}

async function runCorruptTest(data) {
  const el = document.getElementById("corruptResult");
  el.classList.remove("hidden");
  el.innerHTML = `<div class="note-banner">Injecting 1-bit flip into cloned .ssk payload…</div>`;
  let url;
  if (data.session_id && data.download_url) {
    const tok = new URL(data.download_url, location.origin).searchParams.get("token") || "";
    url = `/api/transfers/${encodeURIComponent(data.session_id)}/corrupt-test?target=payload&token=${encodeURIComponent(tok)}`;
  } else {
    url = `/api/job/${encodeURIComponent(data.job_id)}/corrupt-test?target=payload`;
  }
  const res = await fetch(url, { method: "POST" });
  const d = await res.json();
  el.innerHTML = `
    <div class="verdict ${d.corruption_detected ? "accepted" : "rejected"}" style="margin:0">
      <div>
        <div class="verdict-title">${d.corruption_detected ? "PASS · 1-BIT CORRUPTION DETECTED & REJECTED" : "ALERT · NOT DETECTED"}</div>
        <div class="verdict-msg mono" style="font-size:12px">Flipped 1 bit at offset ${esc(d.flipped_offset)} (${esc(d.before_hex)} → ${esc(d.after_hex)}) · "${esc(d.error_reported)}"</div>
      </div>
    </div>`;
}

function drawBarChart(svgId, values, maxVal, color, caption) {
  const svg = document.getElementById(svgId);
  if (!svg) return;
  const W = 460, H = 140, padB = 18, plotH = H - padB - 6;
  if (!values?.length) {
    svg.innerHTML = `<text x="230" y="72" text-anchor="middle" fill="#697284" font-family="monospace" font-size="11">No data</text>`;
    return;
  }
  const n = values.length, bw = W / n;
  const bars = values.map((v, i) => {
    const h = Math.max(0.6, (Math.max(0, v) / Math.max(maxVal, 1e-6)) * plotH);
    return `<rect x="${(i * bw).toFixed(2)}" y="${(6 + plotH - h).toFixed(2)}" width="${Math.max(0.7, bw - (n > 80 ? 0.1 : 1.0)).toFixed(2)}" height="${h.toFixed(2)}" fill="${color}" fill-opacity="0.82"/>`;
  }).join("");
  svg.innerHTML = `<line x1="0" y1="${6 + plotH}" x2="${W}" y2="${6 + plotH}" stroke="rgba(255,255,255,0.10)"/>${bars}<text x="${W - 4}" y="${H - 4}" text-anchor="end" fill="#697284" font-family="monospace" font-size="9.5">${esc(caption)}</text>`;
}

// ── Math Lab ─────────────────────────────────────────────────────────────────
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
  const text = document.getElementById("mathInput").value;
  const transform = document.getElementById("mathTransformSelect").value;
  const out = document.getElementById("mathResults");
  out.innerHTML = `<div class="loading-bar active"><div class="spinner"></div><span>Computing exact transform, inverse proof &amp; 8 entropy coders…</span></div>`;
  try {
    const res = await fetch("/api/math/transform", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, input_mode: mathInputMode, transform }),
    });
    const d = await res.json();
    if (!res.ok) throw new Error(d.detail || "Transform failed");
    const maxB = Math.max(d.input_bytes, ...d.coders.map((c) => Math.max(c.raw_bytes, c.transformed_bytes)));
    out.innerHTML = `
      <div class="kpi-grid" style="grid-template-columns:repeat(5,minmax(0,1fr))">
        <div class="kpi"><div class="kpi-label">Input Size</div><div class="kpi-value">${d.input_bytes.toLocaleString()} B</div></div>
        <div class="kpi"><div class="kpi-label">Transformed</div><div class="kpi-value">${d.transformed_bytes.toLocaleString()} B</div></div>
        <div class="kpi"><div class="kpi-label">H₀ Before</div><div class="kpi-value" style="color:#c4bdfa">${d.h0_before.toFixed(3)}</div><div class="kpi-sub">bits/byte</div></div>
        <div class="kpi"><div class="kpi-label">H₀ After</div><div class="kpi-value" style="color:${d.entropy_delta_bpb > 0 ? "var(--emerald)" : "var(--amber)"}">${d.h0_after.toFixed(3)}</div><div class="kpi-sub">Δ ${d.entropy_delta_bpb >= 0 ? "-" : "+"}${Math.abs(d.entropy_delta_bpb).toFixed(3)} bpb</div></div>
        <div class="kpi"><div class="kpi-label">Inverse Proof</div><div class="kpi-value" style="color:${d.exact_inverse_match ? "var(--emerald)" : "var(--crimson)"}">${d.exact_inverse_match ? "EXACT" : "FAIL"}</div><div class="kpi-sub">SHA-256 verified</div></div>
      </div>
      <div class="grid-2" style="margin-bottom:14px">
        <div class="sha-box"><span style="color:var(--gold)">RAW HEX (64B):</span><br/>${esc(d.input_hex_preview)}</div>
        <div class="sha-box"><span style="color:var(--emerald)">TRANSFORMED (${esc(d.transform)}):</span><br/>${esc(d.transformed_hex_preview)}</div>
      </div>
      <div class="table-wrap"><table>
        <thead><tr><th>Entropy Coder</th><th>Raw</th><th>After ${esc(d.transform)}</th><th>Delta</th><th>Comparison</th><th>Inverse</th></tr></thead>
        <tbody>${d.coders.map((c) => {
          const better = c.delta_bytes > 0;
          return `<tr>
            <td class="mono"><strong>${esc(c.codec)}</strong></td>
            <td class="mono">${c.raw_bytes.toLocaleString()} B</td>
            <td class="mono" style="color:${better ? "var(--emerald)" : "var(--platinum)"}"><strong>${c.transformed_bytes.toLocaleString()} B</strong></td>
            <td class="mono" style="color:${better ? "var(--emerald)" : c.delta_bytes < 0 ? "var(--amber)" : "var(--mist)"}">${c.delta_bytes >= 0 ? "-" : "+"}${Math.abs(c.delta_bytes)} B</td>
            <td style="min-width:140px">
              <div class="bar-track" style="margin-bottom:3px"><div class="bar-fill muted" style="width:${Math.min(100, (c.raw_bytes / maxB) * 100).toFixed(1)}%"></div></div>
              <div class="bar-track"><div class="bar-fill ${better ? "gold" : ""}" style="width:${Math.min(100, (c.transformed_bytes / maxB) * 100).toFixed(1)}%"></div></div>
            </td>
            <td><span class="badge ${c.verified ? "emerald" : "crimson"}">${c.verified ? "EXACT" : "FAIL"}</span></td>
          </tr>`;
        }).join("")}</tbody>
      </table></div>`;
  } catch (err) {
    out.innerHTML = `<div class="note-banner">${esc(err.message)}</div>`;
  }
}

// ── Binary Inspector ─────────────────────────────────────────────────────────
document.getElementById("uploadSskBtn").addEventListener("click", () => document.getElementById("inspectFileInput").click());
document.getElementById("inspectFileInput").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  const res = await fetch(`/api/upload/inspect-ssk?filename=${encodeURIComponent(file.name)}`, { method: "POST", body: file });
  const d = await res.json();
  if (!res.ok) {
    document.getElementById("inspectorContent").innerHTML = `<div class="verdict rejected"><div><div class="verdict-title">INVALID OR CORRUPTED .SSK CONTAINER</div><div class="verdict-msg mono">${esc(d.error || "Validation failed")}</div></div></div>`;
    return;
  }
  renderInspector(d, null, d.decoded_url);
});

const SEC_COLORS = { SUPER: "#e6cca0", SSST: "#8b7ef0", SSDC: "#a78bfa", SSCK: "#22c58b", SSIX: "#c9a96e", SSMD: "#64748b", SSKE: "#e55c6c" };

function renderInspector(ins, dlSskUrl, dlDecUrl) {
  const total = Math.max(1, ins.total_size);
  const segs = ins.sections.map((s) => `<div class="section-seg" style="width:${Math.max(3, (s.size / total) * 100).toFixed(2)}%;background:${SEC_COLORS[s.tag] || "#64748b"}" title="${esc(s.name)} — ${s.size.toLocaleString()} B">${esc(s.tag)}</div>`).join("");
  const hexRows = (rows) => rows.map((r) => `<div class="hex-row"><span class="hex-off">${esc(r.offset)}</span><span class="hex-bytes">${esc(r.hex)}</span><span class="hex-asc">${esc(r.ascii)}</span></div>`).join("");
  document.getElementById("inspectorContent").innerHTML = `
    <div class="verdict accepted">
      <div>
        <div class="verdict-title">VALID .SSK v${esc(ins.version)} · ALL SECTION CRC-32Cs PASSED</div>
        <div class="verdict-msg mono" style="font-size:12px">Mode: ${esc(ins.mode)} · Profile: ${esc(ins.profile)} · Chunks: ${ins.chunk_count} · Overhead: ${ins.overhead_bytes.toLocaleString()} B (${ins.overhead_pct}%)</div>
      </div>
      <div class="verdict-actions">
        ${dlSskUrl ? `<a class="btn gold sm" href="${dlSskUrl}">Download .ssk</a>` : ""}
        ${dlDecUrl ? `<a class="btn sm" href="${dlDecUrl}">Download Decoded</a>` : ""}
      </div>
    </div>
    <h3>Proportional Container Layout (${ins.total_size.toLocaleString()} bytes)</h3>
    <div class="section-bar">${segs}</div>
    <div class="grid-2" style="margin-bottom:16px">
      <div class="table-wrap"><table>
        <thead><tr><th>Tag</th><th>Section</th><th>Offset</th><th>Size</th><th>CRC32C</th></tr></thead>
        <tbody>${ins.sections.map((s) => `<tr><td><span class="badge" style="color:${SEC_COLORS[s.tag]};border-color:${SEC_COLORS[s.tag]}">${esc(s.tag)}</span></td><td>${esc(s.name)}</td><td class="mono">0x${s.offset.toString(16).padStart(4, "0")}</td><td class="mono">${s.size.toLocaleString()} B</td><td><span class="badge emerald">OK</span></td></tr>`).join("")}</tbody>
      </table></div>
      <div class="sha-box" style="margin-top:0">
        <span style="color:var(--gold)">SUPERBLOCK CRC32C:</span> ${esc(ins.superblock_crc32c)}<br/>
        <span style="color:var(--emerald)">ORIGINAL SHA-256:</span> ${esc(ins.original_sha256)}<br/><br/>
        <span style="color:var(--mist)">SSST:</span> ${esc(JSON.stringify(ins.streams))}<br/><br/>
        <span style="color:var(--mist)">SSMD:</span> ${esc(JSON.stringify(ins.metadata))}
      </div>
    </div>
    <h3>Chunk Index Table (${ins.chunks.length} / ${ins.chunk_count})</h3>
    <div class="table-wrap" style="margin-bottom:16px"><table>
      <thead><tr><th>#</th><th>Offset</th><th>Codec</th><th>Transform</th><th>Raw → Stored</th><th>PTS ms</th><th>Flags</th><th>CRC32C</th></tr></thead>
      <tbody>${ins.chunks.map((c) => `<tr><td class="mono">${c.index}</td><td class="mono">0x${c.offset.toString(16)}</td><td class="mono">${esc(c.codec)}</td><td class="mono">${esc(c.transform)}</td><td class="mono">${c.raw_size.toLocaleString()} → <strong>${c.stored_size.toLocaleString()}</strong></td><td class="mono">${c.pts_ms}</td><td>${c.keyframe ? `<span class="badge gold">KF</span> ` : ""}${c.temporal ? `<span class="badge violet">Δ</span> ` : ""}${c.dedup_ref ? `<span class="badge emerald">DEDUP</span>` : ""}</td><td class="mono" style="color:var(--mist)">${esc(c.crc32c)}</td></tr>`).join("")}</tbody>
    </table></div>
    <div class="grid-2">
      <div><h3>Superblock Header Hex</h3><div class="hex-dump">${hexRows(ins.header_hex)}</div></div>
      <div><h3>Integrity Footer Hex (SSKE)</h3><div class="hex-dump">${hexRows(ins.footer_hex)}</div></div>
    </div>`;
}

// ── Benchmarks ───────────────────────────────────────────────────────────────
document.getElementById("runBenchBtn").addEventListener("click", () => loadBenchmarks(true));
async function loadBenchmarks(forceRun) {
  const profile = document.getElementById("benchProfileSelect").value;
  const loader = document.getElementById("benchLoading");
  loader.classList.add("active");
  try {
    const res = await fetch(forceRun ? `/api/benchmarks/run?profile=${profile}` : `/api/benchmarks/latest?profile=${profile}`, { method: forceRun ? "POST" : "GET" });
    const d = await res.json();
    state.benchmarksLoaded = true;
    const noteEl = document.getElementById("benchNote");
    noteEl.classList.remove("hidden");
    noteEl.textContent = `${d.note} Runtime: ${d.suite_elapsed_ms.toFixed(0)} ms · Zstd ${d.zstd_version} · Brotli-11 ${d.brotli_available ? "active" : "absent"}.`;
    const keys = Array.from(new Set(d.results.flatMap((r) => Object.keys(r.baselines))));
    document.getElementById("benchContent").innerHTML = `
      <div class="table-wrap" style="margin-bottom:18px"><table>
        <thead><tr><th>Workload</th><th>Original</th><th>SSK Winner</th><th>Ratio</th>${keys.map((k) => `<th>${esc(k)}</th>`).join("")}<th>Recipe</th><th>Status</th></tr></thead>
        <tbody>${d.results.map((r) => {
          const bestB = Math.min(...Object.values(r.baselines).filter((v) => v > 0));
          return `<tr>
            <td><strong>${esc(r.name)}</strong><br/><span class="mono" style="font-size:10px;color:var(--mist)">${esc(r.mode)} · ${r.candidates_tested} cands</span></td>
            <td class="mono">${fmtBytes(r.original_bytes)}</td>
            <td class="mono" style="color:${r.ssk_accepted ? "var(--gold-bright)" : "var(--amber)"}"><strong>${r.ssk_bytes.toLocaleString()} B</strong></td>
            <td class="mono">${r.ssk_ratio.toFixed(2)}×</td>
            ${keys.map((k) => r.baselines[k] === undefined ? `<td class="mono" style="color:var(--mist)">—</td>` : `<td class="mono" style="color:${r.baselines[k] < r.ssk_bytes ? "#c4bdfa" : "var(--silver)"}">${r.baselines[k].toLocaleString()} B</td>`).join("")}
            <td class="mono" style="font-size:10.5px;color:var(--silver)">${esc(r.ssk_recipe)}</td>
            <td>${r.ssk_accepted ? `<span class="badge ${r.ssk_bytes <= bestB ? "gold" : "emerald"}">${r.ssk_bytes <= bestB ? "BEST" : "VERIFIED"}</span>` : `<span class="badge amber">REFUSED</span>`}</td>
          </tr>`;
        }).join("")}</tbody>
      </table></div>
      <div class="grid-2">${d.results.map((r) => {
        const entries = [["SSK v1.0 (total)", r.ssk_bytes, r.ssk_accepted ? "gold" : "amber"], ...Object.entries(r.baselines).map(([k, v]) => [k, v, "muted"])].sort((a, b) => a[1] - b[1]);
        const maxV = Math.max(...entries.map((e) => e[1]));
        return `<div class="panel" style="margin-bottom:0">
          <div class="panel-header" style="margin-bottom:10px"><strong style="font-size:13px">${esc(r.name)}</strong><span class="mono" style="font-size:11px;color:var(--mist)">orig: ${fmtBytes(r.original_bytes)}</span></div>
          ${entries.map(([lbl, val, cls]) => `<div style="margin-bottom:6px"><div style="display:flex;justify-content:space-between;font-size:11.5px;margin-bottom:2px"><span class="mono" style="color:${cls === "gold" ? "var(--gold-bright)" : cls === "amber" ? "var(--amber)" : "var(--silver)"}">${esc(lbl)}</span><span class="mono">${val.toLocaleString()} B</span></div><div class="bar-track"><div class="bar-fill ${cls}" style="width:${Math.max(2, (val / maxV) * 100).toFixed(1)}%"></div></div></div>`).join("")}
        </div>`;
      }).join("")}</div>`;
  } finally {
    loader.classList.remove("active");
  }
}

document.getElementById("runTurboBenchBtn")?.addEventListener("click", async () => {
  const loader = document.getElementById("turboLoading");
  const out = document.getElementById("turboContent");
  loader.classList.add("active");
  try {
    const res = await fetch("/api/benchmarks/turbo?sizes=10,50,100", { method: "POST" });
    const d = await res.json();
    const io = d.hardware?.io_probe;
    out.innerHTML = `
      ${io ? `<div class="note-banner" style="border-color:var(--gold-border);background:var(--gold-dim);color:var(--gold-bright)">CPU: <strong>${esc(d.hardware.cpu_name)}</strong> (${d.hardware.cpu_threads}T · ${esc((d.hardware.simd_flags || []).join("/") || "scalar")}) · SSD Probe: <strong>${io.read_mbps} MB/s read</strong> / <strong>${io.write_mbps} MB/s write</strong></div>` : ""}
      <div class="table-wrap"><table>
        <thead><tr><th>Size</th><th>Workers / Chunk</th><th>Encode Time</th><th>Encode Speed</th><th>Decode Time</th><th>Decode Speed</th><th>Output .ssk</th><th>Ratio</th><th>SHA-256</th></tr></thead>
        <tbody>${d.results.map((r) => `<tr>
          <td class="mono"><strong>${r.size_mb} MB</strong></td>
          <td class="mono">${r.workers}T · ${r.chunk_size_mb} MB</td>
          <td class="mono">${r.encode_ms.toFixed(1)} ms</td>
          <td class="mono" style="color:var(--gold-bright)"><strong>${r.encode_mbps.toFixed(1)} MB/s</strong></td>
          <td class="mono">${r.decode_ms.toFixed(1)} ms</td>
          <td class="mono" style="color:var(--emerald)"><strong>${r.decode_mbps.toFixed(1)} MB/s</strong></td>
          <td class="mono">${r.ssk_bytes.toLocaleString()} B</td>
          <td class="mono">${r.ratio.toFixed(2)}×</td>
          <td><span class="badge ${r.verified ? "emerald" : "crimson"}">${r.verified ? "EXACT" : "FAIL"}</span></td>
        </tr>`).join("")}</tbody>
      </table></div>`;
  } catch (err) {
    out.innerHTML = `<div class="note-banner">${esc(err.message)}</div>`;
  } finally {
    loader.classList.remove("active");
  }
});

// ── System & Codec Matrix ────────────────────────────────────────────────────
async function loadSystemMatrix() {
  const [res, hwRes] = await Promise.all([fetch("/api/system"), fetch("/api/hardware")]);
  const s = await res.json();
  const hw = await hwRes.json();
  state.specLoaded = true;
  document.getElementById("hwSimdBadge").textContent = (hw.simd_flags || []).join(" · ") || "STANDARD ISA";
  const gpu = hw.gpu || {};
  document.getElementById("hardwareGrid").innerHTML = `
    <div class="kpi"><div class="kpi-label">Processor</div><div class="kpi-value" style="font-size:12.5px">${esc(hw.cpu_name)}</div><div class="kpi-sub">${hw.cpu_threads} logical threads</div></div>
    <div class="kpi"><div class="kpi-label">GPU Telemetry</div><div class="kpi-value" style="font-size:12.5px">${esc(gpu.name || "None")}</div><div class="kpi-sub">${gpu.present ? `${gpu.util_pct ?? 0}% util · ${gpu.mem_used_mb ?? 0}/${gpu.mem_total_mb ?? 0} MB (CPU lossless)` : "No CUDA SDK"}</div></div>
    <div class="kpi"><div class="kpi-label">Worker Planner</div><div class="kpi-value" style="font-size:14px;color:var(--gold-bright)">${hw.recommended_opt_workers}T / ${hw.recommended_zstd_workers}W Zstd</div><div class="kpi-sub">native MT libzstd enabled</div></div>
    <div class="kpi"><div class="kpi-label">Checksum Engine</div><div class="kpi-value" style="font-size:12.5px;color:var(--emerald)">C/SIMD CRC-32</div><div class="kpi-sub">~17 GB/s + OpenSSL SHA-256</div></div>
  `;
  const rows = [
    ["SSK Engine", `v${s.ssk_version} (format v${s.format_version})`, true],
    ["Upload File-Size Policy", s.upload_limit_policy, true],
    ["HTTP Range 206 Downloads", "Active (Accept-Ranges: bytes)", s.http_range_supported],
    ["Python Runtime", s.python_version, true],
    ["libzstd (PEP 784)", s.zstd_version, true],
    ["OpenCV Video Engine", s.opencv_version, true],
    ["Brotli-11 (Node.js zlib)", s.brotli_available ? "Active" : "Missing", s.brotli_available],
    ["VLC Media Player", s.vlc_installed ? s.vlc_path : "Not installed", s.vlc_installed],
    ["FFmpeg / FFprobe", s.ffmpeg_installed ? "Installed" : "Not installed (OpenCV fallback)", s.ffmpeg_installed],
    ["C Compiler (VLC SDK)", s.c_compiler_installed ? "Installed" : "Not installed (ref source)", s.c_compiler_installed],
    ["HTTP/3 QUIC / S3 / CDN", "Cloud deployment target", false],
  ];
  document.getElementById("systemMatrix").innerHTML = `<div class="table-wrap"><table><tbody>${rows.map(([k, v, ok]) => `<tr><td><strong>${esc(k)}</strong></td><td class="mono" style="font-size:11px;color:var(--silver)">${esc(v)}</td><td style="text-align:right"><span class="badge ${ok ? "emerald" : "amber"}">${ok ? "LIVE" : "EXTERNAL"}</span></td></tr>`).join("")}</tbody></table></div>`;
  document.getElementById("codecMatrix").innerHTML = `<div class="table-wrap"><table><thead><tr><th>Codec</th><th>Family</th><th>Status</th></tr></thead><tbody>${s.codecs.map((c) => `<tr><td><strong>${esc(c.name)}</strong><br/><span style="font-size:11px;color:var(--mist)">${esc(c.notes)}</span></td><td class="mono" style="font-size:11px">${esc(c.type)}</td><td><span class="badge ${c.available ? "emerald" : "amber"}">${c.available ? "LIVE" : "N/A"}</span></td></tr>`).join("")}</tbody></table></div>`;
}

runMathLab();
init();

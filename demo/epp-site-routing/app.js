// The demo page: live turns from both gateways, the sites' load, and the controls.
"use strict";

const COHORTS = ["epp", "own"];
const SITES = ["pool-a", "pool-b"];
const WINDOW_MS = 60_000;   // figures cover this much recent time
const CHART_MS = 120_000;   // the chart shows this much
const CELLS = 26;           // turns shown per lane
const SLOTS = 4;            // requests a server runs at once (max-num-seqs)
const HIT = 0.5;            // a turn whose prompt was at least this much cached counts as a hit

const $ = (id) => document.getElementById(id);

// Turns as they arrive, per cohort; the lanes keep their own short history.
const turns = { epp: [], own: [] };
const lanes = { epp: new Map(), own: new Map() };
let settings = null;

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

function connect() {
  const events = new EventSource("/api/events");
  events.onopen = () => setConn(true);
  events.onerror = () => setConn(false);
  events.addEventListener("turn", (e) => addTurn(JSON.parse(e.data)));
  events.addEventListener("state", (e) => showState(JSON.parse(e.data)));
}

function setConn(up) {
  $("connDot").className = "dot " + (up ? "dot-up" : "dot-down");
  $("connText").textContent = up ? "live" : "reconnecting…";
}

function addTurn(t) {
  t.hit = t.promptTokens > 0 && t.cachedTokens / t.promptTokens >= HIT;
  t.failed = t.status !== 200 || !t.site;
  const lane = lanes[t.cohort].get(t.lane) || [];
  const previous = lane[lane.length - 1];
  t.newConversation = !previous || previous.conversation !== t.conversation;
  t.moved = !t.newConversation && !t.failed && !previous.failed && previous.site !== t.site;
  lane.push(t);
  if (lane.length > CELLS) lane.shift();
  lanes[t.cohort].set(t.lane, lane);
  turns[t.cohort].push(t);
}

// ---------------------------------------------------------------------------
// Figures
// ---------------------------------------------------------------------------

function percentile(sorted, p) {
  if (!sorted.length) return null;
  return sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))];
}

function figures(cohort) {
  const since = Date.now() - WINDOW_MS;
  const recent = turns[cohort].filter((t) => t.at >= since);
  const ok = recent.filter((t) => !t.failed);
  const ttft = ok.map((t) => t.ttft).filter((v) => v > 0).sort((a, b) => a - b);
  const later = ok.filter((t) => !t.newConversation);
  const prompt = ok.reduce((n, t) => n + t.promptTokens, 0);
  const cached = ok.reduce((n, t) => n + t.cachedTokens, 0);
  const onA = ok.filter((t) => t.site === "pool-a").length;
  return {
    p50: percentile(ttft, 0.5),
    p90: percentile(ttft, 0.9),
    cached: prompt ? cached / prompt : null,
    moved: later.length ? later.filter((t) => t.moved).length / later.length : null,
    split: ok.length ? `${Math.round((100 * onA) / ok.length)} / ${100 - Math.round((100 * onA) / ok.length)}` : "–",
    failed: recent.length - ok.length,
  };
}

const TILES = [
  { key: "p50", label: "median wait", fmt: secs, lower: true },
  { key: "p90", label: "90th pct wait", fmt: secs, lower: true },
  { key: "cached", label: "prompt tokens cached", fmt: pct, lower: false },
  { key: "moved", label: "turns that moved site", fmt: pct, lower: true },
  { key: "split", label: "pool-a / pool-b %", fmt: (v) => v },
];

function secs(v) { return v == null ? "–" : v < 1 ? `${Math.round(v * 1000)} ms` : `${v.toFixed(2)} s`; }
function pct(v) { return v == null ? "–" : `${Math.round(v * 100)}%`; }

function renderFigures() {
  const all = Object.fromEntries(COHORTS.map((c) => [c, figures(c)]));
  for (const cohort of COHORTS) {
    const other = all[cohort === "epp" ? "own" : "epp"];
    const mine = all[cohort];
    const tiles = document.querySelector(`.cohort[data-cohort="${cohort}"] .tiles`);
    tiles.innerHTML = TILES.map(({ key, label, fmt, lower }) => {
      const a = mine[key], b = other[key];
      const better = lower !== undefined && a != null && b != null && (lower ? a < b * 0.9 : a > b * 1.1 + 0.02);
      return `<div class="tile${better ? " better" : ""}"><b>${fmt(a)}</b><span>${label}</span></div>`;
    }).join("") + (mine.failed ? `<div class="tile"><b style="color:var(--bad)">${mine.failed}</b><span>failed</span></div>` : "");
  }
}

// ---------------------------------------------------------------------------
// Lanes
// ---------------------------------------------------------------------------

function renderLanes() {
  for (const cohort of COHORTS) {
    const box = document.querySelector(`.cohort[data-cohort="${cohort}"] .lanes`);
    const count = settings ? settings.conversations : 0;
    const rows = [];
    for (let lane = 0; lane < count; lane++) {
      const cells = (lanes[cohort].get(lane) || []).map((t, i) => {
        const cls = ["cell"];
        if (t.failed) cls.push("failed");
        else cls.push(`site-${t.site}`, t.hit ? "hit" : "");
        if (t.moved) cls.push("hop");
        if (t.newConversation && i > 0) cls.push("gap");
        const tip = t.failed ? `failed: ${t.status || ""} ${t.error || ""}` :
          `turn ${t.turn + 1} on ${t.site}: first token ${secs(t.ttft)}, ${t.cachedTokens}/${t.promptTokens} prompt tokens cached`;
        return `<i class="${cls.join(" ")}" title="${escapeHtml(tip)}"></i>`;
      });
      rows.push(`<div class="lane"><span class="num">${lane + 1}</span>${cells.join("")}</div>`);
    }
    box.innerHTML = rows.join("");
  }
}

function escapeHtml(s) {
  return s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
}

// ---------------------------------------------------------------------------
// Chart
// ---------------------------------------------------------------------------

function renderChart() {
  const canvas = $("chart");
  const ratio = window.devicePixelRatio || 1;
  const width = canvas.clientWidth, height = 220;
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  const g = canvas.getContext("2d");
  g.scale(ratio, ratio);

  const now = Date.now();
  const points = COHORTS.flatMap((c) => turns[c].filter((t) => !t.failed && t.at >= now - CHART_MS));
  const sorted = points.map((t) => t.ttft).sort((a, b) => a - b);
  const top = Math.max(0.5, (percentile(sorted, 0.98) || 0.5) * 1.15);
  const pad = { l: 44, r: 8, t: 8, b: 20 };
  const x = (at) => pad.l + ((at - (now - CHART_MS)) / CHART_MS) * (width - pad.l - pad.r);
  const y = (v) => pad.t + (1 - Math.min(v, top) / top) * (height - pad.t - pad.b);

  g.font = "11px system-ui";
  g.fillStyle = "#667085";
  g.strokeStyle = "#e3e6eb";
  for (let i = 0; i <= 4; i++) {
    const v = (top * i) / 4;
    g.beginPath(); g.moveTo(pad.l, y(v)); g.lineTo(width - pad.r, y(v)); g.stroke();
    g.fillText(secs(v), 2, y(v) + 4);
  }
  for (let s = 0; s <= CHART_MS / 1000; s += 30) {
    g.fillText(s ? `-${s}s` : "now", x(now - s * 1000) - 14, height - 5);
  }

  const css = getComputedStyle(document.documentElement);
  for (const cohort of COHORTS) {
    g.fillStyle = css.getPropertyValue(cohort === "epp" ? "--epp" : "--own").trim();
    g.globalAlpha = 0.6;
    for (const t of turns[cohort]) {
      if (t.failed || t.at < now - CHART_MS) continue;
      g.beginPath();
      g.arc(x(t.at), y(t.ttft), t.hit ? 2.5 : 3.5, 0, Math.PI * 2);
      g.fill();
    }
  }
  g.globalAlpha = 1;
}

// ---------------------------------------------------------------------------
// Cluster state
// ---------------------------------------------------------------------------

function buildSites() {
  const tpl = $("siteTpl");
  for (const site of SITES) {
    const node = tpl.content.firstElementChild.cloneNode(true);
    node.id = `site-${site}`;
    node.classList.add(`site-${site}`);
    node.querySelector(".name").textContent = site;
    node.querySelector(".restart").onclick = () => post(`/api/sites/${site}/restart`);
    $("sites").appendChild(node);
  }
}

function showState(s) {
  if (!settings) loadControls(s.load);
  settings = s.load;
  $("startBtn").disabled = s.load.running;
  $("stopBtn").disabled = !s.load.running;

  for (const site of SITES) {
    const node = $(`site-${site}`);
    const st = s.sites[site] || {};
    node.classList.toggle("down", !st.up);
    node.querySelector(".running").style.width = `${Math.min(100, (100 * (st.running || 0)) / SLOTS)}%`;
    node.querySelector(".waiting").style.width = `${Math.min(100, (100 * (st.waiting || 0)) / (2 * SLOTS))}%`;
    node.querySelector(".kv").style.width = `${Math.min(100, 100 * (st.kvCache || 0))}%`;
    node.querySelector(".runningVal").textContent = `${st.running ?? "–"}/${SLOTS}`;
    node.querySelector(".waitingVal").textContent = st.waiting ?? "–";
    node.querySelector(".kvVal").textContent = st.up ? pct(st.kvCache) : "–";
    const full = COHORTS.filter((c) => (s.gateways[c]?.full || {})[site] === 1);
    node.querySelector(".full").textContent =
      s.restarting[site] ? "restarting: its cache starts empty" :
      !st.up ? "unreachable" :
      full.length ? "Grid counts it full: no new requests while the other site has room" : "";
    node.querySelector(".restart").disabled = !!s.restarting[site];
  }

  const epp = s.gateways.epp || {}, own = s.gateways.own || {};
  const picks = (g) => Object.values(g.picks || {}).reduce((a, b) => a + b, 0);
  $("eppRanked").textContent = (epp.calls || {})["classify/ok"] || 0;
  $("eppFallback").textContent = picks(epp);
  $("ownPicked").textContent = picks(own);
  const paused = s.epp === "paused";
  $("eppPill").textContent = paused ? "EPP paused" : "EPP running";
  $("eppPill").classList.toggle("paused", paused);
  $("pauseBtn").textContent = paused ? "Resume the EPP" : "Pause the EPP";
  $("pauseBtn").dataset.paused = paused;
}

// ---------------------------------------------------------------------------
// Controls
// ---------------------------------------------------------------------------

const CONTROLS = [
  { id: "conv", key: "conversations", show: (v) => v },
  { id: "think", key: "thinkMs", show: (v) => secs(v / 1000) },
  { id: "words", key: "words", show: (v) => v },
  { id: "turns", key: "turns", show: (v) => v },
];

function loadControls(load) {
  for (const { id, key, show } of CONTROLS) {
    $(id).value = load[key];
    $(`${id}Out`).textContent = show(load[key]);
  }
}

let pending = null;
function sendLoad(running) {
  const body = { running: running ?? settings?.running ?? false };
  for (const { id, key } of CONTROLS) body[key] = Number($(id).value);
  clearTimeout(pending);
  pending = setTimeout(() => post("/api/load", body).then((s) => { settings = s; }), 150);
}

async function post(path, body) {
  const res = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  if (!res.ok) alert(await res.text());
  return res.headers.get("content-type")?.includes("json") ? res.json() : null;
}

function wire() {
  for (const { id, show } of CONTROLS) {
    $(id).oninput = () => { $(`${id}Out`).textContent = show(Number($(id).value)); sendLoad(); };
  }
  $("startBtn").onclick = () => sendLoad(true);
  $("stopBtn").onclick = () => sendLoad(false);
  $("clearBtn").onclick = () => { for (const c of COHORTS) { turns[c] = []; lanes[c].clear(); } };
  $("pauseBtn").onclick = () => post(`/api/epp/${$("pauseBtn").dataset.paused === "true" ? "resume" : "pause"}`);
}

buildSites();
wire();
connect();
setInterval(() => {
  const cutoff = Date.now() - CHART_MS;
  for (const c of COHORTS) turns[c] = turns[c].filter((t) => t.at >= cutoff);
  renderFigures();
  renderLanes();
  renderChart();
}, 500);

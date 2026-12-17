/* unraid-ops-ui — client. All data is read-only JSON from the local server. */
"use strict";
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const SEV = { crit: 3, warn: 2, info: 1, ok: 0 };
const COL = { crit: "#ef4444", warn: "#f59e0b", info: "#3b82f6", ok: "#22c55e", accent: "#ff8a3d", muted: "#8b95a5", line: "#262e39" };
const PALETTE = ["#ff8a3d", "#3b82f6", "#22c55e", "#a855f7", "#14b8a6", "#f43f5e", "#eab308", "#06b6d4", "#84cc16", "#ec4899"];
const TH = { hddW: 50, hddC: 55, ssdW: 65, ssdC: 75, poolW: 80, poolC: 90, arrW: 95 };
const TITLES = { overview: "Overview", findings: "Findings", storage: "Storage", disks: "Disks & SMART", mover: "Mover",
  containers: "Containers", logs: "Logs", plugins: "Plugins", dupes: "Duplicates", history: "History", report: "Report", settings: "Settings" };

const human = b => {
  b = Number(b); if (!isFinite(b) || b === 0) return b === 0 ? "0 B" : "—";
  const u = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"]; let i = 0, n = Math.abs(b);
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (b < 0 ? "-" : "") + n.toFixed(n >= 100 || i === 0 ? 0 : 1) + " " + u[i];
};
const fmtTs = t => { const d = new Date(t); return isNaN(d) ? esc(t) : d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }); };
const sevTag = s => `<span class="sev ${esc(s)}">${esc(s)}</span>`;
const pctClass = (p, w, c) => (p >= c ? "crit" : p >= w ? "warn" : "");
const num = v => { const n = Number(v); return isFinite(n) ? n : null; };
const empty = (cols, msg = "No data in the latest report.") => `<tr><td colspan="${cols}" class="empty">${esc(msg)}</td></tr>`;

/* ---------- Chart.js defaults ---------- */
Chart.defaults.color = COL.muted;
Chart.defaults.borderColor = COL.line;
Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
Chart.defaults.plugins.legend.labels.boxWidth = 10;
Chart.defaults.plugins.legend.labels.boxHeight = 10;
Chart.defaults.maintainAspectRatio = false;
Chart.defaults.animation.duration = 450;
Chart.defaults.datasets.bar.maxBarThickness = 34;
const charts = {};
function chart(id, cfg) {
  if (charts[id]) charts[id].destroy();
  const el = document.getElementById(id); if (!el) return;
  charts[id] = new Chart(el, cfg);
}

/* ---------- state ---------- */
const S = { tab: "overview", ov: null, hist: [], area: {}, usageDays: 30, fSev: new Set(["crit", "warn", "info"]), cFilter: "all" };
const api = async p => { const r = await fetch(p, { cache: "no-store" }); if (r.status === 401) { location.replace("/login"); throw new Error("login required"); } if (!r.ok) throw new Error(p + " " + r.status); return r.json(); };

async function load() {
  try {
    const [ov, hist, st] = await Promise.all([api("/api/overview"), api("/api/history?limit=200"), api("/api/settings").catch(() => null)]);
    S.ov = ov; S.hist = hist;
    if (st) { S.set = st; applyThresholds(); }
    const areas = Object.keys(ov.areas).filter(a => ov.areas[a]);
    const vals = await Promise.all(areas.map(a => api("/api/area/" + a).catch(() => null)));
    areas.forEach((a, i) => (S.area[a] = vals[i]));
    header(); render();
  } catch (e) {
    banner("Can't load reports: " + e.message);
  }
}
function banner(msg) { const b = $("#banner"); if (!msg) { b.classList.add("hidden"); return; } b.textContent = msg; b.classList.remove("hidden"); }

function header() {
  const s = S.ov.summary || {}, lvl = s.level || "ok";
  $("#brand").textContent = S.ov.title || "unraid-ops";
  const pill = $("#status-pill"); pill.className = "pill " + lvl; pill.textContent = s.generated ? lvl : "no report";
  $("#last-run").innerHTML = s.generated
    ? `Last run ${esc(fmtTs(s.generated))}<br>${esc((s.ran || []).join(", "))} · ${esc(s.duration_s ?? "?")} s<br>Unraid ${esc(s.unraid_version || "?")}`
    : "No report yet";
  const f = S.ov.findings || [], hi = f.filter(x => SEV[x.sev] >= 2).length;
  const nf = $("#nav-find"); nf.textContent = hi || ""; nf.className = f.some(x => x.sev === "crit") ? "crit" : hi ? "warn" : "";
  const upd = (S.area.containers || []).filter(c => c.status === "update").length;
  $("#nav-upd").textContent = upd || "";
  if (!s.generated) banner("No unraid-ops report found in the reports folder yet. Run: docker exec unraid-ops python3 /app/unraid_ops.py all");
  else if (S.ov.age_hours > 3) banner(`Latest report is ${S.ov.age_hours} h old — check that unraid-ops is running and its schedule is active.`);
  else if (!S.ov.host_collected_at) banner("Host collector not installed: SMART, kernel hardware errors, docker.img and flash checks need it. In the Unraid terminal run:  docker exec unraid-ops cat /app/host/install-host.sh | bash");
  else if ((Date.now() - new Date(S.ov.host_collected_at)) / 36e5 > 3) banner(`Host collector last ran ${fmtTs(S.ov.host_collected_at)} — check its cron entry (/boot/config/plugins/dynamix/unraid-ops.cron).`);
  else banner("");
}

/* ---------- navigation ---------- */
$$("#nav a").forEach(a => a.addEventListener("click", () => go(a.dataset.tab)));
function go(tab) {
  S.tab = tab; location.hash = tab;
  $$("#nav a").forEach(a => a.classList.toggle("on", a.dataset.tab === tab));
  $$(".tab").forEach(t => t.classList.toggle("on", t.id === "tab-" + tab));
  $("#title").textContent = TITLES[tab] || tab;
  render();
}
function render() {
  if (!S.ov) return;
  ({ overview, findings, storage, disks, mover, containers, logs, plugins, dupes, history, report, settings }[S.tab] || overview)();
}

/* ---------- OVERVIEW ---------- */
function kpi(label, value, sub = "", cls = "") { return `<div class="kpi ${cls}"><div class="l">${esc(label)}</div><div class="v">${value}</div><div class="s">${sub}</div></div>`; }
function overview() {
  const f = S.ov.findings || [], c = { crit: 0, warn: 0, info: 0 };
  f.forEach(x => (c[x.sev] = (c[x.sev] || 0) + 1));
  const nw = f.filter(x => x.new).length;
  const space = S.area.space || [], pools = space.filter(r => r.kind === "pool");
  const fullest = pools.slice().sort((a, b) => b.pct - a.pct)[0];
  const hd = (S.area.disks || []).filter(d => num(d.temp) !== null).sort((a, b) => b.temp - a.temp)[0];
  const hot = hd ? +hd.temp : null, hotW = hd && hd.rotational === false ? TH.ssdW : TH.hddW, hotC = hd && hd.rotational === false ? TH.ssdC : TH.hddC;
  const upd = (S.area.containers || []).filter(x => x.status === "update").length;
  const soon = pools.filter(p => num(p.days_to_full) !== null).sort((a, b) => a.days_to_full - b.days_to_full)[0];
  $("#kpis").innerHTML = [
    kpi("Critical", c.crit, c.crit ? "act now" : "none", c.crit ? "crit" : "ok"),
    kpi("Warnings", c.warn, `${nw} new since last seen`, c.warn ? "warn" : "ok"),
    kpi("Info", c.info, "", "info"),
    kpi("Fullest pool", fullest ? fullest.pct + "%" : "—", fullest ? `${esc(fullest.mount)} · ${human(fullest.total - fullest.used)} free` : "", fullest ? pctClass(fullest.pct, TH.poolW, TH.poolC) || "ok" : ""),
    kpi("Days to full", soon ? Math.round(soon.days_to_full) : "—", soon ? esc(soon.mount) + " at 7-day growth" : "no pool growing", soon && soon.days_to_full < 14 ? "warn" : "acc"),
    kpi("Hottest disk", hot !== null ? hot + "°C" : "—", hd ? `${esc(hd.name)} · ${hd.rotational === false ? "SSD" : "HDD"}` : "all spun down", hot >= hotC ? "crit" : hot >= hotW ? "warn" : "ok"),
    kpi("Image updates", upd, "containers behind registry", upd ? "acc" : "ok"),
  ].join("");

  // trend (stacked bars per run)
  const H = S.hist.slice(-60);
  chart("ch-trend", {
    type: "bar",
    data: { labels: H.map(h => fmtTs(h.ts)), datasets: ["crit", "warn", "info"].map(k => ({ label: k, data: H.map(h => h.counts[k] || 0), backgroundColor: COL[k], borderRadius: 2, stack: "s" })) },
    options: { plugins: { legend: { position: "top", align: "end" }, tooltip: { mode: "index", intersect: false } },
      scales: { x: { stacked: true, ticks: { maxTicksLimit: 8, autoSkip: true }, grid: { display: false } }, y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } } },
  });
  // by area donut
  const byArea = {}; f.filter(x => SEV[x.sev] >= 2).forEach(x => (byArea[x.area] = (byArea[x.area] || 0) + 1));
  const ak = Object.keys(byArea).sort((a, b) => byArea[b] - byArea[a]);
  chart("ch-areas", {
    type: "doughnut",
    data: { labels: ak.length ? ak : ["no open issues"], datasets: [{ data: ak.length ? ak.map(k => byArea[k]) : [1], backgroundColor: ak.length ? ak.map((_, i) => PALETTE[i % PALETTE.length]) : [COL.ok], borderColor: "#151a21", borderWidth: 2 }] },
    options: { cutout: "64%", plugins: { legend: { position: "right" } } },
  });
  // capacity bars
  const cap = space.filter(r => r.kind !== "array").sort((a, b) => b.pct - a.pct);
  $("#ov-space").innerHTML = cap.length ? cap.map(barRow).join("") : `<div class="muted">No space data.</div>`;
  // top findings
  $("#ov-find").innerHTML = f.length ? f.slice(0, 8).map(fItem).join("") + (f.length > 8 ? `<a class="muted goto" data-go="findings" style="cursor:pointer">All ${f.length} findings →</a>` : "")
    : `<div class="muted">No findings. 🎉</div>`;
}
function barRow(r) {
  const p = num(r.pct) ?? 0, w = r.kind === "array" ? TH.arrW : r.mount === "/var/log" ? 70 : TH.poolW, c = r.kind === "array" ? 98 : TH.poolC;
  return `<div class="bar"><div class="row"><span>${esc(r.mount)} <span class="area">${esc(r.kind)}</span></span><span>${human(r.used)} / ${human(r.total)} · ${p}%</span></div>
  <div class="track"><div class="fill ${pctClass(p, w, c)}" style="width:${Math.min(100, p)}%"></div></div></div>`;
}
function fItem(x) {
  return `<div class="fi">${sevTag(x.sev)}<div class="m"><div>${esc(x.msg)}${x.new ? '<span class="new">NEW</span>' : ""}</div>${x.fix ? `<div class="fx">${esc(x.fix)}</div>` : ""}</div><span class="area">${esc(x.area)}</span></div>`;
}

/* ---------- FINDINGS ---------- */
function findings() {
  const f = S.ov.findings || [];
  const cnt = s => f.filter(x => x.sev === s).length;
  $("#f-sev").innerHTML = ["crit", "warn", "info"].map(s => `<span class="chip ${S.fSev.has(s) ? "on" : ""}" data-s="${s}">${s}<b>${cnt(s)}</b></span>`).join("");
  $$("#f-sev .chip").forEach(ch => (ch.onclick = () => { const s = ch.dataset.s; S.fSev.has(s) ? S.fSev.delete(s) : S.fSev.add(s); findings(); }));
  const areas = [...new Set(f.map(x => x.area))].sort(), sel = $("#f-area"), cur = sel.value;
  sel.innerHTML = `<option value="">All areas</option>` + areas.map(a => `<option ${a === cur ? "selected" : ""}>${esc(a)}</option>`).join("");
  const q = $("#f-q").value.toLowerCase(), onlyNew = $("#f-new").checked;
  const rows = f.filter(x => S.fSev.has(x.sev) && (!sel.value || x.area === sel.value) && (!onlyNew || x.new) &&
    (!q || (x.msg + " " + (x.fix || "") + " " + x.area).toLowerCase().includes(q)));
  $("#t-find tbody").innerHTML = rows.length ? rows.map(x => `<tr><td>${sevTag(x.sev)}</td><td><span class="area">${esc(x.area)}</span></td>
    <td>${esc(x.msg)}${x.new ? '<span class="new">NEW</span>' : ""}</td><td class="fix">${esc(x.fix || "")}</td>
    <td class="muted">${x.new ? "this run" : "since " + esc(fmtTs(x.first_seen))}</td></tr>`).join("") : empty(5, "Nothing matches these filters.");
}
["#f-area", "#f-new"].forEach(s => $(s).addEventListener("change", findings));
$("#f-q").addEventListener("input", findings);

/* ---------- STORAGE ---------- */
$$("#u-range button").forEach(b => (b.onclick = () => { S.usageDays = +b.dataset.d; $$("#u-range button").forEach(x => x.classList.toggle("on", x === b)); storageUsage(); }));
async function storageUsage() {
  let u = {};
  try { u = await api("/api/usage?days=" + S.usageDays); } catch { }
  const mounts = Object.keys(u);
  $("#u-note").textContent = mounts.length ? "Samples come from each health run (hourly). Percent of pool capacity." :
    (S.ov.has_state ? "No samples in this range yet." : "Trend needs the unraid-ops state folder mounted at /state (read-only).");
  chart("ch-usage", {
    type: "line",
    data: { datasets: mounts.map((m, i) => ({ label: m, data: u[m].map(([t, used, total]) => ({ x: t, y: total ? +(100 * used / total).toFixed(2) : null, used })),
      borderColor: PALETTE[i % PALETTE.length], backgroundColor: PALETTE[i % PALETTE.length] + "22", fill: mounts.length === 1, pointRadius: 0, tension: .25, borderWidth: 2 })) },
    options: { parsing: false, interaction: { mode: "nearest", axis: "x", intersect: false },
      plugins: { tooltip: { callbacks: { label: c => `${c.dataset.label}: ${c.parsed.y}% (${human(c.raw.used)})` } } },
      scales: { x: { type: "linear", ticks: { callback: v => new Date(v).toLocaleDateString([], { month: "short", day: "numeric" }), maxTicksLimit: 8 }, grid: { display: false } },
        y: { suggestedMin: 0, suggestedMax: 100, ticks: { callback: v => v + "%" } } } },
  });
}
function storage() {
  const space = S.area.space || [];
  $("#st-pools").innerHTML = space.filter(r => r.kind !== "array").map(barRow).join("") || `<div class="muted">No data.</div>`;
  const arr = space.filter(r => r.kind === "array");
  chart("ch-array", {
    type: "bar",
    data: { labels: arr.map(r => r.mount), datasets: [
      { label: "used", data: arr.map(r => r.used / 2 ** 40), backgroundColor: arr.map(r => r.pct >= TH.arrW ? COL.crit : r.pct >= 90 ? COL.warn : COL.accent), borderRadius: 4, stack: "a" },
      { label: "free", data: arr.map(r => (r.total - r.used) / 2 ** 40), backgroundColor: "#2a323e", borderRadius: 4, stack: "a" }] },
    options: { indexAxis: "y", plugins: { tooltip: { callbacks: { label: c => `${c.dataset.label}: ${c.parsed.x.toFixed(2)} TiB` } } },
      scales: { x: { stacked: true, ticks: { callback: v => v + " TiB" } }, y: { stacked: true, grid: { display: false } } } },
  });
  $("#t-space tbody").innerHTML = space.length ? space.map(r => `<tr><td>${esc(r.mount)}</td><td><span class="area">${esc(r.kind)}</span></td>
    <td class="r">${human(r.used)}</td><td class="r">${human(r.total)}</td>
    <td class="r ${{ crit: "bad", warn: "meh", "": "" }[pctClass(r.pct, r.kind === "array" ? TH.arrW : TH.poolW, r.kind === "array" ? 98 : TH.poolC)]}">${esc(r.pct)}%</td>
    <td class="r">${num(r.growth_per_day) !== null ? human(r.growth_per_day) : "—"}</td>
    <td class="r ${num(r.days_to_full) !== null && r.days_to_full < 14 ? "meh" : ""}">${num(r.days_to_full) !== null ? r.days_to_full.toFixed(1) : "—"}</td></tr>`).join("") : empty(7);
  storageUsage();
}

/* ---------- DISKS ---------- */
function disks() {
  const d = (S.area.disks || []).filter(x => num(x.temp) !== null);
  $("#temp-th").textContent = `HDD warn ${TH.hddW}° · crit ${TH.hddC}°; SSD warn ${TH.ssdW}°`;
  const col = x => { const t = +x.temp, w = x.rotational === false ? TH.ssdW : TH.hddW, c = x.rotational === false ? TH.ssdC : TH.hddC; return t >= c ? COL.crit : t >= w ? COL.warn : x.rotational === false ? COL.info : COL.ok; };
  chart("ch-temp", {
    type: "bar", data: { labels: d.map(x => x.name), datasets: [{ label: "°C", data: d.map(x => +x.temp), backgroundColor: d.map(col), borderRadius: 4 }] },
    options: { plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, suggestedMax: 60, ticks: { callback: v => v + "°" } }, x: { grid: { display: false } } } },
  });
  const sm = (S.area.smart || []).filter(x => num(x.hours) !== null).sort((a, b) => b.hours - a.hours);
  chart("ch-hours", {
    type: "bar", data: { labels: sm.map(x => x.dev), datasets: [{ label: "years", data: sm.map(x => +(x.hours / 8766).toFixed(2)), backgroundColor: sm.map(x => x.hours > 5 * 8766 ? COL.warn : COL.accent), borderRadius: 4 }] },
    options: { indexAxis: "y", plugins: { legend: { display: false }, tooltip: { callbacks: { label: c => `${sm[c.dataIndex].hours.toLocaleString()} h (${c.parsed.x} y)` } } }, scales: { x: { ticks: { callback: v => v + " y" } }, y: { grid: { display: false } } } },
  });
  const all = S.area.disks || [];
  $("#t-disks tbody").innerHTML = all.length ? all.map(x => `<tr><td>${esc(x.name)}</td><td class="mono">${esc(x.device)}</td><td class="mono">${esc(x.id)}</td>
    <td class="${x.status && x.status !== "DISK_OK" ? "bad" : ""}">${esc(x.status || "")}</td>
    <td class="r ${num(x.temp) !== null && col(x) === COL.crit ? "bad" : num(x.temp) !== null && col(x) === COL.warn ? "meh" : ""}">${num(x.temp) !== null ? esc(x.temp) + "°" : "spun down"}</td>
    <td class="r ${x.errors ? "bad" : ""}">${esc(x.errors ?? 0)}</td><td>${esc(x.fs || "")}</td></tr>`).join("") : empty(7);
  const s = S.area.smart || [], cell = (v, bad = 0) => { const n = num(v); return `<td class="r ${n !== null && n > bad ? "bad" : ""}">${v === undefined || v === null || v === "" ? "—" : esc(v)}</td>`; };
  $("#t-smart tbody").innerHTML = s.length ? s.map(x => `<tr><td>${esc(x.dev)}</td><td>${esc(x.model)}</td><td class="mono">${esc(x.serial)}</td>
    <td class="r">${num(x.hours) !== null ? Number(x.hours).toLocaleString() : "—"}</td>
    <td class="${x.passed === false ? "bad" : ""}">${x.passed === true ? "✓ passed" : x.passed === false ? "FAILED" : "—"}</td>
    ${cell(x.Reallocated_Sector_Ct)}${cell(x.Current_Pending_Sector)}${cell(x.Offline_Uncorrectable)}${cell(x.UDMA_CRC_Error_Count)}${cell(x.Command_Timeout)}
    <td class="r ${num(x.pct_used) >= 80 ? "meh" : ""}">${num(x.pct_used) !== null ? x.pct_used + "%" : "—"}</td>
    <td class="muted">${esc(x.last_selftest || "")}</td></tr>`).join("") : empty(12, "No SMART data yet — the hourly host script provides it.");
}

/* ---------- MOVER ---------- */
function mover() {
  const m = S.area.mover;
  if (!m) { $("#mv-kpis").innerHTML = kpi("Mover report", "—", "runs with the daily check"); $("#t-shares tbody").innerHTML = empty(6); $("#mv-recs-card").classList.add("hidden"); return; }
  const sh = m.shares || [], pend = sh.filter(r => num(r.pending_old_bytes));
  $("#mv-kpis").innerHTML = [
    kpi("Mover Tuning", esc(m.mover_tuning_version || "not installed"), "", m.mover_tuning_version ? "ok" : "warn"),
    kpi("Mover", m.mover_running ? "running" : "idle", "", m.mover_running ? "acc" : "ok"),
    kpi("Shares", sh.length, `${(m.pools || []).length} pools`),
    kpi("Old files on pools", human(pend.reduce((a, r) => a + (+r.pending_old_bytes || 0), 0)), `${pend.reduce((a, r) => a + (+r.pending_old_files || 0), 0).toLocaleString()} files`, pend.length ? "warn" : "ok"),
    kpi("Scan", m.deep ? "deep" : "quick", m.deep ? "array walked" : "pools only"),
  ].join("");
  const recs = m.recommendations || [];
  $("#mv-recs-card").classList.toggle("hidden", !recs.length);
  $("#mv-recs").innerHTML = recs.map(r => `<li>${esc(r)}</li>`).join("");
  $("#t-shares tbody").innerHTML = sh.length ? sh.map(r => `<tr><td>${esc(r.share)}</td><td>${esc(r.useCache)}</td><td>${esc(r.pool || "")}</td><td>${esc(r.secondary || "")}</td><td>${esc(r.floor || "")}</td>
    <td class="r ${num(r.pending_old_bytes) ? "meh" : ""}">${num(r.pending_old_bytes) ? `${(+r.pending_old_files || 0).toLocaleString()} · ${human(r.pending_old_bytes)}` : "—"}</td></tr>`).join("") : empty(6);
  chart("ch-pending", {
    type: "bar", data: { labels: pend.map(r => r.share), datasets: [{ label: "GiB", data: pend.map(r => +(r.pending_old_bytes / 2 ** 30).toFixed(1)), backgroundColor: COL.warn, borderRadius: 4 }] },
    options: { indexAxis: "y", plugins: { legend: { display: false } }, scales: { x: { ticks: { callback: v => v + " GiB" } }, y: { grid: { display: false } } } },
  });
}

/* ---------- CONTAINERS ---------- */
$$("#c-filter button").forEach(b => (b.onclick = () => { S.cFilter = b.dataset.f; $$("#c-filter button").forEach(x => x.classList.toggle("on", x === b)); containers(); }));
async function containers() {
  const cs = S.area.containers || [];
  const st = {}; cs.forEach(c => (st[c.status || "unknown"] = (st[c.status || "unknown"] || 0) + 1));
  const stCol = { update: COL.accent, current: COL.ok, "up-to-date": COL.ok, ok: COL.ok, error: COL.crit, unknown: COL.muted, local: "#64748b" };
  const keys = Object.keys(st);
  chart("ch-upd", {
    type: "doughnut", data: { labels: keys, datasets: [{ data: keys.map(k => st[k]), backgroundColor: keys.map((k, i) => stCol[k] || PALETTE[(i + 3) % PALETTE.length]), borderColor: "#151a21", borderWidth: 2 }] },
    options: { cutout: "62%", plugins: { legend: { position: "right" } } },
  });
  const lg = ((S.area.logs || {}).containers || []).filter(c => c.error_lines > 0).slice(0, 15);
  chart("ch-logerr", {
    type: "bar", data: { labels: lg.map(c => c.name), datasets: [{ label: "error lines", data: lg.map(c => c.error_lines), backgroundColor: lg.map(c => c.error_lines >= 50 ? COL.warn : COL.info), borderRadius: 4 }] },
    options: { indexAxis: "y", plugins: { legend: { display: false } }, scales: { y: { grid: { display: false } } } },
  });
  const issue = c => c.status === "error" || (c.health && !/healthy|none|^$/i.test(c.health)) || num(c.restart_count) > 0 || /unhealthy/i.test(c.health || "");
  const rows = cs.filter(c => S.cFilter === "all" || (S.cFilter === "update" ? c.status === "update" : issue(c)))
    .sort((a, b) => (b.status === "update") - (a.status === "update") || String(a.name).localeCompare(b.name));
  $("#t-cont tbody").innerHTML = rows.length ? rows.map(c => `<tr><td>${esc(c.name)}</td><td class="mono">${esc(c.image)}</td>
    <td>${c.status === "update" ? '<span class="sev warn">update</span>' : `<span class="muted">${esc(c.status || "")}</span>`}</td>
    <td>${esc(c.managed_by || "")}</td><td class="${/unhealthy/i.test(c.health || "") ? "bad" : ""}">${esc(c.health || "")}</td>
    <td class="r ${num(c.restart_count) > 0 ? "meh" : ""}">${esc(c.restart_count ?? "")}</td></tr>`).join("") : empty(6, S.cFilter === "all" ? "No container data (runs with the daily check)." : "None.");
  try {
    const ul = await api("/api/updates");
    $("#upd-logs").innerHTML = ul.length ? ul.slice(0, 6).map(u => `<div class="ul"><div><b>${esc(u.name)}</b> <span class="muted">${esc(fmtTs(u.mtime))}</span></div><pre>${esc(u.tail.split("\n").slice(-12).join("\n"))}</pre></div>`).join("")
      : `<div class="muted">No compose-update runs logged.</div>`;
  } catch { }
}

/* ---------- LOGS ---------- */
function logs() {
  const L = S.area.logs || {}, sys = L.syslog || {}, keys = Object.keys(sys).sort((a, b) => sys[b].count - sys[a].count);
  $("#sys-cards").innerHTML = keys.length ? keys.map(k => `<div class="sysc"><h4><span>${esc(k)}</span><span class="sev ${sys[k].count > 20 ? "warn" : "info"}">${sys[k].count}</span></h4>
    <pre>${esc((sys[k].samples || [sys[k].last]).slice(-5).join("\n"))}</pre></div>`).join("") : `<div class="muted">No syslog patterns matched. 👍</div>`;
  const cs = (L.containers || []).filter(c => c.error_lines > 0);
  $("#clog").innerHTML = cs.length ? `<div class="clog">` + cs.map(c => `<details><summary><span>${esc(c.name)}</span><span class="${c.error_lines >= 50 ? "sev warn" : "muted"}">${c.error_lines}</span></summary>
    <pre>${esc((c.top || []).map(t => `${String(t[1]).padStart(5)} × ${t[0]}`).join("\n"))}</pre></details>`).join("") + `</div>` : `<div class="muted">No container error lines in the window.</div>`;
}

/* ---------- PLUGINS / DUPES / HISTORY / REPORT ---------- */
function plugins() {
  const p = S.area.plugins || [];
  $("#t-plg tbody").innerHTML = p.length ? p.slice().sort((a, b) => (b.status === "update") - (a.status === "update") || String(a.plugin).localeCompare(b.plugin)).map(x =>
    `<tr><td>${esc(x.plugin)}</td><td class="mono">${esc(x.local)}</td><td class="mono">${esc(x.remote)}</td><td>${x.status === "update" ? '<span class="sev warn">update</span>' : `<span class="muted">${esc(x.status)}</span>`}</td></tr>`).join("") : empty(4);
}
function dupes() {
  const d = S.area.dupes;
  $("#dp-kpis").innerHTML = d ? [
    kpi("Duplicate groups", (d.groups ?? 0).toLocaleString(), "", d.groups ? "warn" : "ok"),
    kpi("Reclaimable", esc(typeof d.reclaimable === "number" ? human(d.reclaimable) : d.reclaimable ?? "—"), "", "acc"),
    kpi("Deferred groups", (d.deferred_groups_within_retention ?? 0).toLocaleString(), `newer than ${esc(d.retention_days ?? "?")} days`),
    kpi("Hardlinks ignored", (d.hardlinked_paths_ignored ?? 0).toLocaleString(), "already share storage"),
    kpi("Files considered", (d.files_considered ?? 0).toLocaleString()),
  ].join("") : kpi("Duplicates", "—", "runs with the weekly deep scan");
}
function history() {
  const H = S.hist;
  $("#h-strip").innerHTML = H.map(h => `<span class="${esc(h.level)}" title="${esc(fmtTs(h.ts))} · ${esc(h.level)}"></span>`).join("") || `<div class="muted">No history yet.</div>`;
  $("#t-hist tbody").innerHTML = H.length ? H.slice().reverse().map(h => `<tr><td>${esc(fmtTs(h.ts))}</td><td>${sevTag(h.level)}</td><td class="muted">${esc((h.ran || []).join(", "))}</td>
    <td class="r ${h.counts.crit ? "bad" : ""}">${h.counts.crit || 0}</td><td class="r">${h.counts.warn || 0}</td><td class="r">${h.counts.info || 0}</td>
    <td class="r">${h.new || 0}</td><td class="r">${h.duration_s ?? "—"} s</td></tr>`).join("") : empty(8, "No history yet.");
}
async function report() {
  try {
    const r = await fetch("/api/report.md", { cache: "no-store" }); const t = await r.text();
    marked.use({ gfm: true, renderer: { html: tok => esc(typeof tok === "string" ? tok : tok.text) } });
    $("#md").innerHTML = marked.parse(t);
  } catch (e) { $("#md").textContent = "Report unavailable."; }
}

/* ---------- SETTINGS ---------- */
function applyThresholds() {
  const v = Object.fromEntries(S.set.settings.map(r => [r.key, r.value]));
  Object.assign(TH, { hddW: v.hdd_temp_warn, hddC: v.hdd_temp_crit, ssdW: v.ssd_temp_warn, ssdC: v.ssd_temp_crit,
    poolW: v.pool_warn, poolC: v.pool_crit, arrW: v.array_warn });
}
const PRESETS = {
  sched_health: [["", "Off"], ["*/15 * * * *", "Every 15 min"], ["*/30 * * * *", "Every 30 min"], ["23 * * * *", "Hourly"],
    ["23 */2 * * *", "Every 2 h"], ["23 */6 * * *", "Every 6 h"]],
  sched_daily: [["", "Off"], ["5 6 * * *", "Daily 06:05"], ["5 2 * * *", "Daily 02:05"], ["5 6,18 * * *", "Twice daily"], ["5 6 * * 1", "Weekly (Mon)"]],
  sched_weekly: [["", "Off"], ["15 3 * * 0", "Sunday 03:15"], ["15 3 * * 6", "Saturday 03:15"], ["15 3 1 * *", "Monthly (1st)"], ["15 3 * * 0,3", "Twice weekly"]],
};
const DOW = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
function cronHuman(c) {
  if (!c) return "Off";
  const f = c.trim().split(/\s+/); if (f.length !== 5) return "Invalid: needs 5 fields";
  const [mi, h, dom, mon, dow] = f, pad = x => String(x).padStart(2, "0");
  let when;
  if (/^\*\/\d+$/.test(mi) && h === "*") when = `every ${mi.slice(2)} min`;
  else if (/^\d+$/.test(mi) && h === "*") when = `hourly at :${pad(mi)}`;
  else if (/^\d+$/.test(mi) && /^\*\/\d+$/.test(h)) when = `every ${h.slice(2)} h at :${pad(mi)}`;
  else if (/^\d+$/.test(mi) && /^[\d,]+$/.test(h)) when = "at " + h.split(",").map(x => `${pad(x)}:${pad(mi)}`).join(", ");
  else return `cron: ${c}`;
  if (dow !== "*") when += " on " + dow.split(",").map(d => DOW[+d % 7] || d).join(", ");
  if (dom !== "*") when += ` on day ${dom}`;
  if (mon !== "*") when += ` in month ${mon}`;
  return when.charAt(0).toUpperCase() + when.slice(1) + " (container time)";
}
function settings() {
  if (!S.set) { $("#set-form").innerHTML = `<div class="card muted">Settings unavailable.</div>`; return; }
  if (S.setDirty) return;   // don't clobber edits on auto-refresh
  const ro = S.set.readonly, groups = {};
  S.set.settings.forEach(r => (groups[r.group] = groups[r.group] || []).push(r));
  $("#set-form").innerHTML = Object.entries(groups).map(([g, rows]) => `<div class="card"><h3>${esc(g)}</h3><div class="sgrid">${rows.map(r => {
    const id = "s-" + r.key, val = r.value ?? "";
    let ctl;
    if (r.type === "cron") {
      const opts = PRESETS[r.key] || [], hit = opts.some(o => o[0] === val);
      ctl = `<div class="row2"><select data-preset="${r.key}" ${ro ? "disabled" : ""}>${opts.map(o => `<option value="${esc(o[0])}" ${o[0] === val ? "selected" : ""}>${esc(o[1])}</option>`).join("")}<option value="__c" ${hit ? "" : "selected"}>Custom…</option></select>
        <input id="${id}" data-key="${r.key}" value="${esc(val)}" placeholder="off" ${ro ? "disabled" : ""}></div><div class="h cronh" id="${id}-h">${esc(cronHuman(val))}</div>`;
    } else if (r.type === "choice") {
      ctl = `<select id="${id}" data-key="${r.key}" ${ro ? "disabled" : ""}>${(r.choices || []).map(c => `<option ${c === val ? "selected" : ""}>${esc(c)}</option>`).join("")}</select>`;
    } else if (r.type === "lines") {
      ctl = `<textarea id="${id}" data-key="${r.key}" spellcheck="false" ${ro ? "disabled" : ""}>${esc(val)}</textarea>`;
    } else {
      ctl = `<input id="${id}" data-key="${r.key}" ${r.type === "int" ? `type="number" min="${r.min}" max="${r.max}"` : ""} value="${esc(val)}" ${ro ? "disabled" : ""}>`;
    }
    const help = r.help ? `<div class="h">${esc(r.help)}</div>` : "";
    const def = r.type === "cron" ? cronHuman(r.default) : (r.default === "" ? "empty" : r.default);
    return `<div class="sf"><label for="${id}"><span>${esc(r.label)}<span class="src ${r.source}" title="${r.source === "env" ? "from container variable " + esc(r.env) : r.source === "saved" ? "saved here; overrides " + esc(r.env) : "default"}">${esc(r.source)}</span></span>
      ${r.source === "saved" && !ro ? `<button type="button" class="rst" data-reset="${r.key}" title="Back to ${esc(r.env)} / default (${esc(def)})">↺ reset</button>` : ""}</label>${ctl}${help}</div>`;
  }).join("")}</div></div>`).join("");
  $("#set-cron").textContent = S.set.crontab;
  $$("#tab-settings .runbar .btn, #set-save, #set-revert").forEach(b => (b.disabled = ro));
  if (ro) setMsg("Settings are read-only: SETTINGS_READONLY=true is set on the container.", "");
  dirty();
}
function setMsg(t, cls = "") { const m = $("#set-msg"); m.className = "banner " + cls + (t ? "" : " hidden"); m.textContent = t; }
function changes() {
  const cur = Object.fromEntries(S.set.settings.map(r => [r.key, r]));
  const ch = {};
  $$("#set-form [data-key]").forEach(el => {
    const r = cur[el.dataset.key]; let v = el.value;
    if (r.type === "lines") v = v.split("\n").map(x => x.trim()).filter(Boolean).join("\n");
    if (r.type === "cron") v = v.trim().split(/\s+/).filter(Boolean).join(" ");
    const changed = String(v) !== String(r.value ?? "");
    el.classList.toggle("changed", changed);
    if (changed) ch[r.key] = v;
  });
  return ch;
}
function dirty() {
  const n = Object.keys(changes()).length; S.setDirty = n > 0;
  $("#set-dirty").textContent = n ? `${n} unsaved change${n > 1 ? "s" : ""}` : "";
}
async function postJSON(p, body) {
  const r = await fetch(p, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (r.status === 401) { location.replace("/login"); throw new Error("login required"); }
  const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || r.status); return j;
}
async function saveSettings(ch) {
  try {
    const j = await postJSON("/api/settings", { changes: ch });
    S.set = { ...S.set, settings: j.settings, crontab: j.crontab }; S.setDirty = false; applyThresholds();
    settings(); setMsg("Saved. New thresholds apply from the next run; schedule changes within a minute.", "ok");
  } catch (e) { setMsg("Not saved: " + e.message, ""); }
}
$("#set-form").addEventListener("input", e => {
  if (e.target.dataset.preset) {
    const inp = $("#s-" + e.target.dataset.preset);
    if (e.target.value !== "__c") inp.value = e.target.value; else inp.focus();
  }
  const k = e.target.dataset.key || e.target.dataset.preset;
  if (k && k.startsWith("sched_")) $("#s-" + k + "-h").textContent = cronHuman($("#s-" + k).value);
  dirty();
});
$("#set-form").addEventListener("click", e => { const b = e.target.closest("[data-reset]"); if (b) saveSettings({ [b.dataset.reset]: null }); });
$("#set-save").onclick = () => { const ch = changes(); if (Object.keys(ch).length) saveSettings(ch); };
$("#set-revert").onclick = () => { S.setDirty = false; setMsg(""); settings(); };
async function runStatus() {
  try {
    const r = await api("/api/run");
    $("#run-status").textContent = r.running ? `Running ${r.cmd}… started ${fmtTs(r.started * 1000)}`
      : r.cmd ? `Last on-demand run: ${r.cmd}, ${r.rc === 0 ? "finished" : "exit " + r.rc} ${fmtTs(r.ended * 1000)}` : "";
    $$("[data-run]").forEach(b => (b.disabled = r.running || (S.set && S.set.readonly)));
    if (r.running) setTimeout(runStatus, 3000); else if (S.wasRunning) load();
    S.wasRunning = r.running;
  } catch (e) { }
}
document.addEventListener("click", async e => {
  const b = e.target.closest("[data-run]"); if (!b) return;
  try { await postJSON("/api/run", { cmd: b.dataset.run }); runStatus(); } catch (err) { setMsg("Couldn't start: " + err.message); }
});
runStatus();

/* ---------- account ---------- */
(async () => {
  try {
    const a = await (await fetch("/api/auth", { cache: "no-store" })).json();
    if (a.mode !== "off") {
      const b = document.createElement("button"); b.className = "logout"; b.textContent = "Sign out";
      b.onclick = async () => { await postJSON("/api/logout", {}).catch(() => {}); location.replace("/login"); };
      $(".side-foot").appendChild(b);
    }
    const card = $("#pw-card");
    if (!card) return;
    if (a.mode === "off") { card.querySelector(".pw-body").innerHTML = `<p class="muted">Login is off (AUTH=off). Only use that behind another login.</p>`; return; }
    if (a.env_managed) { card.querySelector(".pw-body").innerHTML = `<p class="muted">The password comes from the container's <code>UI_PASSWORD</code> variable. Change it in the Unraid template.</p>`; return; }
    $("#pw-save").onclick = async () => {
      const m = $("#pw-msg");
      if ($("#pw-new").value !== $("#pw-new2").value) { m.textContent = "New passwords don't match."; return; }
      try { await postJSON("/api/password", { current: $("#pw-cur").value, new: $("#pw-new").value });
        m.textContent = "Password changed. Other sessions are signed out."; ["#pw-cur", "#pw-new", "#pw-new2"].forEach(s => $(s).value = ""); }
      catch (e) { m.textContent = e.message; }
    };
  } catch (e) { }
})();

/* ---------- boot ---------- */
document.addEventListener("click", e => { const g = e.target.closest("[data-go]"); if (g) go(g.dataset.go); });
$("#refresh").onclick = load;
setInterval(() => { if ($("#auto").checked && !document.hidden) load(); }, 60000);
const start = location.hash.slice(1); if (TITLES[start]) go(start);
load();

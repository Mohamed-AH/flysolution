/* The dashboard page, rendered on the server from summary(). No JavaScript needed; refreshes itself every 5 minutes. */
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const num = n => (n === null || n === undefined ? "–" : Number(n).toLocaleString("en-US"));
const signed = n => (n === null || n === undefined ? "–" : n > 0 ? "+" + num(n) : num(n));

const STATUS = {
  up: { label: "Up", icon: "✓", cls: "good" }, slow: { label: "Slow", icon: "!", cls: "warning" },
  db: { label: "Database problem", icon: "!", cls: "serious" }, down: { label: "Down", icon: "✕", cls: "critical" },
  unknown: { label: "No data yet", icon: "?", cls: "none" }, none: { label: "No checks", icon: "", cls: "none" },
};
const ICON = { critical: "✕", serious: "!", warning: "!" };
const riyadh = t => new Date(t).toLocaleString("en-GB", { timeZone: "Asia/Riyadh", hour: "2-digit", minute: "2-digit", day: "numeric", month: "short" });

function strip(hourly) {
  return `<div class="strip" role="img" aria-label="Last 24 hours, one cell per hour">${hourly.map(h =>
    `<span class="cell ${STATUS[h.state].cls}" title="${esc(riyadh(h.h * 3600e3))} – ${esc(STATUS[h.state].label)}${h.ms ? `, avg ${h.ms} ms` : ""}"></span>`).join("")}</div>`;
}

function spark(points) {
  if (points.length < 2) return `<p class="muted small">Traffic appears after the first daily run.</p>`;
  const W = 280, H = 56, P = 4, max = Math.max(1, ...points.map(p => p.visits || 0)), step = (W - 2 * P) / (points.length - 1);
  const xy = points.map((p, i) => [P + i * step, H - P - ((p.visits || 0) / max) * (H - 2 * P)]);
  const line = xy.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join("");
  const hits = points.map((p, i) => `<rect x="${(xy[i][0] - step / 2).toFixed(1)}" y="0" width="${step.toFixed(1)}" height="${H}" fill="transparent"><title>${esc(p.date)}: ${num(p.visits)} visits, ${num(p.requests)} requests</title></rect>`).join("");
  const [lx, ly] = xy[xy.length - 1];
  return `<svg class="spark" viewBox="0 0 ${W} ${H}" role="img" aria-label="Daily visits, last ${points.length} days, peak ${num(max)}">
    <path d="${line}" fill="none" stroke="var(--series-1)" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>
    <circle cx="${lx}" cy="${ly}" r="4" fill="var(--series-1)" stroke="var(--surface)" stroke-width="2"/>${hits}</svg>`;
}

function card(s) {
  const st = STATUS[s.status] || STATUS.unknown;
  const trend = s.visitsPrev7 ? Math.round(((s.visits7 - s.visitsPrev7) / s.visitsPrev7) * 100) : null;
  return `<section class="card">
  <header><h2><a href="${esc(s.url)}" rel="noopener">${esc(s.name)}</a>${s.building ? ' <span class="tag">in progress</span>' : ""}</h2>
    <span class="pill ${st.cls}"><span aria-hidden="true">${st.icon}</span> ${st.label}</span></header>
  <div class="tiles">
    <div><b>${s.uptime24 ?? "–"}%</b><span>uptime 24 h</span></div>
    <div><b>${s.uptime7 ?? "–"}%</b><span>uptime 7 days</span></div>
    <div><b>${s.last ? num(s.last.ms) : "–"}<small> ms</small></b><span>last response</span></div>
    <div><b>${s.last?.db === "ok" ? "OK" : s.last?.db === "fail" ? "Failing" : "–"}</b><span>database</span></div>
  </div>
  <h3>Last 24 hours</h3>${strip(s.hourly)}
  <div class="tiles">
    <div><b>${num(s.lessons)}</b><span>lessons</span></div>
    <div><b>${signed(s.addedToday)}</b><span>new today</span></div>
    <div><b>${signed(s.addedWeek)}</b><span>new this week</span></div>
    <div><b>${s.lastChange ? esc(s.lastChange.slice(5)) : "–"}</b><span>last new content</span></div>
  </div>
  <h3>Visits, last 30 days <span class="muted">· ${num(s.visits7)} this week${trend === null ? "" : ` (${trend >= 0 ? "+" : ""}${trend}% vs last week)`}</span></h3>
  ${spark(s.visits)}
  ${s.issues.length ? `<ul class="issues">${s.issues.map(i => `<li class="${i.level}"><span aria-hidden="true">${ICON[i.level]}</span> ${i.url ? `<a href="${esc(i.url)}" rel="noopener">${esc(i.text)}</a>` : esc(i.text)}</li>`).join("")}</ul>` : `<p class="ok small">No open issues</p>`}
  ${s.runs.length ? `<details><summary>Sync jobs (${s.runs.length})</summary><ul class="runs">${s.runs.map(r => `<li><a href="${esc(r.url)}" rel="noopener">${esc(r.workflow)}</a>: ${esc(r.conclusion)} · ${esc((r.at || "").slice(0, 10))}</li>`).join("")}</ul></details>` : ""}
</section>`;
}

export function page(sum) {
  const live = sum.sites.filter(s => !s.building);
  const up = live.filter(s => s.status === "up").length, issues = sum.sites.reduce((n, s) => n + s.issues.length, 0);
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="300"><meta name="robots" content="noindex"><title>Sites dashboard</title>
<link rel="manifest" href="/manifest.webmanifest" crossorigin="use-credentials">
<link rel="icon" href="/favicon.ico" sizes="32x32"><link rel="icon" href="/icons/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<meta name="apple-mobile-web-app-capable" content="yes"><meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="Sites"><meta name="apple-mobile-web-app-status-bar-style" content="default">
<meta name="theme-color" content="#f5f5f4" media="(prefers-color-scheme: light)"><meta name="theme-color" content="#111111" media="(prefers-color-scheme: dark)">
<meta name="color-scheme" content="light dark"><style>
:root{--surface:#fff;--bg:#f5f5f4;--text:#191919;--muted:#666;--line:#e4e4e4;--series-1:#257de0;--good:#0aac23;--warning:#fbb315;--serious:#f18a59;--critical:#dc3c3d;--none:#d9d9d9}
@media (prefers-color-scheme:dark){:root{--surface:#191919;--bg:#111;--text:#efefef;--muted:#9c9c9c;--line:#2c2c2c;--series-1:#338ced;--none:#383838}}
*{box-sizing:border-box}body{margin:0;font:15px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--text)}
main{max-width:1240px;margin:auto;padding:20px}h1{font-size:22px;margin:0}h2{font-size:17px;margin:0}h3{font-size:13px;font-weight:600;margin:14px 0 6px}
a{color:inherit}.muted{color:var(--muted);font-weight:400}.small{font-size:13px}.top{display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:8px;margin-bottom:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:16px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:16px}
.card header{display:flex;justify-content:space-between;align-items:center;gap:8px}
.pill{font-size:13px;font-weight:600;padding:2px 10px;border-radius:99px;border:2px solid var(--none);white-space:nowrap}
.pill.good{border-color:var(--good)}.pill.warning{border-color:var(--warning)}.pill.serious{border-color:var(--serious)}.pill.critical{border-color:var(--critical)}
.tag{font-size:12px;font-weight:400;color:var(--muted);border:1px solid var(--line);border-radius:6px;padding:0 6px}
.tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-top:12px}.tiles div{display:flex;flex-direction:column}
.tiles b{font-size:18px}.tiles small{font-size:12px;font-weight:400}.tiles span{font-size:12px;color:var(--muted)}
.strip{display:grid;grid-template-columns:repeat(24,1fr);gap:2px}.cell{height:18px;border-radius:3px;background:var(--none)}
.cell.good{background:var(--good)}.cell.warning{background:var(--warning)}.cell.serious{background:var(--serious)}.cell.critical{background:var(--critical)}
.spark{width:100%;height:56px;display:block}.issues,.runs{margin:12px 0 0;padding:0;list-style:none;font-size:13px}.issues li{padding:3px 0}
.issues li span{display:inline-block;width:16px;text-align:center;border-radius:50%;font-weight:700}
.issues .critical span{color:var(--critical)}.issues .serious span{color:var(--serious)}.issues .warning span{color:var(--warning)}
.ok{color:var(--muted);margin:12px 0 0}details{margin-top:8px;font-size:13px}summary{cursor:pointer;color:var(--muted)}
.legend{display:flex;gap:12px;font-size:12px;color:var(--muted);flex-wrap:wrap}.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px;vertical-align:-1px}
</style></head><body><main>
<div class="top"><div><h1>Sites dashboard</h1><div class="muted small">${up} of ${live.length} live sites up · ${issues} open issue${issues === 1 ? "" : "s"} · updated ${esc(riyadh(Date.parse(sum.generated)))} (Riyadh)</div></div>
<div class="legend" aria-label="Legend for the 24-hour strip"><span><i style="background:var(--good)"></i>Up</span><span><i style="background:var(--warning)"></i>Slow</span><span><i style="background:var(--serious)"></i>Database problem</span><span><i style="background:var(--critical)"></i>Down</span><span><i style="background:var(--none)"></i>No data</span></div></div>
<div class="grid">${sum.sites.map(card).join("")}</div>
<p class="muted small">Uptime every 5 minutes. Lessons at 06:00, 12:00, 18:00 and 00:00 Riyadh; traffic once a day. JSON: <a href="/api/summary">/api/summary</a></p>
</main></body></html>`;
}

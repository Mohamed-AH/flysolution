/* Public lesson counts, for the students' launcher app (دروس المشايخ) to show a small glow on a sheikh whose site has new lessons.
   A separate Worker from the dashboard (wrangler.public.jsonc), because Access on the dashboard Worker covers every address it has.
   It reads one table, `content`, and returns only what each site already shows to everyone: how many lessons it lists and the day
   that number last went up. A day whose latest hourly count failed (lessons is null) is skipped, so the day before is used. No uptime, traffic, errors or anything else from the dashboard. Read only: it never writes. */
import { SITES } from "./sites.js";

const DAY = 864e5;
const isoDay = t => new Date(t).toISOString().slice(0, 10);
const TTL = 10 * 60e3;
let memo = null;
export const _reset = () => { memo = null; };
const DEFAULT_ORIGINS = ["https://doroos-almashayikh.pages.dev"];

export async function latest(env, now = Date.now()) {
  const { results } = await env.DB.prepare("SELECT site, date, lessons FROM content WHERE date >= ? AND lessons IS NOT NULL ORDER BY date")
    .bind(isoDay(now - 60 * DAY)).all();
  const sites = {};
  for (const s of SITES) {
    const rows = results.filter(r => r.site === s.id);
    if (!rows.length) continue;
    let lastNew = null;
    for (let i = rows.length - 1; i > 0; i--) if (rows[i].lessons > rows[i - 1].lessons) { lastNew = rows[i].date; break; }
    sites[s.id] = { lessons: rows[rows.length - 1].lessons, lastNew, checked: rows[rows.length - 1].date };
  }
  return { sites, time: new Date(now).toISOString() };
}

function cors(request, env) {
  const allowed = env.ALLOW_ORIGINS ? env.ALLOW_ORIGINS.split(",").map(s => s.trim()) : DEFAULT_ORIGINS;
  const origin = request.headers.get("origin");
  return origin && allowed.includes(origin) ? { "access-control-allow-origin": origin, "vary": "origin" } : { "vary": "origin" };
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url), c = cors(request, env);
    const base = { "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-robots-tag": "noindex", ...c };
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: { ...base, "access-control-allow-methods": "GET", "access-control-max-age": "86400" } });
    if (request.method !== "GET" && request.method !== "HEAD") return new Response("Method not allowed", { status: 405, headers: { ...base, allow: "GET, HEAD" } });
    if (url.pathname !== "/latest.json") return new Response("Not found", { status: 404, headers: base });

    // The dashboard counts lessons once an hour and keeps one row per site per (UTC) day, the latest count of that day.
    // So each running copy of the Worker keeps its answer for 10 minutes, and browsers do too: a new lesson shows within about 70 minutes.
    // (The Cache API would do the same, but it does nothing on workers.dev addresses.)
    if (!memo || Date.now() - memo.at > TTL) memo = { at: Date.now(), body: JSON.stringify(await latest(env)) };
    return new Response(request.method === "HEAD" ? null : memo.body,
      { headers: { ...base, "content-type": "application/json; charset=utf-8", "cache-control": "public, max-age=600" } });
  },
};

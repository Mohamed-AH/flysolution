/* Uptime: one request per site, every 5 minutes. Returns { status: "up" | "slow" | "down", ms, code, db, detail }. */
const SLOW_MS = 8000;

export async function checkSite(site, fetcher = fetch) {
  const t0 = Date.now();
  try {
    const r = await fetcher(site.health.url, {
      headers: { "user-agent": "sites-dashboard/1 (+uptime check)", "cache-control": "no-cache" },
      signal: AbortSignal.timeout(site.health.timeoutMs || 15000), redirect: "follow",
    });
    const ms = Date.now() - t0;
    let body = null, detail = `HTTP ${r.status}`;
    if (site.health.kind === "json") {
      try { body = await r.json(); } catch { body = null; }
      if (body) detail = summarise(body);
    } else {
      r.body && (await r.body.cancel());
    }
    const db = body ? site.db(body) : null;
    const healthy = r.status === 200 && (site.health.kind !== "json" || isOk(body));
    const status = !healthy ? "down" : ms > SLOW_MS ? "slow" : "up";
    return { status, ms, code: r.status, db, detail };
  } catch (e) {
    return { status: "down", ms: Date.now() - t0, code: 0, db: null, detail: `${e.name || "Error"}: ${e.message || e}`.slice(0, 160) };
  }
}

export const isOk = b => !!b && (b.ok === true || b.status === "ok" || b.status === "healthy");

/* The names of the failing parts, from either /health shape we use. */
export function summarise(b) {
  if (isOk(b)) return "ok";
  const bad = [];
  if (b.checks) for (const [k, v] of Object.entries(b.checks)) if (!v.ok) bad.push(k);
  for (const [k, v] of Object.entries(b)) if (v === "fail" && k !== "status") bad.push(k);
  if (b.database && b.database.database && b.database.database !== "healthy") bad.push("database");
  return bad.length ? "failing: " + bad.join(", ") : String(b.status || "not ok");
}

/* Sites dashboard: one Worker that collects (cron, every 5 minutes) and shows (fetch) the state of the sheikh sites.
   The page and the JSON are only served to requests that passed Cloudflare Access (see auth.js and docs/setup.md). */
import { identify } from "./auth.js";
import { SITES } from "./sites.js";
import { jobsAt, uptime, content, traffic, github, prune } from "./jobs.js";
import { summary, digestText } from "./summary.js";
import { page } from "./page.js";
import { sendMail } from "./mail.js";

async function run(job, env, now) {
  if (job === "uptime") return uptime(env, now);
  if (job.startsWith("content:")) return content(env, SITES[+job.split(":")[1]], now);
  if (job === "traffic") return traffic(env, now);
  if (job === "github") return github(env);
  if (job === "prune") return prune(env, now);
  if (job === "digest") return sendMail(env, "Weekly sites summary", digestText(await summary(env, now)));
}

// Files in public/ (see scripts/icons.mjs). Listed so that nothing else in that folder is served by accident.
const ASSETS = new Set(["/manifest.webmanifest", "/favicon.ico", "/apple-touch-icon.png",
  ...["icon-192", "icon-512", "maskable-192", "maskable-512", "favicon-32"].map(n => `/icons/${n}.png`), "/icons/icon.svg", "/icons/favicon.svg"]);

const HEADERS = { "cache-control": "no-store", "x-robots-tag": "noindex", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer" };

export default {
  async scheduled(event, env, ctx) {
    for (const job of jobsAt(event.scheduledTime)) {
      try {
        const r = await run(job, env, event.scheduledTime);
        if (job !== "uptime") await env.DB.prepare("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)").bind("job:" + job.split(":")[0], JSON.stringify({ at: new Date(event.scheduledTime).toISOString(), result: r })).run();
      } catch (e) { console.log(job, "failed:", e && e.stack || e); }
    }
  },

  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    // Worker-level Access (Workers & Pages → this Worker → Access) sets ctx.access on requests it authenticated.
    // Without it, fall back to checking the Access token ourselves (needs ACCESS_AUD). No Access at all = closed.
    try { if (!ctx?.access) await identify(request, env); }
    catch (e) { return new Response(e.status === 503 ? "Access is not set up yet: Workers & Pages → sites-dashboard → Access → Protect this Worker behind Access." : "Forbidden", { status: e.status || 403, headers: HEADERS }); }
    if (url.pathname === "/api/summary") return Response.json(await summary(env), { headers: HEADERS });
    if (url.pathname === "/run" && request.method === "POST") {   // manual run from the page owner, e.g. ?job=github
      const job = url.searchParams.get("job") || "uptime";
      if (!/^(uptime|traffic|github|prune|digest|content:[0-6])$/.test(job)) return new Response("unknown job", { status: 400, headers: HEADERS });
      return Response.json(await run(job, env, Date.now()), { headers: HEADERS });
    }
    if (ASSETS.has(url.pathname) && request.method === "GET" && env.ASSETS) {   // icons and manifest from public/, private to Access like the page
      const r = await env.ASSETS.fetch(request);
      return new Response(r.body, { status: r.status, headers: { ...HEADERS, "cache-control": "private, max-age=86400",
        "content-type": url.pathname.endsWith(".webmanifest") ? "application/manifest+json" : r.headers.get("content-type") || "application/octet-stream" } });
    }
    if (url.pathname !== "/") return new Response("Not found", { status: 404, headers: HEADERS });
    return new Response(page(await summary(env)), { headers: { ...HEADERS, "content-type": "text/html; charset=utf-8",
      "content-security-policy": "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; img-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" } });
  },
};

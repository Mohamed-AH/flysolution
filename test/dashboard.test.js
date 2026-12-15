import { test } from "node:test";
import assert from "node:assert/strict";
import { fakeD1 } from "./d1shim.js";
import { step, observed, jobsAt, uptime, content, github } from "../src/jobs.js";
import { summarise } from "../src/checks.js";
import { countLessons } from "../src/content.js";
import { SITES } from "../src/sites.js";
import { summary, digestText } from "../src/summary.js";
import { page } from "../src/page.js";

globalThis.__TestEmailMessage = class { constructor(from, to, raw) { Object.assign(this, { from, to, raw }); } };
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/* Fake internet: every health endpoint healthy unless listed in `down`. */
function fakeFetch({ down = [], dbFail = [] } = {}) {
  return async url => {
    url = String(url);
    const host = new URL(url).hostname;
    if (down.includes(host)) throw new Error("connect timeout");
    if (url.endsWith("/health")) {
      if (host === "rasmihassan.com") return json({ status: dbFail.includes(host) ? "degraded" : "healthy", database: { database: dbFail.includes(host) ? "unhealthy" : "healthy" } }, dbFail.includes(host) ? 503 : 200);
      if (host === "drwasiullah.com") return json({ status: "ok", checks: { home: { ok: true }, d1: { ok: !dbFail.includes(host) } } });
      return json({ ok: true, site: "ok", data: "ok" });
    }
    if (url.endsWith("library.json") || url.endsWith("catalogue.json")) return json({ lessons: new Array(100).fill({}) });
    if (url.includes("omaralharkan.com/data/catalog.json")) return json({ books: [{ count: 10 }, { count: 5 }] });
    if (url.includes("sheikhmaheralqahtani.com/data/catalog.json")) return new Response('{"cats":{"1":{"l":[[1,"a"],[2,"b"],[3,"c"]]}}}');
    if (url.endsWith("/api/stats")) return json({ lectures: 42 });
    if (url.includes("api.github.com")) return json({ workflow_runs: [
      { workflow_id: 1, name: "Daily sync", status: "completed", conclusion: "failure", updated_at: "2026-12-13T03:00:00Z", html_url: "https://github.com/x/1" },
      { workflow_id: 1, name: "Daily sync", status: "completed", conclusion: "success", updated_at: "2026-12-12T03:00:00Z", html_url: "https://github.com/x/0" },
      { workflow_id: 2, name: "Health", status: "completed", conclusion: "success", updated_at: "2026-12-13T02:00:00Z", html_url: "https://github.com/x/2" }] });
    return new Response("<html>ok</html>");
  };
}

test("state needs two observations in a row to change", () => {
  let s = step(null, "up", 0).row;
  let r = step(s, "down", 1); assert.equal(r.changed, false); s = r.row;
  r = step(s, "up", 2); assert.equal(r.changed, false); assert.equal(r.row.pending, null); s = r.row;
  r = step(s, "down", 3); s = r.row; r = step(s, "down", 4);
  assert.equal(r.changed, true); assert.equal(r.row.status, "down"); assert.equal(r.from, "up");
});

test("observed() ranks down over a database failure", () => {
  assert.equal(observed({ status: "down", db: "fail" }), "down");
  assert.equal(observed({ status: "up", db: "fail" }), "db");
  assert.equal(observed({ status: "slow", db: null }), "up");
});

test("jobsAt schedules content one site per slot, then traffic, github, prune, digest", () => {
  const at = (iso) => jobsAt(Date.parse(iso));
  assert.deepEqual(at("2026-12-14T02:00:00Z"), ["uptime", "content:0"]);
  assert.deepEqual(at("2026-12-14T02:40:00Z"), ["uptime"]);
  assert.deepEqual(at("2026-12-14T03:00:00Z"), ["uptime", "content:0"]);
  assert.deepEqual(at("2026-12-14T03:30:00Z"), ["uptime", "content:6"]);
  assert.deepEqual(at("2026-12-14T09:05:00Z"), ["uptime", "content:1"]);   // every hour
  assert.deepEqual(at("2026-12-14T15:00:00Z"), ["uptime", "content:0"]);
  assert.deepEqual(at("2026-12-14T21:30:00Z"), ["uptime", "content:6"]);
  assert.deepEqual(at("2026-12-14T09:35:00Z"), ["uptime"]);               // traffic and github stay once a day
  assert.deepEqual(at("2026-12-14T03:35:00Z"), ["uptime", "traffic"]);
  assert.deepEqual(at("2026-12-14T03:40:00Z"), ["uptime", "github"]);
  assert.deepEqual(at("2026-12-13T04:00:00Z"), ["uptime", "content:0", "digest"]);   // a Sunday
  assert.deepEqual(at("2026-12-14T04:00:00Z"), ["uptime", "content:0"]);             // a Monday
});

test("summarise names failing parts of both /health shapes", () => {
  assert.equal(summarise({ ok: false, site: "ok", audio_public: "fail" }), "failing: audio_public");
  assert.equal(summarise({ status: "fail", checks: { media: { ok: false }, home: { ok: true } } }), "failing: media");
  assert.equal(summarise({ status: "degraded", database: { database: "unhealthy" } }), "failing: database");
});

test("countLessons handles each content kind", async () => {
  const f = fakeFetch(), get = id => SITES.find(s => s.id === id);
  assert.equal(await countLessons(get("drwasiullah"), f), 200);
  assert.equal(await countLessons(get("omaralharkan"), f), 15);
  assert.equal(await countLessons(get("sheikhmaher"), f), 3);
  assert.equal(await countLessons(get("rasmihassan"), f), 42);
});

test("end to end: uptime alerts once after two failures, then the page renders", async () => {
  const mails = [];
  const env = { DB: fakeD1(), MAIL: { send: async m => mails.push(m) }, MAIL_FROM: "a@example.com", MAIL_TO: "b@example.com" };
  const t0 = Date.parse("2026-12-13T08:00:00Z");
  await uptime(env, t0, fakeFetch());
  await uptime(env, t0 + 3e5, fakeFetch({ down: ["yaljabri.com"], dbFail: ["drwasiullah.com"] }));
  assert.equal(mails.length, 0);
  await uptime(env, t0 + 6e5, fakeFetch({ down: ["yaljabri.com", "mohaymid.com"], dbFail: ["drwasiullah.com"] }));
  await uptime(env, t0 + 9e5, fakeFetch({ down: ["yaljabri.com", "mohaymid.com"], dbFail: ["drwasiullah.com"] }));
  assert.equal(mails.length, 2, "yaljabri down + drwasiullah db; mohaymid is muted while in progress");
  for (const s of SITES) await content(env, s, t0, fakeFetch());
  await github(env, fakeFetch());
  assert.equal(mails.length, 3, "one email listing the newly failed sync jobs");
  const sum = await summary(env, t0 + 9e5);
  const yal = sum.sites.find(s => s.id === "yaljabri");
  assert.equal(yal.status, "down");
  assert.ok(yal.issues.some(i => i.level === "critical"));
  assert.ok(yal.issues.some(i => i.text.startsWith("Sync job failed")));
  assert.equal(sum.sites.find(s => s.id === "drwasiullah").status, "db");
  const html = page(sum);
  assert.match(html, /Sites dashboard/);
  assert.match(html, /mohaymid\.com.*in progress/s);
  assert.ok(digestText(sum).includes("yaljabri.com"));
});

test("the page is served only through Access", async () => {
  const worker = (await import("../src/index.js")).default;
  const env = { DB: fakeD1(), ACCESS_TEAM_DOMAIN: "x.cloudflareaccess.com" };
  const req = () => new Request("https://sites-dashboard.example.workers.dev/");
  assert.equal((await worker.fetch(req(), env, {})).status, 503, "no Access at all: closed");
  assert.equal((await worker.fetch(req(), { ...env, ACCESS_AUD: "aud" }, {})).status, 401, "no Access token: closed");
  const ok = await worker.fetch(req(), env, { access: { aud: "aud", getIdentity: async () => ({ email: "me@example.com" }) } });
  assert.equal(ok.status, 200); assert.match(await ok.text(), /Sites dashboard/);
});

test("icons and the manifest are served only through Access", async () => {
  const worker = (await import("../src/index.js")).default;
  const { readFileSync } = await import("node:fs");
  const served = [];
  const ASSETS = { fetch: async r => { served.push(new URL(r.url).pathname); return new Response("png", { headers: { "content-type": "image/png" } }); } };
  const env = { DB: fakeD1(), ACCESS_TEAM_DOMAIN: "x.cloudflareaccess.com", ASSETS };
  const access = { access: { aud: "aud", getIdentity: async () => ({ email: "me@example.com" }) } };
  const req = p => new Request("https://sites-dashboard.example.workers.dev" + p);
  assert.equal((await worker.fetch(req("/apple-touch-icon.png"), env, {})).status, 503, "no Access: closed");
  const icon = await worker.fetch(req("/apple-touch-icon.png"), env, access);
  assert.equal(icon.status, 200); assert.equal(icon.headers.get("content-type"), "image/png");
  assert.equal((await worker.fetch(req("/manifest.webmanifest"), env, access)).headers.get("content-type"), "application/manifest+json");
  assert.equal((await worker.fetch(req("/wrangler.jsonc"), env, access)).status, 404, "only the listed files");
  assert.deepEqual(served, ["/apple-touch-icon.png", "/manifest.webmanifest"]);
  const page = await worker.fetch(req("/"), env, access);
  assert.match(page.headers.get("content-security-policy"), /manifest-src 'self'/);

  // Every file the page and the manifest point to exists in public/.
  const pub = new URL("../public/", import.meta.url);
  const manifest = JSON.parse(readFileSync(new URL("manifest.webmanifest", pub)));
  assert.equal(manifest.display, "standalone");
  assert.ok(manifest.icons.some(i => i.purpose === "maskable" && i.sizes === "512x512"));
  const html = await page.text();
  for (const tag of ["apple-touch-icon", "apple-mobile-web-app-capable", "apple-mobile-web-app-title", "theme-color"]) assert.match(html, new RegExp(tag));
  const refs = [...manifest.icons.map(i => i.src), ...[...html.matchAll(/<link rel="(?:icon|apple-touch-icon|manifest)" href="([^"]+)"/g)].map(m => m[1])];
  for (const ref of refs) assert.ok(readFileSync(new URL("." + ref, pub)).length > 0, ref);
});

test("hourly lesson counts email a drop once, not every hour", async () => {
  const mails = [];
  const env = { DB: fakeD1(), MAIL: { send: async m => mails.push(m) }, MAIL_FROM: "a@example.com", MAIL_TO: "b@example.com" };
  const site = SITES.find(s => s.id === "rasmihassan"), day = Date.parse("2026-12-14T03:00:00Z");
  const stats = n => async () => json({ lectures: n });
  await content(env, site, day, stats(100));
  await content(env, site, day + 864e5, stats(100));            // next day, no change
  await content(env, site, day + 864e5 + 36e5, stats(50));      // drops: one email
  await content(env, site, day + 864e5 + 72e5, stats(50));      // still dropped an hour later: no new email
  assert.equal(mails.length, 1);
  const sum = await summary(env, day + 864e5 + 72e5);
  assert.equal(sum.sites.find(s => s.id === "rasmihassan").addedToday, -50);
});

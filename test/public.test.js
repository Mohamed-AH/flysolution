import { test } from "node:test";
import assert from "node:assert/strict";
import { fakeD1 } from "./d1shim.js";
import worker, { latest, _reset } from "../src/public.js";

const NOW = Date.parse("2026-12-15T09:00:00Z");
async function db() {
  const DB = fakeD1();
  const add = (site, date, lessons, error = null) => DB.prepare("INSERT INTO content (site, date, lessons, error) VALUES (?,?,?,?)").bind(site, date, lessons, error).run();
  await add("drwasiullah", "2026-12-12", 100); await add("drwasiullah", "2026-12-13", 103); await add("drwasiullah", "2026-12-14", 103); await add("drwasiullah", "2026-12-15", 103);
  await add("haddadi", "2026-12-14", 50); await add("haddadi", "2026-12-15", 49);      // went down: no new lessons
  await add("yaljabri", "2026-12-15", null, "timeout");                                   // failed count: left out
  await add("sheikhmaher", "2026-09-01", 10);                                             // older than 60 days: left out
  await add("unknown", "2026-12-15", 5);                                                  // not in SITES: left out
  // Rows in other tables must never show up.
  await DB.prepare("INSERT INTO checks (site, at, status) VALUES ('drwasiullah', 1, 'down')").run();
  return DB;
}

test("latest gives each site's count and the day it last went up, and nothing else", async () => {
  const r = await latest({ DB: await db() }, NOW);
  assert.deepEqual(r.sites, {
    drwasiullah: { lessons: 103, lastNew: "2026-12-13", checked: "2026-12-15" },
    haddadi: { lessons: 49, lastNew: null, checked: "2026-12-15" },
  });
  assert.equal(r.time, "2026-12-15T09:00:00.000Z");
});

test("hourly counts: a failed latest count today falls back to the last good day", async () => {
  const DB = await db();
  // Hourly runs replace the day's row. Today's last run for drwasiullah failed after an earlier good count.
  await DB.prepare("INSERT OR REPLACE INTO content (site, date, lessons, error) VALUES (?,?,?,?)").bind("drwasiullah", "2026-12-15", null, "timeout").run();
  // A later run today found one more lesson for haddadi.
  await DB.prepare("INSERT OR REPLACE INTO content (site, date, lessons, error) VALUES (?,?,?,?)").bind("haddadi", "2026-12-15", 51, null).run();
  const r = await latest({ DB }, NOW);
  assert.deepEqual(r.sites.drwasiullah, { lessons: 103, lastNew: "2026-12-13", checked: "2026-12-14" });
  assert.deepEqual(r.sites.haddadi, { lessons: 51, lastNew: "2026-12-15", checked: "2026-12-15" });
});

test("public worker serves only GET /latest.json, with CORS for the launcher only", async () => {
  _reset();
  const env = { DB: await db() }, ctx = { waitUntil() {} };
  const get = (path, init = {}) => worker.fetch(new Request("https://sheikhs-latest.example.workers.dev" + path, init), env, ctx);

  let res = await get("/latest.json", { headers: { origin: "https://doroos-almashayikh.pages.dev" } });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("access-control-allow-origin"), "https://doroos-almashayikh.pages.dev");
  assert.match(res.headers.get("cache-control"), /max-age=600/);
  const body = await res.json();
  assert.deepEqual(Object.keys(body.sites).sort(), ["drwasiullah", "haddadi"]);
  assert.ok(!JSON.stringify(body).includes("down"));

  res = await get("/latest.json", { headers: { origin: "https://evil.example" } });
  assert.equal(res.headers.get("access-control-allow-origin"), null);

  assert.equal((await get("/")).status, 404);
  assert.equal((await get("/api/summary")).status, 404);
  assert.equal((await get("/latest.json", { method: "POST" })).status, 405);
  assert.equal((await get("/latest.json", { method: "OPTIONS", headers: { origin: "https://doroos-almashayikh.pages.dev" } })).status, 204);
});

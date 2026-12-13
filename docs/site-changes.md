# Instructions for each site's project

Paste each block into the Claude session (or project) that works on that repo. Each one is self-contained.
Only 3 repos need a change. The other 4 need nothing.

| Site | Repo | Change needed? |
|---|---|---|
| drwasiullah.com | drwasiullah | **Yes**, block 1 |
| h-haddadi.com | hadadi | **Yes**, block 2 |
| rasmihassan.com | wurud | **Yes**, block 3 (small, optional but recommended) |
| yaljabri.com | yahyaaljabri | No. `/health` is already good |
| mohaymid.com | ibrahim_elmohaymid | No. `/health` is already good |
| sheikhmaheralqahtani.com | sheikhmaher | No. The dashboard checks it from outside |
| omaralharkan.com | omaralharkan | No. The dashboard checks it from outside |

---

## Block 1: drwasiullah

```
Context: I'm building a separate dashboard that polls each of my sites' /health endpoints every 5 minutes. This site's /health (worker/index.js, runChecks) already checks home, sitemap, data and media, but not the D1 database (binding DB), which the admin portal and /api/event depend on.

Task:
1. In worker/index.js, add a fifth check "d1" to runChecks: run `SELECT 1 AS ok` on env.DB inside the existing guard(), and report { ok: true, detail: "<ms> ms" } or the error. Keep the 8 s timeout and the 30 s memo as they are.
2. Add it to `checks` so a D1 failure makes /health return 503 with "status":"fail".
3. Also add a top-level "lessons" object to the JSON body with the counts runChecks already computes: { audio: <library.json lessons>, video: <catalogue.json lessons> }. The dashboard uses this to show "new lessons today/this week". If the data check fails, omit it.
4. Do not change any other route. Update docs/health-check.md and any test that asserts the shape of the /health body.
5. Open a PR; don't deploy until I review.
```

## Block 2: hadadi (h-haddadi.com)

```
Context: I'm building a separate dashboard that polls each of my sites' /health endpoints every 5 minutes. This site's health() in worker/index.js checks site, data, audio_bucket and audio_public, but not the D1 database (binding DB) used by the admin portal.

Task:
1. In health(), add r.d1 = await check(async () => (await env.DB.prepare("SELECT 1 AS ok").first())?.ok === 1).
2. Add "d1" to the list of keys that must be "ok" for a 200.
3. Add a "lessons" number to the JSON body: the count of lessons in /data/library.json (you already fetch it for the data check; parse it once and reuse it). Omit it if the fetch fails.
4. Update tests/worker_check.mjs for the new fields. Don't change any other route.
5. Open a PR; don't deploy until I review.
```

## Block 3: wurud (rasmihassan.com)

```
Context: I'm building a separate dashboard that polls /health every 5 minutes and, once a day, wants to know how much content the site has. /health in server.js already returns 503 when MongoDB is down; keep it exactly as it is.

Task:
1. Add GET /api/stats, registered next to /health (before dbHealthMiddleware), returning JSON:
   { lectures: <count of Lecture with published: true>, latestLectureAt: <createdAt of the newest published Lecture>, time: <now ISO> }
   Use the existing { published: 1, createdAt: -1 } index. Cache the result in memory for 10 minutes so it costs at most one query pair per 10 min.
2. If MongoDB is not connected, return 503 { error: "database unavailable" } instead of throwing.
3. Set Cache-Control: no-store and X-Robots-Tag: noindex. No personal or admin data in the response.
4. Add a small test next to the existing route tests. Open a PR; don't deploy until I review.
```

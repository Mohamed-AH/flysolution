# Sheikh sites: inventory for the dashboard

Step 1 of the dashboard plan. Read from each site's GitHub repo on 13 Dec 2026.

## Summary

| # | Site | Repo | Hosting | Data / database | Health endpoint today | How we detect new content |
|---|---|---|---|---|---|---|
| 1 | drwasiullah.com | Mohamed-AH/drwasiullah | Cloudflare Worker + static assets; admin portal on admin.drwasiullah.com (Worker + D1 + Access); media on R2 | D1 `drwasiullah` (admin only, public site is static JSON) | **Yes.** `/health` checks home, sitemap (>=2000 URLs), library/catalogue JSON, and one R2 audio file with CORS. Does **not** check D1. | Lesson count in `catalogue.json`; commits by the daily `youtube-sync` and `publish` Actions |
| 2 | rasmihassan.com | Mohamed-AH/wurud | Render (free plan, Frankfurt) behind Cloudflare cache; audio on OCI Object Storage | MongoDB Atlas | **Yes.** `/health` returns 503 if the Mongo connection is down. Render sleeps after ~15 min idle. | New lectures from the sitemap (`/sitemap.xml`), or a small `/api/stats` count endpoint (to add) |
| 3 | yaljabri.com | Mohamed-AH/yahyaaljabri | Cloudflare Worker + static assets; R2 `yahyaaljabri-media` | Static JSON (no DB) | **Yes.** `/health` checks site, lesson data, R2 bucket, public audio file | Lesson count in `/data/library.json`; commits by `telegram-sync` / `youtube-sync` |
| 4 | sheikhmaheralqahtani.com | Mohamed-AH/sheikhmaher | Static front end on Cloudflare Pages (+ GitHub Pages); nightly crawler Worker `sheikhmaher-nightly` | Static `data/catalog.json` crawled from maheralqahtani.org | **No.** Needs a check that the page loads and `catalog.json` parses with a sane count | Lesson count in `data/catalog.json`; nightly `site.yml` commit |
| 5 | h-haddadi.com | Mohamed-AH/hadadi | Cloudflare Worker + static assets; admin portal behind Access; R2 `hadadi-media` | D1 `hadadi` (admin) + static JSON | **Yes.** `/health` checks site, data, R2 bucket, public audio. Does **not** check D1. | Lesson count in `/data/library.json`; `sync.yml` runs twice daily |
| 6 | omaralharkan.com | Mohamed-AH/omaralharkan | Static on Cloudflare Pages | Static `data/catalog.json` from YouTube | **No.** Same as #4 | `feed.xml` (RSS of new lessons) and catalog count; daily `sync.yml` at 22:00 Riyadh |
| 7 | mohaymid.com (in progress) | Mohamed-AH/ibrahim_elmohaymid | Cloudflare Worker `almuhaymid`, currently on workers.dev preview | Static JSON (no DB) | **Yes** (same code as yaljabri) | Lesson count in `/data/library.json` |

## What this means for the plan

- **Health hooks are mostly done already.** 5 of 7 sites have a `/health` that returns 200/503 with JSON. The collector can call these directly.
- **Gaps to close (small changes):**
  - drwasiullah and h-haddadi: add a `d1` check (`SELECT 1`) to the existing `/health`, since the admin portals depend on D1.
  - sheikhmaher and omaralharkan: no Worker, so the collector checks them itself (home page 200 + `catalog.json` parses and the count did not drop). No code change on those sites.
  - rasmihassan: `/health` already checks Mongo. Optional: a tiny `/api/stats` (lecture count, latest lecture date) for content tracking.
- **"Issues" can come for free from GitHub Actions.** Every site's sync/publish job runs on GitHub. A failed run is a real issue (stale content). The collector can read the latest run status per workflow with a read-only GitHub token.
- **Content updates:** counting lessons in each site's public JSON once a day gives "added today / this week" with no changes to the sites.
- **Traffic:** Cloudflare's GraphQL Analytics API covers every site whose zone is on Cloudflare (all 7, including the Namecheap-registered ones if their DNS is proxied). Needs one read-only API token.

## Secrets the collector will need (you create these, I never see the values)

1. Cloudflare API token, read-only: *Account Analytics: Read*, *Zone Analytics: Read*, *D1: Edit* (for the dashboard's own database).
2. GitHub fine-grained token, read-only: *Actions: Read* and *Contents: Read* on the 7 repos.
3. Email: verify the alert address once in Cloudflare Email Routing.

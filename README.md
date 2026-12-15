# Sites dashboard

One page that shows the health, traffic, issues and new content of the sheikh sites:
drwasiullah.com, rasmihassan.com, yaljabri.com, sheikhmaheralqahtani.com, h-haddadi.com, omaralharkan.com and mohaymid.com.

Runs entirely on Cloudflare's free tier: a Worker on a cron schedule collects the data into D1, a page shows it behind
Cloudflare Access, and email alerts go out through Cloudflare Email Routing.

- [docs/setup.md](docs/setup.md): one-time setup (database, tokens, Access, email)
- [docs/inventory.md](docs/inventory.md): each site's hosting, data and existing health checks
- [docs/site-changes.md](docs/site-changes.md): the small changes three of the site repos need

No secrets live in this repository. Tokens are stored as Worker secrets in Cloudflare.

![Dashboard preview with sample data](docs/preview.png)

## Layout

| Path | What |
|---|---|
| `src/sites.js` | the list of sites; edit this to add or change one |
| `src/jobs.js` | what runs when (one cron, every 5 minutes) and the alert rules |
| `src/checks.js`, `content.js`, `traffic.js`, `github.js` | the collectors |
| `src/summary.js`, `src/page.js` | the dashboard page and the weekly email |
| `public/`, `scripts/icons.mjs` | app icons and web app manifest (home screen on iPhone and Android), and the script that draws them |
| `src/public.js`, `wrangler.public.jsonc` | a separate public Worker with only the lesson counts, for the students' launcher app (setup step 8) |
| `src/auth.js` | Cloudflare Access token check (from the hadadi admin portal) |
| `schema.sql` | D1 tables |
| `test/` | `npm test` (Node 22+, no install needed) |

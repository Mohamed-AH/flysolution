# Sites dashboard

One page that shows the health, traffic, issues and new content of the sheikh sites:
drwasiullah.com, rasmihassan.com, yaljabri.com, sheikhmaheralqahtani.com, h-haddadi.com, omaralharkan.com and mohaymid.com.

Runs entirely on Cloudflare's free tier: a Worker on a cron schedule collects the data into D1, a page shows it behind
Cloudflare Access, and email alerts go out through Cloudflare Email Routing.

- [docs/inventory.md](docs/inventory.md): each site's hosting, data and existing health checks
- [docs/site-changes.md](docs/site-changes.md): the small changes three of the site repos need

No secrets live in this repository. Tokens are stored as Worker secrets in Cloudflare.

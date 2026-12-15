# Setting up the dashboard (one time, about 20 minutes)

Everything stays on Cloudflare's free plan. You need the Cloudflare account that holds the sites, and Node.js on your computer
(or use the Cloudflare dashboard's "Import a repository" for steps 3 and 6).

## 1. Database

```bash
npm install
npx wrangler login
npx wrangler d1 create sites-dashboard      # already done: its id is in wrangler.jsonc
npm run db:init                             # creates the tables
```

## 2. Tokens (stored as Worker secrets, never in this repo)

1. **Cloudflare API token** (Cloudflare → My Profile → API Tokens → Create Token → Custom):
   permissions *Zone → Zone → Read* and *Zone → Analytics → Read*, zone resources *All zones*. Then:
   `npx wrangler secret put CF_API_TOKEN`
2. **GitHub token** (optional but recommended; the repos are public, this only raises GitHub's rate limit):
   github.com → Settings → Developer settings → Fine-grained tokens, *Public repositories (read-only)*, no extra permissions. Then:
   `npx wrangler secret put GH_TOKEN`

## 3. Deploy

```bash
npm run deploy
```

It prints the address, `https://sites-dashboard.<your-subdomain>.workers.dev`. The page answers "Forbidden" until step 4 is done; that is expected.

## 4. Lock the page to you (Cloudflare Access, free)

1. Cloudflare → **Workers & Pages** → **sites-dashboard** → **Access** tab → **Protect this Worker behind Access**.
2. Choose **All traffic** (not "Previews only").
3. **Authentication policy:** choose **specific email addresses** and enter only your own email.
   (If that option isn't shown, pick "Cloudflare account" for now and tighten it later in Zero Trust → Access → Applications → this Worker → Policies.)
4. **Apply Access**.

That's all. Access covers every address of the Worker (workers.dev and any custom domain), and passes the signed-in identity to the
Worker as `ctx.access`. The Worker refuses any request that didn't come through Access, so the page stays closed even if Access is
switched off by mistake. `ACCESS_AUD` is not needed with this setup.

Then `npx wrangler secret put DASHBOARD_URL` → the workers.dev address (it goes at the bottom of each email).

## 5. Email alerts

Email goes out through Cloudflare Email Routing, which is already on for h-haddadi.com (the contact form uses it).

1. Cloudflare → h-haddadi.com → Email → Email Routing → Destination addresses: add the address that should get alerts and click the link
   in the verification email Cloudflare sends (skip if it is already listed).
2. `npx wrangler secret put MAIL_TO` → that address
3. `npx wrangler secret put MAIL_FROM` → for example `dashboard@h-haddadi.com` (any address on a domain with Email Routing on)

What emails you get:
- a site **down** for 10 minutes (two checks in a row), its **database** check failing, and again when it **recovers**
- a site's **sync job** (GitHub Actions) that just started failing
- a site's **lesson count dropping** by more than 10% (a broken catalogue was published)
- a **weekly summary** every Sunday at 07:00 Riyadh time

mohaymid.com is marked *in progress* in `src/sites.js`: it shows on the page but never emails. Set `alerts: true` and remove
`building: true` there when it launches.

## 6. Check it works

- Open the dashboard: the uptime strip fills within 5 minutes.
- Lessons are counted every hour; traffic after the daily run (06:35 Riyadh). To run one now without waiting, from a browser that is
  signed in through Access: `fetch("/run?job=github", {method: "POST"})` in the browser console on the dashboard (jobs: `uptime`, `traffic`, `github`,
  `content:0` … `content:6`, `digest`).
- Logs: Cloudflare → Workers & Pages → sites-dashboard → Logs.

## 7. Put it on your phone (optional)

The page is a small web app, so it can sit on the home screen with its own icon and open full screen, without Safari's bars.

- **iPhone / iPad:** open the dashboard in Safari → Share → **Add to Home Screen**. It is named "Sites"; rename it there if you like.
- **Android:** open it in Chrome → ⋮ → **Add to home screen** (or **Install app**).

The home-screen app keeps its own sign-in, separate from Safari, so Cloudflare Access asks you to sign in once more the first
time you open it. To be asked less often, raise the session length: Cloudflare Zero Trust → Access → Applications →
sites-dashboard → **Session duration** (for example 1 month).

If the home-screen icon shows a picture of the page instead of the dashboard icon, the icon could not be loaded: open
`/apple-touch-icon.png` on the dashboard's address in Safari, make sure it shows the icon, then add the page again.

The icons live in `public/` and are drawn by `scripts/icons.mjs` (see the top of that file to change them).
![The icons on an iPhone home screen, Android masks and a browser tab](icons-preview.png)

## Free-plan budget

| Resource | Free limit | Used |
|---|---|---|
| Worker requests | 100,000 / day | ~290 cron runs + your page views |
| Cron triggers | 5 per Worker | 1 |
| D1 rows written | 100,000 / day | ~4,100 |
| D1 storage | 5 GB | under 10 MB (checks kept 35 days) |
| CPU per run | 10 ms | lessons counted one site per run; the 4 MB sheikhmaher catalogue is counted without parsing it |

## 8. Public lesson counts for the students' app (optional)

The students' launcher app (doroos-almashayikh.pages.dev) shows a small glow on a sheikh when his site has new lessons since the
student last opened the app. It can't read this dashboard, because Access covers every address of this Worker, and it shouldn't.
So a second, separate Worker, `sheikhs-latest`, serves one public file, `/latest.json`, with only each site's lesson count and the
day that count last went up. Those numbers are already public on each site. It reads the same database and never writes to it.

```bash
npm run deploy:public
```

It prints the address, for example `https://sheikhs-latest.<your-subdomain>.workers.dev`. Open `<that address>/latest.json` to check it,
and put that address in the launcher's `config.js` (`latestUrl`). Leave Access **off** for this Worker. Only the page addresses listed in
`ALLOW_ORIGINS` in `wrangler.public.jsonc` can read it from a browser.

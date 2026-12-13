/* Daily lesson counts. One site per run (see index.js) so each run stays far below the free plan's CPU limit. */
const UA = { "user-agent": "sites-dashboard/1 (+daily content count)" };
const get = (url, fetcher) => fetcher(url, { headers: UA, signal: AbortSignal.timeout(20000) });

export async function countLessons(site, fetcher = fetch) {
  const c = site.content;
  if (c.kind === "json-sum") {
    let n = 0;
    for (const url of c.urls) {
      const r = await get(url, fetcher);
      if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
      n += ((await r.json()).lessons || []).length;
    }
    return n;
  }
  if (c.kind === "books-count") {
    const r = await get(c.url, fetcher);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return ((await r.json()).books || []).reduce((s, b) => s + (b.count || 0), 0);
  }
  if (c.kind === "regex") {
    const r = await get(c.url, fetcher);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return ((await r.text()).match(new RegExp(c.pattern, "g")) || []).length;
  }
  if (c.kind === "stats-or-sitemap") {
    const s = await get(c.stats, fetcher).catch(() => null);
    if (s && s.ok) { const j = await s.json().catch(() => null); if (j && Number.isFinite(j.lectures)) return j.lectures; }
    const r = await get(c.sitemap, fetcher);
    if (!r.ok) throw new Error(`sitemap HTTP ${r.status}`);
    return ((await r.text()).match(/<loc>/g) || []).length;
  }
  throw new Error("unknown content kind " + c.kind);
}

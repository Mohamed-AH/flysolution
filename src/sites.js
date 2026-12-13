/* The sites the dashboard watches. Edit this list to add or change a site; nothing else needs to change.
   health:  the address checked every 5 minutes. kind "json" = a /health endpoint (200 + ok/status field), "page" = any page that must answer 200.
   db:      reads the database state from the /health body ("ok" | "fail" | null when the site has no database check).
   content: how the daily job counts lessons (see content.js).
   repo:    GitHub repo whose Actions runs are shown as issues (sync jobs that failed).
   zone:    the Cloudflare zone for traffic numbers.
   alerts:  false while a site is still being built, so it shows on the dashboard but never emails. */
const d1 = b => (b?.checks?.d1 ? (b.checks.d1.ok ? "ok" : "fail") : b?.d1 ? (b.d1 === "ok" ? "ok" : "fail") : null);

export const SITES = [
  { id: "drwasiullah", name: "drwasiullah.com", url: "https://drwasiullah.com/",
    health: { url: "https://drwasiullah.com/health", kind: "json" }, db: d1,
    content: { kind: "json-sum", urls: ["https://drwasiullah.com/data/library.json", "https://drwasiullah.com/catalogue.json"] },
    repo: "Mohamed-AH/drwasiullah", zone: "drwasiullah.com", alerts: true },
  { id: "rasmihassan", name: "rasmihassan.com", url: "https://rasmihassan.com/",
    health: { url: "https://rasmihassan.com/health", kind: "json", timeoutMs: 45000 },   // Render free tier can take ~30 s to wake up
    db: b => (b?.database ? (b.database.database === "healthy" ? "ok" : "fail") : null),
    content: { kind: "stats-or-sitemap", stats: "https://rasmihassan.com/api/stats", sitemap: "https://rasmihassan.com/sitemap.xml" },
    repo: "Mohamed-AH/wurud", zone: "rasmihassan.com", alerts: true },
  { id: "yaljabri", name: "yaljabri.com", url: "https://yaljabri.com/",
    health: { url: "https://yaljabri.com/health", kind: "json" }, db: () => null,
    content: { kind: "json-sum", urls: ["https://yaljabri.com/data/library.json"] },
    repo: "Mohamed-AH/yahyaaljabri", zone: "yaljabri.com", alerts: true },
  { id: "sheikhmaher", name: "sheikhmaheralqahtani.com", url: "https://sheikhmaheralqahtani.com/",
    health: { url: "https://sheikhmaheralqahtani.com/", kind: "page" }, db: () => null,
    content: { kind: "regex", url: "https://sheikhmaheralqahtani.com/data/catalog.json", pattern: '\\[\\d+,"' },   // 4 MB: counted without parsing, to stay inside the free CPU limit
    repo: "Mohamed-AH/sheikhmaher", zone: "sheikhmaheralqahtani.com", alerts: true },
  { id: "haddadi", name: "h-haddadi.com", url: "https://h-haddadi.com/",
    health: { url: "https://h-haddadi.com/health", kind: "json" }, db: d1,
    content: { kind: "json-sum", urls: ["https://h-haddadi.com/data/library.json"] },
    repo: "Mohamed-AH/hadadi", zone: "h-haddadi.com", alerts: true },
  { id: "omaralharkan", name: "omaralharkan.com", url: "https://omaralharkan.com/",
    health: { url: "https://omaralharkan.com/", kind: "page" }, db: () => null,
    content: { kind: "books-count", url: "https://omaralharkan.com/data/catalog.json" },
    repo: "Mohamed-AH/omaralharkan", zone: "omaralharkan.com", alerts: true },
  { id: "mohaymid", name: "mohaymid.com", url: "https://mohaymid.com/",
    health: { url: "https://mohaymid.com/health", kind: "json" }, db: () => null,
    content: { kind: "json-sum", urls: ["https://mohaymid.com/data/library.json"] },
    repo: "Mohamed-AH/ibrahim_elmohaymid", zone: "mohaymid.com", alerts: false, building: true },
];

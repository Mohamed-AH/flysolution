import { SITES } from "./sites.js";

const DAY = 864e5;
const isoDay = t => new Date(t).toISOString().slice(0, 10);
const dayMonth = t => (t ? new Date(t).toLocaleDateString("en-GB", { timeZone: "Asia/Riyadh", day: "numeric", month: "short", year: "numeric" }) : "date unknown");

/* Everything the page and the weekly email show, from D1. A few small aggregate queries; well inside D1's free read limits. */
export async function summary(env, now = Date.now()) {
  const q = (sql, ...a) => env.DB.prepare(sql).bind(...a).all().then(r => r.results);
  const [state, latest, up24, up7, hours, content, traffic, runs] = await Promise.all([
    q("SELECT * FROM state"),
    q("SELECT c.* FROM checks c JOIN (SELECT site, MAX(at) at FROM checks GROUP BY site) l ON c.site = l.site AND c.at = l.at"),
    q("SELECT site, COUNT(*) n, SUM(status != 'down') ok FROM checks WHERE at > ? GROUP BY site", now - DAY),
    q("SELECT site, COUNT(*) n, SUM(status != 'down') ok FROM checks WHERE at > ? GROUP BY site", now - 7 * DAY),
    q(`SELECT site, at / 3600000 h, MAX(status = 'down') down, MAX(db = 'fail') dbfail, MAX(status = 'slow') slow, ROUND(AVG(ms)) ms
       FROM checks WHERE at > ? GROUP BY site, h`, now - DAY),
    q("SELECT * FROM content WHERE date >= ? ORDER BY date", isoDay(now - 40 * DAY)),
    q("SELECT * FROM traffic WHERE date >= ? ORDER BY date", isoDay(now - 31 * DAY)),
    q("SELECT * FROM runs ORDER BY site, workflow"),
  ]);
  const by = (rows, id) => rows.filter(r => r.site === id);
  const one = (rows, id) => rows.find(r => r.site === id);
  const pct = r => (r && r.n ? Math.round((1000 * r.ok) / r.n) / 10 : null);
  const thisHour = Math.floor(now / 3600e3);

  const sites = SITES.map(s => {
    const st = one(state, s.id), last = one(latest, s.id);
    const hourly = Array.from({ length: 24 }, (_, i) => {
      const h = thisHour - 23 + i, r = by(hours, s.id).find(x => x.h === h);
      return { h, state: !r ? "none" : r.down ? "down" : r.dbfail ? "db" : r.slow ? "slow" : "up", ms: r ? r.ms : null };
    });
    const cs = by(content, s.id).filter(r => r.lessons !== null);
    const lessonsAt = days => { const d = isoDay(now - days * DAY); const r = [...cs].reverse().find(x => x.date <= d); return r ? r.lessons : null; };
    const cur = cs.length ? cs[cs.length - 1].lessons : null;
    let lastChange = null;
    for (let i = cs.length - 1; i > 0; i--) if (cs[i].lessons !== cs[i - 1].lessons) { lastChange = cs[i].date; break; }
    const contentErr = by(content, s.id).slice(-1)[0]?.error || null;
    const tr = by(traffic, s.id);
    const sum = (from, to) => tr.filter(r => r.date >= isoDay(now - from * DAY) && r.date < isoDay(now - to * DAY)).reduce((a, r) => a + (r.visits || 0), 0);
    const failed = by(runs, s.id).filter(r => r.conclusion === "failure");

    const issues = [];
    if (st && st.status === "down") issues.push({ level: "critical", text: `Site down since ${new Date(st.since).toLocaleString("en-GB", { timeZone: "Asia/Riyadh", dateStyle: "medium", timeStyle: "short" })} (Riyadh)` });
    if (st && st.status === "db") issues.push({ level: "serious", text: "Database check failing" });
    if (last && last.status === "slow") issues.push({ level: "warning", text: `Slow response (${Math.round(last.ms / 100) / 10} s)` });
    if (last && last.status !== "down" && last.detail && last.detail.startsWith("failing:")) issues.push({ level: "serious", text: `Health: ${last.detail}` });
    for (const r of failed) issues.push({ level: "serious", text: `Sync job failed: ${r.workflow} (last run ${dayMonth(r.at)})`, url: r.url });
    if (contentErr) issues.push({ level: "warning", text: `Content count failed: ${contentErr}` });

    return {
      id: s.id, name: s.name, url: s.url, building: !!s.building,
      status: st ? st.status : "unknown", since: st ? st.since : null,
      last: last ? { at: last.at, status: last.status, ms: last.ms, db: last.db, detail: last.detail } : null,
      uptime24: pct(one(up24, s.id)), uptime7: pct(one(up7, s.id)), hourly,
      lessons: cur, addedToday: cur !== null && lessonsAt(1) !== null ? cur - lessonsAt(1) : null,
      addedWeek: cur !== null && lessonsAt(7) !== null ? cur - lessonsAt(7) : null, lastChange,
      visits: tr.map(r => ({ date: r.date, visits: r.visits, requests: r.requests })),
      visits7: sum(7, 0), visitsPrev7: sum(14, 7), runs: by(runs, s.id), issues,
    };
  });
  return { generated: new Date(now).toISOString(), sites };
}

export function digestText(sum) {
  const lines = [`Weekly summary, ${sum.generated.slice(0, 10)}`, ""];
  for (const s of sum.sites) {
    lines.push(`${s.name}${s.building ? " (in progress)" : ""}`);
    lines.push(`  Uptime 7 days: ${s.uptime7 ?? "n/a"}%   Visits this week: ${s.visits7} (previous week ${s.visitsPrev7})`);
    lines.push(`  Lessons: ${s.lessons ?? "n/a"}, added this week: ${s.addedWeek ?? "n/a"}${s.lastChange ? `, last new content ${s.lastChange}` : ""}`);
    for (const i of s.issues) lines.push(`  ! ${i.text}`);
    lines.push("");
  }
  return lines.join("\n");
}

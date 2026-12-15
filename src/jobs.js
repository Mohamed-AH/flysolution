import { SITES } from "./sites.js";
import { checkSite } from "./checks.js";
import { countLessons } from "./content.js";
import { zoneId, dailyTraffic } from "./traffic.js";
import { latestRuns } from "./github.js";
import { sendMail } from "./mail.js";

const CONFIRM = 2;   // a state must be seen twice in a row (10 minutes) before it counts: one slow wake-up or blip never emails

/* "down" when the site fails, "db" when it answers but its database check fails, else "up" ("slow" is shown, not alerted). */
export const observed = c => (c.status === "down" ? "down" : c.db === "fail" ? "db" : "up");

/* Pure: previous state row + this observation -> new row, and whether the change is confirmed. */
export function step(prev, obs, now) {
  if (!prev) return { row: { status: obs, since: now, pending: null, pending_count: 0 }, changed: false };
  if (obs === prev.status) return { row: { ...prev, pending: null, pending_count: 0 }, changed: false };
  const count = prev.pending === obs ? prev.pending_count + 1 : 1;
  if (count >= CONFIRM) return { row: { status: obs, since: now, pending: null, pending_count: 0 }, changed: true, from: prev.status };
  return { row: { ...prev, pending: obs, pending_count: count }, changed: false };
}

const LABEL = { down: "is DOWN", db: "has a DATABASE problem", up: "is back UP" };

export async function uptime(env, now = Date.now(), fetcher = fetch) {
  const results = await Promise.all(SITES.map(async s => [s, await checkSite(s, fetcher)]));
  const prev = new Map((await env.DB.prepare("SELECT * FROM state").all()).results.map(r => [r.site, r]));
  const stmts = [], mails = [];
  for (const [s, c] of results) {
    stmts.push(env.DB.prepare("INSERT OR REPLACE INTO checks (site, at, status, ms, code, db, detail) VALUES (?,?,?,?,?,?,?)")
      .bind(s.id, now, c.status, c.ms, c.code, c.db, c.detail));
    const { row, changed, from } = step(prev.get(s.id), observed(c), now);
    stmts.push(env.DB.prepare("INSERT OR REPLACE INTO state (site, status, since, pending, pending_count) VALUES (?,?,?,?,?)")
      .bind(s.id, row.status, row.since, row.pending, row.pending_count));
    if (changed && s.alerts) mails.push([`${s.name} ${LABEL[row.status]}`,
      `${s.name} ${LABEL[row.status]} (was ${from}).\n\nCheck: ${s.health.url}\nResult: ${c.detail} (HTTP ${c.code}, ${c.ms} ms)\nTime: ${new Date(now).toISOString()}`]);
  }
  await env.DB.batch(stmts);
  for (const [subject, text] of mails) await sendMail(env, subject, text).catch(e => console.log("mail failed", e));
  return results.map(([s, c]) => ({ site: s.id, ...c }));
}

export const today = (now = Date.now()) => new Date(now).toISOString().slice(0, 10);
export const yesterday = (now = Date.now()) => today(now - 864e5);

export async function content(env, site, now = Date.now(), fetcher = fetch) {
  const date = today(now);
  let lessons = null, error = null;
  try { lessons = await countLessons(site, fetcher); } catch (e) { error = String(e.message || e).slice(0, 200); }
  const last = await env.DB.prepare("SELECT lessons FROM content WHERE site = ? AND date < ? AND lessons IS NOT NULL ORDER BY date DESC LIMIT 1")
    .bind(site.id, date).first();
  const earlier = await env.DB.prepare("SELECT lessons FROM content WHERE site = ? AND date = ?").bind(site.id, date).first();   // an earlier run today
  await env.DB.prepare("INSERT OR REPLACE INTO content (site, date, lessons, error) VALUES (?,?,?,?)").bind(site.id, date, lessons, error).run();
  const dropped = n => last && n !== null && n !== undefined && n < last.lessons * 0.9;
  if (site.alerts && dropped(lessons) && !dropped(earlier?.lessons))   // counts run hourly: email once per drop, not every hour
    await sendMail(env, `${site.name}: lesson count dropped`, `${site.name} now lists ${lessons} lessons, down from ${last.lessons} yesterday. A sync job may have published a broken catalogue.`);
  return { site: site.id, lessons, error };
}

export async function traffic(env, now = Date.now(), fetcher = fetch) {
  if (!env.CF_API_TOKEN) return { skipped: "no CF_API_TOKEN" };
  const date = yesterday(now), out = [];
  for (const s of SITES) {
    try {
      let id = (await env.DB.prepare("SELECT value FROM meta WHERE key = ?").bind("zone:" + s.zone).first())?.value;
      if (!id) {
        id = await zoneId(s.zone, env, fetcher);
        if (!id) { out.push({ site: s.id, error: "zone not found in this Cloudflare account" }); continue; }
        await env.DB.prepare("INSERT OR REPLACE INTO meta (key, value) VALUES (?,?)").bind("zone:" + s.zone, id).run();
      }
      const t = await dailyTraffic(id, date, env, fetcher);
      await env.DB.prepare("INSERT OR REPLACE INTO traffic (site, date, requests, visits) VALUES (?,?,?,?)").bind(s.id, date, t.requests, t.visits).run();
      out.push({ site: s.id, ...t });
    } catch (e) { out.push({ site: s.id, error: String(e.message || e).slice(0, 200) }); }
  }
  return out;
}

export async function github(env, fetcher = fetch) {
  const out = [], newlyFailed = [];
  for (const s of SITES) {
    try {
      const old = new Map((await env.DB.prepare("SELECT workflow, conclusion FROM runs WHERE site = ?").bind(s.id).all()).results.map(r => [r.workflow, r.conclusion]));
      const runs = await latestRuns(s.repo, env, fetcher);
      await env.DB.batch([env.DB.prepare("DELETE FROM runs WHERE site = ?").bind(s.id),
        ...runs.map(r => env.DB.prepare("INSERT INTO runs (site, workflow, conclusion, at, url) VALUES (?,?,?,?,?)").bind(s.id, r.workflow, r.conclusion, r.at, r.url))]);
      for (const r of runs) if (r.conclusion === "failure" && old.get(r.workflow) !== "failure" && s.alerts) newlyFailed.push(`${s.name}: "${r.workflow}" failed\n${r.url}`);
      out.push({ site: s.id, runs: runs.length });
    } catch (e) { out.push({ site: s.id, error: String(e.message || e).slice(0, 200) }); }
  }
  if (newlyFailed.length) await sendMail(env, `${newlyFailed.length} sync job(s) failed`, newlyFailed.join("\n\n"));
  return out;
}

export async function prune(env, now = Date.now()) {
  await env.DB.prepare("DELETE FROM checks WHERE at < ?").bind(now - 35 * 864e5).run();
}

/* Everything runs from one cron, every 5 minutes. Lesson counts run every hour, one site per 5-minute slot (minutes 00-30),
   so new lessons show within the hour. Traffic, GitHub and prune stay once a day at 06:35-06:45 Riyadh. */
export function jobsAt(t) {
  const d = new Date(t), h = d.getUTCHours(), m = d.getUTCMinutes() - (d.getUTCMinutes() % 5), jobs = ["uptime"];
  if (m / 5 < SITES.length) jobs.push("content:" + m / 5);
  if (h === 3 && m === 35) jobs.push("traffic");
  if (h === 3 && m === 40) jobs.push("github");
  if (h === 3 && m === 45) jobs.push("prune");
  if (d.getUTCDay() === 0 && h === 4 && m === 0) jobs.push("digest");   // Sunday 07:00 Riyadh
  return jobs;
}

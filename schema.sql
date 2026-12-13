-- D1 schema for the sites dashboard. Apply with: npx wrangler d1 execute sites-dashboard --remote --file schema.sql
CREATE TABLE IF NOT EXISTS checks (            -- one row per site per 5-minute check; kept 35 days
  site TEXT NOT NULL, at INTEGER NOT NULL,     -- at = unix ms
  status TEXT NOT NULL,                        -- up | slow | down
  ms INTEGER, code INTEGER, db TEXT, detail TEXT,
  PRIMARY KEY (site, at)
);
CREATE TABLE IF NOT EXISTS state (             -- current state per site, for alerting on changes
  site TEXT PRIMARY KEY, status TEXT NOT NULL, since INTEGER NOT NULL,
  pending TEXT, pending_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS content (site TEXT NOT NULL, date TEXT NOT NULL, lessons INTEGER, error TEXT, PRIMARY KEY (site, date));
CREATE TABLE IF NOT EXISTS traffic (site TEXT NOT NULL, date TEXT NOT NULL, requests INTEGER, visits INTEGER, PRIMARY KEY (site, date));
CREATE TABLE IF NOT EXISTS runs (              -- latest completed run of each GitHub Actions workflow
  site TEXT NOT NULL, workflow TEXT NOT NULL, conclusion TEXT, at TEXT, url TEXT, PRIMARY KEY (site, workflow)
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);   -- zone ids, last job results

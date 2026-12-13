/* The latest run of each GitHub Actions workflow in a repo. A failed latest run = an open issue on the dashboard.
   GH_TOKEN is optional (the repos are public) but avoids GitHub's low anonymous rate limit. */
export async function latestRuns(repo, env, fetcher = fetch) {
  const headers = { "user-agent": "sites-dashboard", accept: "application/vnd.github+json" };
  if (env.GH_TOKEN) headers.authorization = `Bearer ${env.GH_TOKEN}`;
  const r = await fetcher(`https://api.github.com/repos/${repo}/actions/runs?per_page=50&exclude_pull_requests=true`, { headers });
  if (!r.ok) throw new Error(`GitHub HTTP ${r.status}`);
  const seen = new Map();
  for (const run of (await r.json()).workflow_runs || []) {
    if (run.status !== "completed" || seen.has(run.workflow_id)) continue;   // newest first, so the first completed run wins
    seen.set(run.workflow_id, { workflow: run.name, conclusion: run.conclusion, at: run.updated_at, url: run.html_url });
  }
  return [...seen.values()];
}

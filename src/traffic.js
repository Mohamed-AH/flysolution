/* Yesterday's traffic per zone from Cloudflare's GraphQL Analytics API (httpRequestsAdaptiveGroups, available on every plan).
   Needs CF_API_TOKEN with Zone: Read and Zone Analytics: Read. */
const API = "https://api.cloudflare.com/client/v4";

export async function zoneId(name, env, fetcher = fetch) {
  const r = await fetcher(`${API}/zones?name=${encodeURIComponent(name)}`, { headers: { authorization: `Bearer ${env.CF_API_TOKEN}` } });
  const j = await r.json();
  return j.result && j.result[0] ? j.result[0].id : null;
}

const QUERY = `query($z: String!, $d: Date!) { viewer { zones(filter: { zoneTag: $z }) {
  httpRequestsAdaptiveGroups(limit: 1, filter: { date: $d, requestSource: "eyeball" }) { count sum { visits } } } } }`;

export async function dailyTraffic(zone, date, env, fetcher = fetch) {
  const r = await fetcher(`${API}/graphql`, {
    method: "POST", headers: { authorization: `Bearer ${env.CF_API_TOKEN}`, "content-type": "application/json" },
    body: JSON.stringify({ query: QUERY, variables: { z: zone, d: date } }),
  });
  const j = await r.json();
  if (j.errors && j.errors.length) throw new Error(j.errors[0].message);
  const g = j.data?.viewer?.zones?.[0]?.httpRequestsAdaptiveGroups?.[0];
  return { requests: g ? g.count : 0, visits: g ? g.sum.visits : 0 };
}

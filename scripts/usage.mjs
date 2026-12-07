#!/usr/bin/env node
// Usage report from the `cryptodoom_usage` Analytics Engine dataset (written by worker/usage.ts).
//
//   CLOUDFLARE_ACCOUNT_ID=... CLOUDFLARE_API_TOKEN=... pnpm usage [report] [--days N] [--all]
//
// The token needs the "Account Analytics Read" permission. Reports: surfaces (default),
// daily, checks, guides, mcp, clients, countries. By default the report leaves out /health
// and our own traffic (user agents starting with "cryptodoom-": the verify skill and the
// probe checking this site); --all keeps them.

const REPORTS = {
  // How each part of the site is used, split by whether a browser made the request.
  // `probe` is not a request: it counts the checks that ran (see the checks report).
  surfaces: (w) => `
    SELECT blob1 AS surface,
           SUM(_sample_interval) AS requests,
           sumIf(_sample_interval, blob9 != '') AS from_browser,
           sumIf(_sample_interval, blob9 = '') AS from_agents_and_tools
    FROM cryptodoom_usage WHERE ${w}
    GROUP BY surface ORDER BY requests DESC`,
  daily: (w) => `
    SELECT formatDateTime(toStartOfDay(timestamp), '%Y-%m-%d') AS day, blob1 AS surface, SUM(_sample_interval) AS requests
    FROM cryptodoom_usage WHERE ${w}
    GROUP BY day, surface ORDER BY day DESC, requests DESC`,
  // Every readiness check that ran, whichever way it arrived: the site's own checker UI, the HTTP API,
  // or MCP. Outcome is the grade, or the problem slug (rate-limited, probe-unavailable, ...).
  checks: (w) => `
    SELECT if(blob3 = 'mcp', 'mcp', if(blob9 = 'same-origin', 'site_ui', 'api')) AS via,
           blob2 AS kind, blob4 AS outcome, blob5 AS cache,
           SUM(_sample_interval) AS checks,
           round(SUM(_sample_interval * double2) / SUM(_sample_interval)) AS avg_ms
    FROM cryptodoom_usage WHERE ${w} AND blob1 = 'probe'
    GROUP BY via, kind, outcome, cache ORDER BY checks DESC`,
  // Successful reads only: redirects (/guide/x -> /guide/x/), 404s and scanner probes are left out.
  guides: (w) => `
    SELECT blob2 AS guide, blob3 AS format, SUM(_sample_interval) AS reads
    FROM cryptodoom_usage WHERE ${w} AND blob1 IN ('guide', 'llms_txt') AND (double1 = 200 OR double1 = 304)
    GROUP BY guide, format ORDER BY reads DESC`,
  mcp: (w) => `
    SELECT blob2 AS call, SUM(_sample_interval) AS requests
    FROM cryptodoom_usage WHERE ${w} AND blob1 = 'mcp'
    GROUP BY call ORDER BY requests DESC`,
  clients: (w) => `
    SELECT blob7 AS user_agent, SUM(_sample_interval) AS requests
    FROM cryptodoom_usage WHERE ${w} AND blob1 != 'probe'
    GROUP BY user_agent ORDER BY requests DESC LIMIT 30`,
  countries: (w) => `
    SELECT blob6 AS country, SUM(_sample_interval) AS requests
    FROM cryptodoom_usage WHERE ${w} AND blob1 != 'probe'
    GROUP BY country ORDER BY requests DESC LIMIT 30`,
};

const args = process.argv.slice(2);
const report = args.find((a) => !a.startsWith("--") && !/^\d+$/.test(a)) ?? "surfaces";
const daysIdx = args.indexOf("--days");
const days = daysIdx >= 0 ? Number(args[daysIdx + 1]) : 7;
const includeAll = args.includes("--all");

if (!REPORTS[report] || !Number.isInteger(days) || days < 1) {
  console.error(`Usage: pnpm usage [${Object.keys(REPORTS).join("|")}] [--days N] [--all]`);
  process.exit(2);
}
const { CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: token } = process.env;
if (!account || !token) {
  console.error("Set CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN (Account Analytics Read).");
  process.exit(2);
}

let where = `timestamp > NOW() - INTERVAL '${days}' DAY`;
if (!includeAll) where += ` AND blob1 != 'health' AND blob7 NOT LIKE 'cryptodoom-%'`;

const res = await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}/analytics_engine/sql`, {
  method: "POST",
  headers: { Authorization: `Bearer ${token}` },
  body: `${REPORTS[report](where)} FORMAT JSON`,
});
const text = await res.text();
if (!res.ok) {
  console.error(`Analytics Engine SQL API returned ${res.status}: ${text}`);
  process.exit(1);
}
console.log(`${report}, last ${days} day(s)${includeAll ? ", all traffic" : ""}`);
console.table(JSON.parse(text).data);

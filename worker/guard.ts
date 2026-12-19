// Separate scheduled Worker. The public checker never receives the firewall token.
const MONTHLY_USD = 15;
const REF = "cryptodoom_monthly_budget";
const condition = 'lower(http.host) in {"cryptodoom.hazem.sa" "cryptodoom.hazem.sa."} and http.request.timestamp.sec lt ';

interface Config {
  token: string;
  account: string;
  zone: string;
  namespaces: string[];
  container: string;
}

type Usage = Record<"worker" | "objects" | "storage" | "probes", { sum: Record<string, number> }[]>;
type Rule = { id: string; ref: string; description: string; expression: string; enabled: boolean; action: string };

async function api<T>(config: Config, path: string, method = "GET", body?: unknown) {
  const response = await fetch("https://api.cloudflare.com/client/v4" + path, {
    method, redirect: "manual", signal: AbortSignal.timeout(15_000),
    headers: { Authorization: `Bearer ${config.token}`, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  // Never forward the firewall credential across a redirect.
  const json = response.ok ? await response.json<T & { errors?: unknown[]; success?: boolean }>() : null;
  if (!json || json.errors?.length || json.success === false) {
    throw new Error(`Cloudflare ${method} ${path === "/graphql" ? "analytics" : "firewall"} failed (${response.status})`);
  }
  return json;
}

async function estimatedCost(config: Config, start: Date, end: Date) {
  const period = `datetime_geq:"${start.toISOString()}",datetime_lt:"${end.toISOString()}"`;
  const query = `{viewer{accounts(filter:{accountTag:"${config.account}"}) {
    worker: workersInvocationsAdaptive(limit:1, filter:{scriptName:"cryptodoom",${period}})
      {sum{requests cpuTimeUs}}
    objects: durableObjectsInvocationsAdaptiveGroups(limit:1, filter:{scriptName:"cryptodoom",${period}})
      {sum{requests}}
    storage: durableObjectsPeriodicGroups(limit:1, filter:{namespaceId_in:${JSON.stringify(config.namespaces)},${period}})
      {sum{duration rowsRead rowsWritten}}
    probes: containersUsageAdaptiveGroups(limit:1, filter:{applicationId:"${config.container}",${period}})
      {sum{allocatedMemory allocatedDisk cpuTimeSec txBytes}}
  }}}`;
  const result = await api<{ data: { viewer: { accounts: Usage[] } } }>(config, "/graphql", "POST", { query });
  const [usage] = result.data.viewer.accounts;
  function sum(dataset: keyof Usage, field: string): number {
    const rows = usage[dataset];
    if (rows.length === 0) return 0; // No activity for this product yet.
    const value = rows[0].sum[field];
    if (!Number.isFinite(value) || value < 0) throw new Error(`Invalid ${dataset}.${field}`);
    return value;
  }

  // Standard list rates before shared allowances. CPU is in microseconds,
  // object duration in GB-s, and container allocations in byte-seconds.
  const worker = (0.30 * sum("worker", "requests") + 0.02 * sum("worker", "cpuTimeUs") / 1000) / 1e6;
  const objects = (0.15 * sum("objects", "requests") + 12.50 * sum("storage", "duration")
    + 0.001 * sum("storage", "rowsRead") + sum("storage", "rowsWritten")) / 1e6;
  const probes = 0.0000025 * sum("probes", "allocatedMemory") / 2 ** 30
    + 0.00000007 * sum("probes", "allocatedDisk") / 1e9
    + 0.000020 * sum("probes", "cpuTimeSec") + 0.05 * sum("probes", "txBytes") / 1e9;
  return worker + objects + probes;
}

export default {
  async scheduled(controller, env) {
    const config: Config = JSON.parse(env.GUARD_CONFIG);
    const now = new Date(controller.scheduledTime);
    const start = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1));
    if (now.getTime() === start.getTime()) return;
    const cost = await estimatedCost(config, start, now);
    if (cost < MONTHLY_USD) return;

    // Expiry is enforced at the edge even if the next scheduled check fails.
    const until = Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1) / 1000;
    const path = `/zones/${config.zone}/rulesets`;
    const { result } = await api<{ result: { id: string; rules: Rule[] } }>(
      config, path + "/phases/http_request_firewall_custom/entrypoint",
    );
    const rule = result.rules.find(r => r.ref === REF);
    const expiry = Number(rule?.expression?.slice(condition.length));
    if (rule?.action !== "block" || !rule.enabled || rule.expression !== condition + expiry || !Number.isSafeInteger(expiry)) {
      throw new Error("Missing or modified cryptodoom budget rule");
    }
    if (expiry >= until) return;
    await api(config, `${path}/${result.id}/rules/${rule.id}`, "PATCH", {
      ref: REF, action: "block", enabled: true, description: rule.description, expression: condition + until,
    });
    console.log("Paused cryptodoom until", new Date(until * 1000).toISOString(), "estimated USD", cost.toFixed(2));
  },
} satisfies ExportedHandler<{ GUARD_CONFIG: string }>;

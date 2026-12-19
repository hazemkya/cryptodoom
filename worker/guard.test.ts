import { test } from "node:test";
import assert from "node:assert/strict";
import guard from "./guard.ts";

const condition = 'lower(http.host) in {"cryptodoom.hazem.sa" "cryptodoom.hazem.sa."} and http.request.timestamp.sec lt ';
const config = { account: "owner", zone: "zone", namespaces: ["coordinator", "runner", "budget"], container: "probe" };
const tick = (at = "2026-12-31T23:59:00Z") =>
  guard.scheduled({ scheduledTime: Date.parse(at) }, { GUARD_CONFIG: JSON.stringify(config) });

test("only a full $15 month pauses cryptodoom, once, until the UTC month ends", async t => {
  const rule = { id: "ours", ref: "cryptodoom_monthly_budget", action: "block", enabled: true, expression: condition + 0 };
  let writes = 0;
  let reads = 0;
  const worker = { requests: 10e6, cpuTimeUs: 50e9 }; // $4
  const objects = { requests: 10e6 }; // $1.50
  const storage = { duration: 400_000, rowsWritten: 1e6, rowsRead: 0 }; // $6
  const probes = { allocatedMemory: 2 ** 30 * 1e6, allocatedDisk: 0, cpuTimeSec: 49_999, txBytes: 0 };
  t.mock.method(globalThis, "fetch", async (url, options) => {
    if (url.endsWith("/graphql")) {
      const { query } = JSON.parse(options.body);
      assert.match(query, /datetime_geq:"2026-12-01T00:00:00.000Z"/);
      assert.equal(query.match(/scriptName:"cryptodoom"/g).length, 2);
      assert.ok(query.includes('namespaceId_in:["coordinator","runner","budget"]'));
      assert.ok(query.includes('applicationId:"probe"'));
      const usage = { worker: [{ sum: worker }], objects: [{ sum: objects }], storage: [{ sum: storage }], probes: [{ sum: probes }] };
      return Response.json({ data: { viewer: { accounts: [usage] } } });
    }
    const root = "https://api.cloudflare.com/client/v4/zones/zone/rulesets";
    if (options.method === "GET") {
      assert.equal(url, root + "/phases/http_request_firewall_custom/entrypoint");
      reads++;
      return Response.json({ result: { id: "custom", rules: [{ ref: "another_app" }, rule] } });
    }
    assert.equal(options.method, "PATCH");
    assert.equal(url, root + "/custom/rules/ours");
    Object.assign(rule, JSON.parse(options.body));
    writes++;
    return Response.json({ success: true });
  });
  await tick();
  assert.equal(reads, 0);
  probes.cpuTimeSec++;
  await tick();
  assert.equal(rule.expression, condition + Date.parse("2027-01-01T00:00:00Z") / 1000);
  await tick();
  await tick("2027-01-01T00:00:00Z");
  assert.equal(writes, 1);
  rule.expression = 'http.host eq "other.hazem.sa"';
  await assert.rejects(tick(), /modified/);
  assert.equal(writes, 1);
});

test("empty usage is safe, failed analytics and invalid readings never modify the firewall", async t => {
  const data = { worker: [], probes: [], storage: [], objects: [] };
  let reply = { data: { viewer: { accounts: [data] } } };
  t.mock.method(globalThis, "fetch", async url => {
    assert.equal(url, "https://api.cloudflare.com/client/v4/graphql");
    return Response.json(reply);
  });
  await tick();
  data.worker.push({ sum: { requests: 100e6, cpuTimeUs: null } });
  await assert.rejects(tick(), /Invalid worker/);
  reply = { errors: [{ message: "denied" }], ...reply };
  await assert.rejects(tick(), /analytics failed/);
});

test("the scheduled Worker rejects redirects without forwarding its credential", async t => {
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, "https://api.cloudflare.com/client/v4/graphql");
    assert.equal(options.redirect, "manual");
    return Response.redirect("https://example.com/", 302);
  });
  await assert.rejects(tick(), /analytics failed \(302\)/);
});

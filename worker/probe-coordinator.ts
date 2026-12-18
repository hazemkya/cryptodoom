import { DurableObject } from "cloudflare:workers";
import { hasCompleteHandshake, isCurrentObservation, isCurrentReport } from "../public/js/nca.js";
import type { Env, ProbeReport } from "./types.ts";

// Each named lite container runs at most five probes at once (cmd/probe-server).
export const CONTAINER_POOL_SIZE = 2;

export const COMPLETE_TTL_MS = 5 * 60_000;
const INCOMPLETE_TTL_MS = 60_000;
const TARGET_WINDOW_MS = 60_000;
const TARGET_PROBES_PER_WINDOW = 10;
const DAILY_SCAN_LIMIT = 1_000;
const DAY_MS = 86_400_000;

/** One shared counter. Synchronous storage keeps the check and increment together. */
export class ScanBudget extends DurableObject {
  /** Reserve one fresh attempt, or return seconds until midnight UTC. */
  reserve(): number {
    const now = Date.now();
    const day = Math.floor(now / DAY_MS);
    const { kv } = this.ctx.storage;
    const saved = kv.get<{ day: number; used: number }>("budget");
    const used = saved?.day === day ? saved.used : 0;
    if (used >= DAILY_SCAN_LIMIT) return Math.ceil(((day + 1) * DAY_MS - now) / 1000);
    kv.put("budget", { day, used: used + 1 });
    return 0;
  }
}

export type ProbeJob = { needsNCA?: boolean } & (
  | { mode: "web"; host: string; includeSSH: boolean }
  | { mode: "ssh"; host: string; port: number });

export type ProbeOutcome =
  | { ok: true; report: ProbeReport; cached: boolean }
  | { ok: false; status: number; slug: string; title: string; detail: string; retryAfter?: string };

interface CacheEntry {
  report: ProbeReport;
  storedAt: number;
}

/** Durable Object name for a probe target; one coordinator per distinct job. */
export function coordinatorName(job: ProbeJob): string {
  return job.mode === "ssh" ? `v1:ssh:${job.host}:${job.port}` : `v1:web:${job.host}:ssh=${job.includeSSH ? 1 : 0}`;
}

/**
 * One coordinator per probe target, worldwide. It owns the target's cached
 * report, merges concurrent requests into one probe, and enforces an exact
 * global per-target probe limit, so the containers see each target at most
 * once per cache window however many locations or clients ask.
 */
export class ProbeCoordinator extends DurableObject<Env> {
  private entry: CacheEntry | undefined;
  private probeTimes: number[] = [];
  private inflight: Promise<ProbeOutcome> | undefined;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.entry = await ctx.storage.get<CacheEntry>("entry");
      this.probeTimes = (await ctx.storage.get<number[]>("probeTimes")) ?? [];
    });
  }

  /** The cached report if still fresh, without probing. */
  cached(includeSSH = false, needsNCA = false): ProbeReport | null {
    if (!this.entry) return null;
    const { report, storedAt } = this.entry;
    if (!(needsNCA ? isCurrentReport(report) : isCurrentObservation(report))) return null;
    const ttl = hasCompleteHandshake(report, includeSSH) ? COMPLETE_TTL_MS : INCOMPLETE_TTL_MS;
    return Date.now() - storedAt < ttl ? report : null;
  }

  /** Returns a fresh report, probing only when no fresh cached or in-flight result exists. */
  async check(job: ProbeJob, refresh: boolean): Promise<ProbeOutcome> {
    if (!refresh) {
      const hit = this.cached(job.mode === "web" && job.includeSSH, job.needsNCA);
      if (hit) return { ok: true, report: hit, cached: true };
    }
    // A probe already running for this target is as fresh as a new one would be.
    if (this.inflight) return this.inflight;

    const now = Date.now();
    this.probeTimes = this.probeTimes.filter((t) => now - t < TARGET_WINDOW_MS);
    if (this.probeTimes.length >= TARGET_PROBES_PER_WINDOW) {
      return {
        ok: false,
        status: 429,
        slug: "target-rate-limited",
        title: "Target Rate Limit Exceeded",
        detail: `Too many fresh scans for ${job.host} (${TARGET_PROBES_PER_WINDOW} per minute). Omit refresh=true to read the cached result.`,
        retryAfter: "60",
      };
    }
    this.inflight = this.probeAndStore(job);
    try {
      return await this.inflight;
    } finally {
      this.inflight = undefined;
    }
  }

  /** Deletes the target's state once nothing in it can still be used. */
  async alarm(): Promise<void> {
    const now = Date.now();
    const lastUse = Math.max(this.entry?.storedAt ?? 0, ...this.probeTimes);
    if (now - lastUse < COMPLETE_TTL_MS) {
      await this.ctx.storage.setAlarm(lastUse + COMPLETE_TTL_MS);
      return;
    }
    this.entry = undefined;
    this.probeTimes = [];
    await this.ctx.storage.deleteAll();
  }

  private async probeAndStore(job: ProbeJob): Promise<ProbeOutcome> {
    // Reserve after merging callers and before any runner, including failover.
    const retryAfter = await this.env.SCAN_BUDGET.getByName("global").reserve();
    if (retryAfter) {
      return {
        ok: false,
        status: 429,
        slug: "daily-scan-limit",
        title: "Daily scan limit reached",
        detail: "Fresh scans resume at 00:00 UTC. Cached reports and the local CLI remain available.",
        retryAfter: String(retryAfter),
      };
    }
    this.probeTimes.push(Date.now());
    await this.ctx.storage.put("probeTimes", this.probeTimes);
    const outcome = await runOnPool(this.env, job);
    if (outcome.ok && isCurrentObservation(outcome.report)) {
      this.entry = { report: outcome.report, storedAt: Date.now() };
      await this.ctx.storage.put("entry", this.entry);
    }
    await this.ctx.storage.setAlarm(Date.now() + COMPLETE_TTL_MS);
    return outcome;
  }
}

/** Try the same runner first to avoid a second cold start. A 503 means no probe was accepted. */
async function runOnPool(env: Env, job: ProbeJob): Promise<ProbeOutcome> {
  const payload =
    job.mode === "ssh" ? { mode: "ssh", host: job.host, port: job.port } : { host: job.host, include_ssh: job.includeSSH };
  let busy: Response | undefined;

  for (let i = 0; i < CONTAINER_POOL_SIZE; i++) {
    const container = env.PROBE_RUNNER.getByName(`instance-${i}`);
    let res: Response;
    try {
      res = await container.fetch("http://probe/probe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
    } catch {
      await busy?.body?.cancel();
      return {
        ok: false,
        status: 502,
        slug: "probe-unavailable",
        title: "Probe Engine Unavailable",
        detail: "The check could not be completed. Retry in a few seconds.",
      };
    }
    if (res.status !== 503) {
      await busy?.body?.cancel();
      return readProbeResponse(res);
    }
    await busy?.body?.cancel();
    busy = res;
  }
  return readProbeResponse(busy!);
}

async function readProbeResponse(upstream: Response): Promise<ProbeOutcome> {
  if (upstream.ok) {
    try {
      return { ok: true, report: (await upstream.json()) as ProbeReport, cached: false };
    } catch {
      return {
        ok: false,
        status: 502,
        slug: "probe-invalid-json",
        title: "Invalid Probe Response",
        detail: "Probe container returned malformed JSON.",
      };
    }
  }

  const status = upstream.status >= 400 && upstream.status < 500 ? upstream.status : upstream.status === 503 ? 503 : 502;
  const retryAfter = upstream.headers.get("retry-after") ?? (status === 503 ? "5" : undefined);
  if ((upstream.headers.get("content-type") ?? "").includes("json")) {
    try {
      const prob = (await upstream.json()) as { type?: string; title?: string; detail?: string };
      const slug = typeof prob.type === "string" ? prob.type.match(/\/problems\/([a-z0-9-]+)$/)?.[1] : undefined;
      return {
        ok: false,
        status,
        slug: slug ?? "probe-error",
        title: prob.title ?? "Probe Error",
        detail: prob.detail ?? `Probe returned HTTP ${upstream.status}`,
        retryAfter,
      };
    } catch {
      // fall through to the generic error
    }
  } else {
    await upstream.body?.cancel();
  }
  return {
    ok: false,
    status,
    slug: "probe-error",
    title: "Probe Error",
    detail: `Probe container returned HTTP ${upstream.status}.`,
    retryAfter,
  };
}

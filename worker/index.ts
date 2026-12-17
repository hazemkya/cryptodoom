import { type Context, Hono } from "hono";
import { z } from "zod";
import { hasCompleteHandshake } from "../public/js/nca.js";
import { ProbeContainer } from "./container.ts";
import { formatReportMarkdown } from "./markdown.ts";
import { buildMcpHandler } from "./mcp.ts";
import { isCurrentReport, ncaOption, reportView, staleAssessment } from "./nca.ts";
import { COMPLETE_TTL_MS, coordinatorName, ProbeCoordinator, type ProbeJob, type ProbeOutcome } from "./probe-coordinator.ts";
import type { Env } from "./types.ts";
import { type AppEnv, recordCheck, usageMiddleware } from "./usage.ts";
import {
  prefersMarkdown,
  problemResponse,
  rateLimitKey,
  validatePublicHost,
  validatePublicSSHTarget,
} from "./validation.ts";

const postCheckSchema = z.object({
  host: z.string(),
  include_ssh: z.boolean().optional(),
  ssh: z.boolean().optional(),
  refresh: z.boolean().optional(),
  format: z.enum(["json", "md", "markdown"]).optional(),
  nca: ncaOption,
});

const postSSHSchema = z.object({
  target: z.string().optional(),
  host: z.string().optional(),
  port: z.union([z.number().int(), z.string()]).optional(),
  refresh: z.boolean().optional(),
  format: z.enum(["json", "md", "markdown"]).optional(),
  nca: ncaOption,
});

const app = new Hono<AppEnv>();

// Outermost, so it measures the whole request and sees the final response, including onError.
app.use("*", usageMiddleware());

// Baseline security headers on every Worker-served response.
app.use("*", async (c, next) => {
  await next();
  c.header("X-Content-Type-Options", "nosniff");
  c.header("Referrer-Policy", "strict-origin-when-cross-origin");
  c.header("X-Frame-Options", "DENY");
});

app.onError((err, c) => {
  console.error(JSON.stringify({ event: "unhandled_error", path: new URL(c.req.url).pathname, error: err.stack ?? String(err) }));
  if (new URL(c.req.url).pathname.startsWith("/api/")) {
    return problemResponse(500, "internal-error", "Internal Server Error", err.message || "Unexpected error.");
  }
  return new Response("Internal Server Error", { status: 500 });
});

app.get("/health", (c) =>
  c.json({
    status: "ok",
    service: "cryptodoom",
    engine: "go1.27-container",
  }),
);

// Runs a probe for any surface (API or MCP) and records the check in usage analytics.
async function executeProbe(c: Context<AppEnv>, job: ProbeJob, refresh: boolean): Promise<ProbeOutcome> {
  const started = Date.now();
  const res = await runProbe(c.env, getClientIP(c.req.raw), job, refresh);
  const durationMs = Date.now() - started;
  if (res.ok) {
    recordCheck(c, { mode: job.mode, outcome: res.report.grade || res.report.status, cache: res.cached ? "HIT" : "MISS", status: 200, durationMs });
  } else {
    recordCheck(c, { mode: job.mode, outcome: res.slug, cache: "", status: res.status, durationMs });
    if (res.status >= 500) {
      console.error(JSON.stringify({ event: "probe_failed", mode: job.mode, status: res.status, slug: res.slug, detail: res.detail }));
    }
  }
  return res;
}

async function runProbe(env: Env, clientIP: string, job: ProbeJob, refresh: boolean): Promise<ProbeOutcome> {
  try {
    return await coordinate(env, clientIP, job, refresh);
  } catch (err) {
    // Durable Object resets (for example during a deploy) and overloads are transient.
    console.error("probe coordinator failed", err);
    return {
      ok: false,
      status: 503,
      slug: "probe-unavailable",
      title: "Probe Engine Unavailable",
      detail: "The probe coordinator is temporarily unavailable. Retry in a few seconds.",
      retryAfter: "5",
    };
  }
}

async function coordinate(env: Env, clientIP: string, job: ProbeJob, refresh: boolean): Promise<ProbeOutcome> {
  const coordinator = env.PROBE_COORDINATOR.getByName(coordinatorName(job));

  if (!refresh) {
    const hit = await coordinator.cached(job.mode === "web" && job.includeSSH);
    if (hit) return { ok: true, report: hit, cached: true };
  }

  // Only requests that may start a probe spend per-IP tokens; cached reads stay free.
  const ipLimit = await env.CHECK_IP_LIMITER.limit({ key: rateLimitKey(clientIP) });
  if (!ipLimit.success) {
    return {
      ok: false,
      status: 429,
      slug: "rate-limited",
      title: "Too Many Requests",
      detail: "Per-IP scan rate limit exceeded (30 checks per minute). Retry in 60 seconds or use the local cryptodoom CLI.",
      retryAfter: "60",
    };
  }

  return coordinator.check(job, refresh);
}

function getClientIP(req: Request): string {
  // Cloudflare always sets CF-Connecting-IP; client-supplied X-Forwarded-For must never key rate limits.
  return req.headers.get("CF-Connecting-IP") ?? "unknown";
}

async function respondToCheck(
  c: Context<AppEnv>,
  job: ProbeJob,
  refresh: boolean,
  format: string | undefined,
  bodyNCA?: string,
): Promise<Response> {
  const target = ncaOption.safeParse(bodyNCA ?? c.req.query("nca"));
  if (!target.success) {
    return problemResponse(400, "invalid-nca", "Invalid NCA level", "Choose moderate, advanced or both.");
  }

  const result = await executeProbe(c, job, refresh);
  if (!result.ok) {
    return problemResponse(
      result.status,
      result.slug,
      result.title,
      result.detail,
      result.retryAfter ? { "Retry-After": result.retryAfter } : undefined,
    );
  }

  const { report, cached } = result;
  const view = reportView(report, target.data);
  if (!view) return problemResponse(503, "nca-unavailable", "Assessment unavailable", staleAssessment, { "Retry-After": "5" });

  // POST bodies are not part of an HTTP cache key. Share the coordinator's evidence only.
  const cacheable = c.req.method === "GET" && !refresh && isCurrentReport(report)
    && hasCompleteHandshake(report, job.mode === "web" && job.includeSSH);
  const md = format === "md" || format === "markdown" || prefersMarkdown(c.req.header("Accept") ?? null);
  return new Response(md ? formatReportMarkdown(view) : JSON.stringify(view), {
    headers: {
      "Content-Type": md ? "text/markdown; charset=utf-8" : "application/json; charset=utf-8",
      "Cache-Control": cacheable ? `public, max-age=${COMPLETE_TTL_MS / 1000}` : "no-store",
      "X-Cryptodoom-Cache": cached ? "HIT" : "MISS",
      Vary: "Accept",
    },
  });
}

async function handleCheckRequest(
  c: Context<AppEnv>,
  rawHost: string | undefined,
  includeSSH: boolean,
  refresh: boolean,
  formatParam: string | undefined,
  nca?: string,
): Promise<Response> {
  const valid = validatePublicHost(rawHost);
  if (!valid.ok) {
    return problemResponse(valid.status, valid.slug, valid.title, valid.detail);
  }

  return respondToCheck(c, { mode: "web", host: valid.host, includeSSH }, refresh, formatParam, nca);
}

async function handleSSHRequest(
  c: Context<AppEnv>,
  rawTarget: string | undefined,
  rawPort: number | string | undefined,
  refresh: boolean,
  formatParam: string | undefined,
  nca?: string,
): Promise<Response> {
  const valid = validatePublicSSHTarget(rawTarget, rawPort);
  if (!valid.ok) {
    return problemResponse(valid.status, valid.slug, valid.title, valid.detail);
  }

  return respondToCheck(c, { mode: "ssh", host: valid.host, port: valid.port }, refresh, formatParam, nca);
}

// GET & POST /api/v1/check (+ /api/check alias)
for (const path of ["/api/v1/check", "/api/check"]) {
  app.get(path, async (c) => {
    const rawHost = c.req.query("host");
    const sshParam = (c.req.query("ssh") ?? c.req.query("include_ssh") ?? "").toLowerCase();
    const includeSSH = sshParam === "1" || sshParam === "true";
    const refreshParam = (c.req.query("refresh") ?? "").toLowerCase();
    const refresh = refreshParam === "1" || refreshParam === "true";
    const format = c.req.query("format")?.toLowerCase();
    return handleCheckRequest(c, rawHost, includeSSH, refresh, format);
  });

  app.post(path, async (c) => {
    let rawJson: unknown;
    try {
      rawJson = await c.req.json();
    } catch {
      return problemResponse(400, "invalid-json", "Invalid JSON", 'Send a JSON body like {"host":"example.com"}.');
    }
    const parsed = postCheckSchema.safeParse(rawJson);
    if (!parsed.success) {
      return problemResponse(
        400,
        "invalid-body",
        "Invalid Request Body",
        'Expected JSON object {"host": string, "include_ssh"?: boolean, "refresh"?: boolean, "format"?: "json"|"md", "nca"?: "moderate"|"advanced"|"both"}.',
      );
    }
    const body = parsed.data;
    return handleCheckRequest(
      c,
      body.host,
      Boolean(body.include_ssh ?? body.ssh),
      Boolean(body.refresh),
      body.format,
      body.nca,
    );
  });

  app.all(path, () =>
    problemResponse(405, "method-not-allowed", "Method Not Allowed", "Use GET or POST on this endpoint.", {
      Allow: "GET, POST",
    }),
  );
}

// GET & POST /api/v1/ssh (+ /api/ssh alias)
for (const path of ["/api/v1/ssh", "/api/ssh"]) {
  app.get(path, async (c) => {
    const rawTarget = c.req.query("target") ?? c.req.query("host");
    const rawPort = c.req.query("port");
    const refreshParam = (c.req.query("refresh") ?? "").toLowerCase();
    const refresh = refreshParam === "1" || refreshParam === "true";
    const format = c.req.query("format")?.toLowerCase();
    return handleSSHRequest(c, rawTarget, rawPort, refresh, format);
  });

  app.post(path, async (c) => {
    let rawJson: unknown;
    try {
      rawJson = await c.req.json();
    } catch {
      return problemResponse(400, "invalid-json", "Invalid JSON", 'Send a JSON body like {"target":"github.com"}.');
    }
    const parsed = postSSHSchema.safeParse(rawJson);
    if (!parsed.success || (!parsed.data.target && !parsed.data.host)) {
      return problemResponse(
        400,
        "invalid-body",
        "Invalid Request Body",
        'Expected JSON object {"target": string, "port"?: number, "refresh"?: boolean, "format"?: "json"|"md", "nca"?: "moderate"|"advanced"|"both"}.',
      );
    }
    const body = parsed.data;
    return handleSSHRequest(
      c,
      body.target ?? body.host,
      body.port,
      Boolean(body.refresh),
      body.format,
      body.nca,
    );
  });

  app.all(path, () =>
    problemResponse(405, "method-not-allowed", "Method Not Allowed", "Use GET or POST on this endpoint.", {
      Allow: "GET, POST",
    }),
  );
}

app.all("/api/*", () =>
  problemResponse(
    404,
    "not-found",
    "Not Found",
    "Unknown API route. Use GET or POST /api/v1/check?host=<domain> or /api/v1/ssh?target=<host-or-ip>.",
  ),
);

// Stateless Remote MCP endpoint (/mcp) for AI coding agents.
app.all("/mcp", async (c) => {
  const origin = new URL(c.req.url).origin;
  const handler = buildMcpHandler(
    c.env,
    origin,
    async ({ refresh, ...target }) => {
      const res = await executeProbe(c, { mode: "web", ...target }, refresh);
      if (!res.ok) {
        return { ok: false, status: res.status, detail: res.detail };
      }
      return { ok: true, report: res.report, cached: res.cached };
    },
    async ({ refresh, ...target }) => {
      const res = await executeProbe(c, { mode: "ssh", ...target }, refresh);
      if (!res.ok) {
        return { ok: false, status: res.status, detail: res.detail };
      }
      return { ok: true, report: res.report, cached: res.cached };
    },
  );
  return handler(c.req.raw, c.env, c.executionCtx as unknown as ExecutionContext);
});

// Agent-friendly Markdown content negotiation on HTML pages.
const MARKDOWN_ROUTES: Record<string, string> = {
  "/": "/llms.txt",
  "/guide": "/guides/index.txt",
  "/guide/": "/guides/index.txt",
  "/guide/go-tls-mlkem": "/guides/go-tls-mlkem.md",
  "/guide/go-tls-mlkem/": "/guides/go-tls-mlkem.md",
};

app.get("*", async (c) => {
  const url = new URL(c.req.url);
  const mdPath = MARKDOWN_ROUTES[url.pathname];
  if (mdPath && prefersMarkdown(c.req.raw.headers.get("Accept"))) {
    const asset = await c.env.ASSETS.fetch(new Request(`${url.origin}${mdPath}`));
    if (asset.ok) {
      const headers = new Headers(asset.headers);
      headers.set("Content-Type", "text/markdown; charset=utf-8");
      headers.set("Vary", "Accept");
      return new Response(asset.body, { status: 200, headers });
    }
  }
  const res = await c.env.ASSETS.fetch(c.req.raw);
  if (mdPath) {
    const headers = new Headers(res.headers);
    headers.append("Vary", "Accept");
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
  }
  return res;
});

export { ProbeContainer, ProbeCoordinator };
export default app;

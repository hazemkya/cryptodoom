import { type Context, Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { z } from "zod";
import { formatReportMarkdown } from "../public/js/markdown.js";
import { buildMcpHandler } from "./mcp.ts";
import { ncaOption, reportView, staleAssessment } from "./nca.ts";
import { coordinatorName, ProbeCoordinator, type ProbeJob, type ProbeOutcome } from "./probe-coordinator.ts";
import type { Env } from "./types.ts";
import { type AppEnv, describeMcpRequest, recordCheck, usageMiddleware } from "./usage.ts";
import {
  normalizeGuidePath,
  prefersMarkdown,
  problemResponse,
  rateLimitKey,
  validatePublicHost,
  validatePublicSSHTarget,
} from "./validation.ts";

const postCheckSchema = z.object({
  host: z.string(),
  port: z.union([z.number(), z.string()]).optional(),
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

// Baseline security headers on every Worker-served response.
app.use("*", async (c, next) => {
  await next();
  c.header("X-Content-Type-Options", "nosniff");
  c.header("Referrer-Policy", "strict-origin-when-cross-origin");
  c.header("X-Frame-Options", "DENY");
});

async function requestLimit(c: Context<AppEnv>, delta = 1) {
  const key = "cryptodoom:" + rateLimitKey(getClientIP(c.req.raw));
  if (!(await c.env.REQUEST_IP_LIMITER.limit({ key, delta })).success) {
    return problemResponse(429, "request-rate-limited", "Too Many Requests", "Try again in one minute.", {
      "Retry-After": "60",
    });
  }
}

// Bound requests before parsing JSON, inspecting MCP calls or looking up a cached report.
for (const path of ["/api/*", "/mcp"]) {
  app.use(path, async (c, next) => {
    const limited = await requestLimit(c);
    if (limited) return limited;
    await next();
  }, bodyLimit({
    maxSize: 64 * 1024,
    onError: () => problemResponse(413, "body-too-large", "Request Too Large", "Request bodies must be 64 KiB or smaller."),
  }));
}

app.use("*", usageMiddleware());

app.onError((err, c) => {
  console.error(JSON.stringify({ event: "unhandled_error", path: new URL(c.req.url).pathname, error: err.stack ?? String(err) }));
  if (new URL(c.req.url).pathname.startsWith("/api/")) {
    return problemResponse(500, "internal-error", "Internal Server Error", "The request could not be completed. Retry in a few seconds.");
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
    const hit = await coordinator.cached(job.mode === "web" && job.includeSSH, job.needsNCA);
    if (hit) return { ok: true, report: hit, cached: true };
  }

  // Cached reads don't spend the stricter per-client scan allowance.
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

  const combined = !target.data && c.req.query("view") === "full";
  const result = await executeProbe(c, { ...job, needsNCA: combined || !!target.data }, refresh);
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
  // The interactive checker requests the combined observation for instant profile changes.
  const view = combined ? report : reportView(report, target.data);
  if (!view) return problemResponse(503, "nca-unavailable", "Assessment unavailable", staleAssessment, { "Retry-After": "5" });

  // The coordinator owns freshness. A second HTTP cache can outlive a re-scan.
  format ??= c.req.query("format")?.toLowerCase();
  const md = format === "md" || format === "markdown"
    || (format !== "json" && prefersMarkdown(c.req.header("Accept") ?? null, "application/json"));
  return new Response(md ? formatReportMarkdown(view) : JSON.stringify(view), {
    headers: {
      "Content-Type": md ? "text/markdown; charset=utf-8" : "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Cryptodoom-Cache": cached ? "HIT" : "MISS",
      Vary: "Accept",
    },
  });
}

async function handleCheckRequest(c: Context<AppEnv>, input: z.infer<typeof postCheckSchema>) {
  const valid = validatePublicHost(input.host, input.port, ...(c.req.queries("port") ?? []));
  if (!valid.ok) return problemResponse(valid.status, valid.slug, valid.title, valid.detail);

  const includeSSH = Boolean(input.include_ssh ?? input.ssh);
  return respondToCheck(c, { mode: "web", host: valid.host, includeSSH }, !!input.refresh, input.format, input.nca);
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
    return handleCheckRequest(c, {
      host: c.req.query("host") ?? "",
      ssh: /^(1|true)$/i.test(c.req.query("ssh") ?? c.req.query("include_ssh") ?? ""),
      refresh: /^(1|true)$/i.test(c.req.query("refresh") ?? ""),
    });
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
    return handleCheckRequest(c, parsed.data);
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
  if (c.req.method === "POST") {
    const message = await c.req.raw.clone().json().catch(() => undefined);
    c.set("mcpDetail", describeMcpRequest(message));
    // The initial request check counted the first message of a legacy batch.
    if (Array.isArray(message) && message.length > 1) {
      const limited = await requestLimit(c, message.length - 1);
      if (limited) return limited;
    }
  }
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
function markdownPath(path: string) {
  if (path === "/") return "/llms.txt";
  if (path === "/guide" || path === "/guide/") return "/guides/index.txt";
  const slug = path.match(/^\/guide\/([a-z0-9-]+)\/?$/)?.[1];
  return slug && `/guides/${slug}.md`;
}

app.get("*", async (c) => {
  const url = new URL(c.req.url);
  const alternate = markdownPath(url.pathname);
  const markdown = alternate && prefersMarkdown(c.req.raw.headers.get("Accept"));
  const request = markdown ? new Request(url.origin + alternate, c.req.raw) : c.req.raw;
  const res = await c.env.ASSETS.fetch(request);
  const raw = normalizeGuidePath(url.pathname);
  if (!alternate && !raw) return res;

  const headers = new Headers(res.headers);
  if (alternate) headers.append("Vary", "Accept");
  if (res.ok && (markdown || raw) && !headers.get("Content-Type")?.startsWith("text/html")) {
    const type = markdown || raw?.endsWith(".md") ? "text/markdown" : "text/plain";
    headers.set("Content-Type", type + "; charset=utf-8");
  }
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
});

export { ProbeCoordinator };
export { ScanBudget } from "./probe-coordinator.ts";
export { ProbeRunner } from "./container.ts";
export default app;

import { getRandom } from "@cloudflare/containers";
import { type Context, Hono } from "hono";
import { z } from "zod";
import { ProbeContainer } from "./container.ts";
import { formatReportMarkdown } from "./markdown.ts";
import { buildMcpHandler } from "./mcp.ts";
import type { Env, ProbeReport } from "./types.ts";
import { type AppEnv, recordCheck, usageMiddleware } from "./usage.ts";
import { prefersMarkdown, problemResponse, validatePublicHost, validatePublicSSHTarget } from "./validation.ts";

const CACHE_TTL_SECONDS = 300; // 5-minute edge cache per target
const CONTAINER_POOL_SIZE = 2;

const postCheckSchema = z.object({
  host: z.string(),
  include_ssh: z.boolean().optional(),
  ssh: z.boolean().optional(),
  refresh: z.boolean().optional(),
  format: z.enum(["json", "md", "markdown"]).optional(),
});

const postSSHSchema = z.object({
  target: z.string().optional(),
  host: z.string().optional(),
  port: z.union([z.number().int(), z.string()]).optional(),
  refresh: z.boolean().optional(),
  format: z.enum(["json", "md", "markdown"]).optional(),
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

type WaitUntilCtx = { waitUntil(promise: Promise<unknown>): void };

type ProbeOptions =
  | { mode: "web"; host: string; includeSSH: boolean; refresh: boolean }
  | { mode: "ssh"; host: string; port: number; refresh: boolean };

type ProbeResult =
  | { ok: true; report: ProbeReport; cached: boolean }
  | { ok: false; status: number; slug: string; title: string; detail: string; retryAfter?: string };

// Runs a probe for any surface (API or MCP) and records the check in usage analytics.
async function executeProbe(c: Context<AppEnv>, opts: ProbeOptions): Promise<ProbeResult> {
  const started = Date.now();
  const res = await runProbe(c.env, c.executionCtx, new URL(c.req.url).origin, getClientIP(c.req.raw), opts);
  const durationMs = Date.now() - started;
  if (res.ok) {
    recordCheck(c, { mode: opts.mode, outcome: res.report.grade, cache: res.cached ? "HIT" : "MISS", status: 200, durationMs });
  } else {
    recordCheck(c, { mode: opts.mode, outcome: res.slug, cache: "", status: res.status, durationMs });
    if (res.status >= 500) {
      console.error(JSON.stringify({ event: "probe_failed", mode: opts.mode, status: res.status, slug: res.slug, detail: res.detail }));
    }
  }
  return res;
}

async function runProbe(
  env: Env,
  ctx: WaitUntilCtx,
  origin: string,
  clientIP: string,
  opts: ProbeOptions,
): Promise<ProbeResult> {
  // Use the Worker's real origin so Cloudflare's zone-scoped caches.default persists entries reliably.
  const cacheKeyUrl =
    opts.mode === "ssh"
      ? `${origin}/__cache/v2/ssh?host=${encodeURIComponent(opts.host)}&port=${opts.port}`
      : `${origin}/__cache/v2/check?host=${encodeURIComponent(opts.host)}&ssh=${opts.includeSSH ? "1" : "0"}`;
  const cacheReq = new Request(cacheKeyUrl, { method: "GET" });
  const edgeCache = caches.default;

  if (!opts.refresh) {
    const hit = await edgeCache.match(cacheReq);
    if (hit) {
      const report = (await hit.json()) as ProbeReport;
      return { ok: true, report, cached: true };
    }
  }

  // Enforce per-IP limit FIRST so a rate-limited IP cannot burn per-host tokens for legitimate users.
  const ipLimit = await env.CHECK_IP_LIMITER.limit({ key: clientIP });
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

  const targetKey = opts.mode === "ssh" ? `ssh:${opts.host}:${opts.port}` : opts.host;
  const hostLimit = await env.CHECK_HOST_LIMITER.limit({ key: targetKey });
  if (!hostLimit.success) {
    return {
      ok: false,
      status: 429,
      slug: "target-rate-limited",
      title: "Target Rate Limit Exceeded",
      detail: `Too many uncached scans for ${opts.host} (10 per minute). Omit refresh=true to read the cached result.`,
      retryAfter: "60",
    };
  }

  const container = await getRandom(env.PROBE_CONTAINER, CONTAINER_POOL_SIZE);
  const probePayload =
    opts.mode === "ssh"
      ? { mode: "ssh", host: opts.host, port: opts.port }
      : { host: opts.host, include_ssh: opts.includeSSH };
  let upstream: Response;
  try {
    upstream = await container.fetch("http://probe/probe", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(probePayload),
    });
  } catch (err) {
    return {
      ok: false,
      status: 502,
      slug: "probe-unavailable",
      title: "Probe Engine Unavailable",
      detail: err instanceof Error ? err.message : "Failed to contact probe container.",
    };
  }

  if (!upstream.ok) {
    const contentType = upstream.headers.get("content-type") ?? "";
    const retryAfter = upstream.headers.get("retry-after") ?? undefined;
    if (contentType.includes("json")) {
      try {
        const prob = (await upstream.json()) as { type?: string; title?: string; detail?: string };
        const slugMatch = typeof prob.type === "string" ? prob.type.match(/\/problems\/([a-z0-9-]+)$/) : null;
        return {
          ok: false,
          status: upstream.status >= 400 && upstream.status < 500 ? upstream.status : upstream.status === 503 ? 503 : 502,
          slug: slugMatch?.[1] ?? "probe-error",
          title: prob.title ?? "Probe Error",
          detail: prob.detail ?? `Probe returned HTTP ${upstream.status}`,
          retryAfter,
        };
      } catch {
        // fall through to generic error
      }
    } else {
      await upstream.body?.cancel();
    }
    return {
      ok: false,
      status: upstream.status >= 400 && upstream.status < 500 ? upstream.status : 502,
      slug: "probe-error",
      title: "Probe Error",
      detail: `Probe container returned HTTP ${upstream.status}.`,
      retryAfter,
    };
  }

  let report: ProbeReport;
  try {
    report = (await upstream.json()) as ProbeReport;
  } catch {
    return {
      ok: false,
      status: 502,
      slug: "probe-invalid-json",
      title: "Invalid Probe Response",
      detail: "Probe container returned malformed JSON.",
    };
  }

  // Store successful reachable results in Cloudflare edge cache for 5 minutes.
  const reachable = opts.mode === "ssh" ? Boolean(report.ssh?.reachable) : Boolean(report.tls?.reachable);
  if (reachable) {
    const toCache = new Response(JSON.stringify(report), {
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": `public, max-age=${CACHE_TTL_SECONDS}`,
      },
    });
    ctx.waitUntil(edgeCache.put(cacheReq, toCache));
  }

  return { ok: true, report, cached: false };
}

function getClientIP(req: Request): string {
  return req.headers.get("CF-Connecting-IP") ?? req.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ?? "unknown";
}

function formatProbeResponse(
  rawReq: Request,
  report: ProbeReport,
  cached: boolean,
  refresh: boolean,
  formatParam: string | undefined,
): Response {
  const reachable = report.mode === "ssh" ? Boolean(report.ssh?.reachable) : Boolean(report.tls?.reachable);
  // Never let browser or proxy caches store refresh=true requests or unreachable error reports.
  const cacheControl = refresh || !reachable ? "no-store" : `public, max-age=${CACHE_TTL_SECONDS}`;

  const wantMd = formatParam === "md" || formatParam === "markdown" || prefersMarkdown(rawReq.headers.get("Accept"));
  if (wantMd) {
    return new Response(formatReportMarkdown(report), {
      status: 200,
      headers: {
        "Content-Type": "text/markdown; charset=utf-8",
        "Cache-Control": cacheControl,
        "X-Cryptodoom-Cache": cached ? "HIT" : "MISS",
        Vary: "Accept",
      },
    });
  }

  return new Response(JSON.stringify(report), {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": cacheControl,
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
): Promise<Response> {
  const valid = validatePublicHost(rawHost);
  if (!valid.ok) {
    return problemResponse(valid.status, valid.slug, valid.title, valid.detail);
  }

  const result = await executeProbe(c, {
    mode: "web",
    host: valid.host,
    includeSSH,
    refresh,
  });

  if (!result.ok) {
    return problemResponse(
      result.status,
      result.slug,
      result.title,
      result.detail,
      result.retryAfter ? { "Retry-After": result.retryAfter } : undefined,
    );
  }

  return formatProbeResponse(c.req.raw, result.report, result.cached, refresh, formatParam);
}

async function handleSSHRequest(
  c: Context<AppEnv>,
  rawTarget: string | undefined,
  rawPort: number | string | undefined,
  refresh: boolean,
  formatParam: string | undefined,
): Promise<Response> {
  const valid = validatePublicSSHTarget(rawTarget, rawPort);
  if (!valid.ok) {
    return problemResponse(valid.status, valid.slug, valid.title, valid.detail);
  }

  const result = await executeProbe(c, {
    mode: "ssh",
    host: valid.host,
    port: valid.port,
    refresh,
  });

  if (!result.ok) {
    return problemResponse(
      result.status,
      result.slug,
      result.title,
      result.detail,
      result.retryAfter ? { "Retry-After": result.retryAfter } : undefined,
    );
  }

  return formatProbeResponse(c.req.raw, result.report, result.cached, refresh, formatParam);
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
        'Expected JSON object {"host": string, "include_ssh"?: boolean, "refresh"?: boolean, "format"?: "json"|"md"}.',
      );
    }
    const body = parsed.data;
    return handleCheckRequest(
      c,
      body.host,
      Boolean(body.include_ssh ?? body.ssh),
      Boolean(body.refresh),
      body.format,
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
        'Expected JSON object {"target": string, "port"?: number, "refresh"?: boolean, "format"?: "json"|"md"}.',
      );
    }
    const body = parsed.data;
    return handleSSHRequest(
      c,
      body.target ?? body.host,
      body.port,
      Boolean(body.refresh),
      body.format,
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
    async (opts) => {
      const res = await executeProbe(c, {
        mode: "web",
        ...opts,
      });
      if (!res.ok) {
        return { ok: false, status: res.status, detail: res.detail };
      }
      return { ok: true, report: res.report, cached: res.cached };
    },
    async (opts) => {
      const res = await executeProbe(c, {
        mode: "ssh",
        ...opts,
      });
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

export { ProbeContainer };
export default app;

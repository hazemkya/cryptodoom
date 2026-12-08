import type { Context, MiddlewareHandler } from "hono";
import type { Env } from "./types.ts";

// Usage analytics in the `cryptodoom_usage` Workers Analytics Engine dataset (3-month retention),
// queried by scripts/usage.mjs. No IP address, cookie, or checked hostname is stored here.
//
// Two kinds of row share one column layout, told apart by blob1:
//   * a request row for every Worker-served request (static CSS/JS/images never reach the Worker);
//   * a `probe` row for every readiness check that ran, written when the check finishes. Checks get
//     their own row because MCP returns a streaming response before its tool call has run.
//
//            request row                                probe row
//   index1   surface (sampling key)                     "probe"
//   blob1    surface: home | checker | guide | llms_txt | check_api | ssh_api | api_other | mcp | health | other
//                                                       "probe"
//   blob2    detail: guide slug, MCP method[:tool],     mode: web | ssh
//            or the path for other/api_other
//   blob3    format: html | markdown | json | problem | event-stream | text | other
//                                                       via: the request surface (check_api | ssh_api | mcp)
//   blob4    ""                                         outcome: grade, or problem slug when the check failed
//   blob5    ""                                         cache: HIT | MISS ("" when failed)
//   blob6    country (Cloudflare two-letter code)       same
//   blob7    user agent, truncated                      same
//   blob8    HTTP method                                same
//   blob9    Sec-Fetch-Site: sent by browsers, not by curl or agents ("same-origin" = the site's own UI)
//                                                       same
//   double1  HTTP status                                check status (200, or the problem status)
//   double2  ms until the response started             ms the check took

export type Surface =
  | "home"
  | "checker"
  | "guide"
  | "llms_txt"
  | "check_api"
  | "ssh_api"
  | "api_other"
  | "mcp"
  | "health"
  | "other";

export type AppEnv = { Bindings: Env; Variables: { surface: Surface } };

const MAX_BLOB = 256;
// MCP JSON-RPC requests are a few hundred bytes; larger or unsized bodies are not read twice.
const MAX_MCP_PEEK_BYTES = 64 * 1024;

export function classifyPath(pathname: string): { surface: Surface; detail: string } {
  if (pathname === "/") return { surface: "home", detail: "" };
  if (pathname === "/llms.txt") return { surface: "llms_txt", detail: "" };
  if (pathname === "/health") return { surface: "health", detail: "" };
  if (pathname === "/mcp") return { surface: "mcp", detail: "" };
  if (pathname === "/api/v1/check" || pathname === "/api/check") return { surface: "check_api", detail: "" };
  if (pathname === "/api/v1/ssh" || pathname === "/api/ssh") return { surface: "ssh_api", detail: "" };
  if (pathname.startsWith("/api/")) return { surface: "api_other", detail: pathname };
  if (pathname === "/checker" || pathname.startsWith("/checker/")) return { surface: "checker", detail: "" };

  // /guide, /guide/<slug>/ (HTML pages) and /guides/<slug>.md|.txt (raw files) are the same guides.
  const guide = pathname.match(/^\/guides?(?:\/([^/]*?))?(?:\.(?:md|txt))?\/?$/);
  if (guide) return { surface: "guide", detail: guide[1] || "index" };

  return { surface: "other", detail: pathname };
}

function formatOf(contentType: string | null): string {
  const ct = (contentType ?? "").toLowerCase();
  if (ct.includes("text/html")) return "html";
  if (ct.includes("text/markdown")) return "markdown";
  if (ct.includes("application/problem+json")) return "problem";
  if (ct.includes("json")) return "json";
  if (ct.includes("text/event-stream")) return "event-stream";
  if (ct.startsWith("text/")) return "text";
  return "other";
}

// Names the MCP JSON-RPC call ("initialize", "tools/list", "tools/call:check_domain", ...).
export async function describeMcpRequest(req: Request): Promise<string> {
  if (req.method !== "POST") return "";
  const length = Number(req.headers.get("Content-Length") ?? NaN);
  if (!(length <= MAX_MCP_PEEK_BYTES)) return "unparsed";
  let msg: unknown;
  try {
    msg = await req.clone().json();
  } catch {
    return "invalid-json";
  }
  const first = (Array.isArray(msg) ? msg[0] : msg) as { method?: unknown; params?: { name?: unknown } } | undefined;
  if (typeof first?.method !== "string") return "response";
  const tool = first.method === "tools/call" && typeof first.params?.name === "string" ? `:${first.params.name}` : "";
  return first.method + tool;
}

function write(c: Context<AppEnv>, index: string, blobs: string[], doubles: number[]): void {
  const req = c.req.raw;
  try {
    c.env.USAGE.writeDataPoint({
      indexes: [index],
      blobs: [
        ...blobs,
        String(req.cf?.country ?? ""),
        req.headers.get("User-Agent") ?? "",
        req.method,
        req.headers.get("Sec-Fetch-Site") ?? "",
      ].map((b) => b.slice(0, MAX_BLOB)),
      doubles,
    });
  } catch (err) {
    // Analytics must never break a response.
    console.error(JSON.stringify({ event: "usage_write_failed", error: String(err) }));
  }
}

export function recordCheck(
  c: Context<AppEnv>,
  check: { mode: "web" | "ssh"; outcome: string; cache: "HIT" | "MISS" | ""; status: number; durationMs: number },
): void {
  write(c, "probe", ["probe", check.mode, c.get("surface") ?? "", check.outcome, check.cache], [check.status, check.durationMs]);
}

export function usageMiddleware(): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const started = Date.now();
    const { surface, detail: pathDetail } = classifyPath(new URL(c.req.url).pathname);
    c.set("surface", surface);
    const detail = surface === "mcp" ? await describeMcpRequest(c.req.raw) : pathDetail;

    await next();

    write(
      c,
      surface,
      [surface, detail, formatOf(c.res.headers.get("Content-Type")), "", ""],
      [c.res.status, Date.now() - started],
    );
  };
}

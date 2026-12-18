import { parseAccept } from "hono/utils/accept";
import { parseIPv6Groups, canonicalIPv6 } from "../public/js/targets.js";
export { validatePublicHost, validatePublicSSHTarget, isAllowedHostedSSHPort } from "../public/js/targets.js";

/**
 * Key for per-client rate limits. IPv6 clients usually hold a whole /64 and can
 * rotate addresses inside it freely, so all addresses in one /64 share a key.
 */
export function rateLimitKey(ip: string): string {
  const groups = ip.includes(":") ? parseIPv6Groups(ip) : null;
  if (!groups) return ip;
  const canonical = canonicalIPv6(groups);
  if (!canonical.includes(":")) return canonical; // IPv4-mapped
  return `${canonicalIPv6([...groups.slice(0, 4), 0, 0, 0, 0])}/64`;
}

export function problemResponse(
  status: number,
  slug: string,
  title: string,
  detail: string,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = new Headers({
    "Content-Type": "application/problem+json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  return new Response(
    JSON.stringify({
      type: `https://cryptodoom.hazem.sa/problems/${slug}`,
      title,
      status,
      detail,
    }),
    { status, headers },
  );
}

/** Markdown is opt-in. Compare it against the representation this route serves by default. */
export function prefersMarkdown(header: string | null, fallback = "text/html"): boolean {
  if (!header) return false;
  const accepts = parseAccept(header.toLowerCase());
  const quality = (type: string) => accepts.find(entry => entry.type === type)?.q;
  const md = quality("text/markdown") ?? 0;
  const other = quality(fallback) ?? quality(fallback.split("/")[0] + "/*") ?? quality("*/*") ?? 0;
  return md > 0 && md >= other;
}

const SAFE_GUIDE_PATH_RE = /^\/(?:llms\.txt|guides\/[a-z0-9-]+\.(?:md|txt))$/;

export function normalizeGuidePath(input: string): string | null {
  let p = input.trim().replace(/^\/guide\/([a-z0-9-]+)\/?$/, "/guides/$1.md");
  if (!p) return "/llms.txt";
  if (!p.startsWith("/")) {
    p = p === "llms.txt" || p.startsWith("guides/") ? "/" + p : `/guides/${p}`;
  }
  if (!p.includes(".") && p.startsWith("/guides/")) {
    p += ".md";
  }
  return SAFE_GUIDE_PATH_RE.test(p) ? p : null;
}

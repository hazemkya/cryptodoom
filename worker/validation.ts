const HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

const BLOCKED_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".arpa",
  ".home.arpa",
  ".localdomain",
];

export type HostValidation =
  | { ok: true; host: string }
  | { ok: false; status: 400 | 422; slug: string; title: string; detail: string };

/**
 * Strictly validates and normalizes a public multi-label DNS hostname at the Worker edge
 * before waking a probe container. Mirrors probe.CleanHostname in Go.
 */
export function validatePublicHost(raw: string | null | undefined): HostValidation {
  let s = String(raw ?? "")
    .trim()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, "")
    .split(/[/?#]/)[0]
    .replace(/^.*@/, "")
    .toLowerCase()
    .replace(/\.+$/, "");

  if ((s.match(/:/g) || []).length === 1) {
    s = s.replace(/:\d+$/, "");
  }
  s = s.replace(/\.+$/, "");

  if (!s || s.length > 253) {
    return {
      ok: false,
      status: 400,
      slug: "invalid-host",
      title: "Invalid Hostname",
      detail: "Provide a valid public DNS hostname such as example.com.",
    };
  }

  if (s === "localhost" || BLOCKED_SUFFIXES.some((sfx) => s.endsWith(sfx))) {
    return {
      ok: false,
      status: 422,
      slug: "blocked-target",
      title: "Blocked Target",
      detail: `Reserved or local hostname "${s}" cannot be scanned from the hosted checker. Use the local cryptodoom CLI with --allow-private for internal services.`,
    };
  }

  if (/^\d+(?:\.\d+)+$/.test(s) || s.includes(":") || !HOSTNAME_RE.test(s)) {
    return {
      ok: false,
      status: 400,
      slug: "invalid-host",
      title: "Invalid Hostname",
      detail: `"${s}" is not a valid public multi-label DNS hostname (raw IPs and shell characters are rejected).`,
    };
  }

  return { ok: true, host: s };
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

/**
 * Returns true only when the client explicitly asks for text/markdown
 * with higher (or equal) preference over text/html.
 */
export function prefersMarkdown(acceptHeader: string | null): boolean {
  if (!acceptHeader) return false;
  const low = acceptHeader.toLowerCase();
  if (!low.includes("text/markdown")) return false;

  let mdQ = 0;
  let htmlQ = 0;
  for (const part of low.split(",")) {
    const [rawMedia, ...params] = part.trim().split(";");
    const media = rawMedia.trim();
    let q = 1;
    for (const p of params) {
      const m = p.trim().match(/^q=([0-9.]+)$/);
      if (m) q = Number.parseFloat(m[1]);
    }
    if (Number.isNaN(q)) q = 0;
    if (media === "text/markdown") mdQ = Math.max(mdQ, q);
    if (media === "text/html") htmlQ = Math.max(htmlQ, q);
  }
  return mdQ > 0 && mdQ >= htmlQ;
}

const SAFE_GUIDE_PATH_RE = /^\/(?:llms\.txt|guides\/[a-z0-9-]+\.(?:md|txt))$/;

export function normalizeGuidePath(input: string): string | null {
  let p = input.trim();
  if (!p) return "/llms.txt";
  if (!p.startsWith("/")) {
    p = p === "llms.txt" ? "/llms.txt" : `/guides/${p}`;
  }
  if (!p.includes(".") && p.startsWith("/guides/")) {
    p += ".md";
  }
  return SAFE_GUIDE_PATH_RE.test(p) ? p : null;
}

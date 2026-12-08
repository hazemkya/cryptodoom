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

export type SSHTargetValidation =
  | { ok: true; host: string; port: number }
  | { ok: false; status: 400 | 422; slug: string; title: string; detail: string };

export function isAllowedHostedSSHPort(port: number): boolean {
  return Number.isInteger(port) && (port === 22 || port === 443 || (port >= 1024 && port <= 65535));
}

function parseIPv4Octets(s: string): [number, number, number, number] | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0], nums[1], nums[2], nums[3]];
}

function isBlockedIPv4([a, b, c]: [number, number, number, number]): boolean {
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT / Tailscale
  if (a === 169 && b === 254) return true; // Link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918
  if (a === 192 && b === 168) return true; // RFC 1918
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 6to4 relay
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  return false;
}

function parseIPv6Groups(raw: string): number[] | null {
  if (!raw || raw.includes("%")) return null;
  const doubleColons = raw.split("::");
  if (doubleColons.length > 2) return null;

  const parseHalf = (half: string): number[] | null => {
    if (!half) return [];
    const tokens = half.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIPv4Octets(tok);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(tok)) return null;
        out.push(Number.parseInt(tok, 16));
      }
    }
    return out;
  };

  if (doubleColons.length === 1) {
    const groups = parseHalf(doubleColons[0]);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseHalf(doubleColons[0]);
  const right = parseHalf(doubleColons[1]);
  if (!left || !right || left.length + right.length >= 8) return null;
  const zeros = new Array<number>(8 - left.length - right.length).fill(0);
  return [...left, ...zeros, ...right];
}

/** RFC 5952 text form, so every spelling of one address maps to one target; IPv4-mapped becomes dotted IPv4. */
function canonicalIPv6(groups: number[]): string {
  if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
    return `${groups[6] >> 8}.${groups[6] & 0xff}.${groups[7] >> 8}.${groups[7] & 0xff}`;
  }
  let bestStart = -1;
  let bestLen = 1;
  for (let i = 0; i < 8; ) {
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j === i ? i + 1 : j;
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestStart < 0) return hex.join(":");
  return `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLen).join(":")}`;
}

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

function isBlockedIPv6(groups: number[]): boolean {
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups;
  // IPv4-mapped ::ffff:a.b.c.d
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return isBlockedIPv4([g6 >> 8, g6 & 0xff, g7 >> 8, g7 & 0xff]);
  }
  // Only allow public global unicast 2000::/3, excluding reserved sub-blocks
  if ((g0 & 0xe000) !== 0x2000) return true;
  if (g0 === 0x2001 && (g1 === 0x0db8 || g1 === 0x0000 || (g1 === 0x0002 && g2 === 0))) return true;
  if (g0 === 0x2002) return true;
  return false;
}

/**
 * Validates and normalizes a standalone public SSH target:
 * supports public DNS hostnames, public IPv4/IPv6 literals, optional ssh://,
 * optional user@, and optional :port (22, 443, or 1024-65535).
 */
export function validatePublicSSHTarget(
  rawTarget: string | null | undefined,
  explicitPort?: number | string | null,
): SSHTargetValidation {
  let s = String(rawTarget ?? "")
    .trim()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, "")
    .split(/[/?#]/)[0]
    .replace(/^.*@/, "")
    .toLowerCase()
    .trim();

  if (!s) {
    return {
      ok: false,
      status: 400,
      slug: "invalid-target",
      title: "Invalid SSH Target",
      detail: "Provide a public SSH hostname, public IP address, or host:port (for example github.com or ssh.example.com:2222).",
    };
  }

  let parsedPort: number | undefined;
  if (s.startsWith("[")) {
    const closeIdx = s.indexOf("]");
    if (closeIdx < 1) {
      return {
        ok: false,
        status: 400,
        slug: "invalid-target",
        title: "Invalid SSH Target",
        detail: `Malformed bracketed IPv6 target "${s}".`,
      };
    }
    const rest = s.slice(closeIdx + 1);
    s = s.slice(1, closeIdx);
    if (rest) {
      if (!/^:\d{1,5}$/.test(rest)) {
        return {
          ok: false,
          status: 400,
          slug: "invalid-port",
          title: "Invalid Port",
          detail: `Invalid port suffix "${rest}".`,
        };
      }
      parsedPort = Number.parseInt(rest.slice(1), 10);
    }
  } else if ((s.match(/:/g) || []).length === 1) {
    const [hostPart, portPart] = s.split(":");
    if (!/^\d{1,5}$/.test(portPart)) {
      return {
        ok: false,
        status: 400,
        slug: "invalid-port",
        title: "Invalid Port",
        detail: `Invalid port "${portPart}".`,
      };
    }
    s = hostPart;
    parsedPort = Number.parseInt(portPart, 10);
  }

  let port = parsedPort ?? 22;
  if (explicitPort !== undefined && explicitPort !== null && String(explicitPort).trim() !== "") {
    const rawPortStr = String(explicitPort).trim();
    if (!/^\d{1,5}$/.test(rawPortStr)) {
      return {
        ok: false,
        status: 400,
        slug: "invalid-port",
        title: "Invalid Port",
        detail: `Invalid port "${rawPortStr}".`,
      };
    }
    port = Number.parseInt(rawPortStr, 10);
  }

  if (!isAllowedHostedSSHPort(port)) {
    return {
      ok: false,
      status: 400,
      slug: "invalid-port",
      title: "Disallowed SSH Port",
      detail: `Hosted SSH checks allow port 22, 443, or 1024-65535 (got ${port}). Use the local cryptodoom CLI for other ports.`,
    };
  }

  s = s.replace(/\.+$/, "");
  if (!s || s.length > 253) {
    return {
      ok: false,
      status: 400,
      slug: "invalid-target",
      title: "Invalid SSH Target",
      detail: "Provide a valid public hostname or IP address.",
    };
  }

  // Public IPv4 literal
  if (/^\d+(?:\.\d+)+$/.test(s)) {
    const octets = parseIPv4Octets(s);
    if (!octets) {
      return {
        ok: false,
        status: 400,
        slug: "invalid-target",
        title: "Invalid IP Address",
        detail: `"${s}" is not a valid IPv4 address.`,
      };
    }
    if (isBlockedIPv4(octets)) {
      return {
        ok: false,
        status: 422,
        slug: "blocked-target",
        title: "Blocked Target",
        detail: `Private, loopback, link-local, or reserved IP "${s}" cannot be scanned from the hosted checker. Use the local cryptodoom CLI with --allow-private for internal SSH hosts.`,
      };
    }
    return { ok: true, host: octets.join("."), port };
  }

  // Public IPv6 literal
  if (s.includes(":")) {
    const groups = parseIPv6Groups(s);
    if (!groups) {
      return {
        ok: false,
        status: 400,
        slug: "invalid-target",
        title: "Invalid IP Address",
        detail: `"${s}" is not a valid IPv6 address.`,
      };
    }
    if (isBlockedIPv6(groups)) {
      return {
        ok: false,
        status: 422,
        slug: "blocked-target",
        title: "Blocked Target",
        detail: `Non-global or reserved IPv6 address "${s}" cannot be scanned from the hosted checker. Use the local cryptodoom CLI with --allow-private for internal SSH hosts.`,
      };
    }
    return { ok: true, host: canonicalIPv6(groups), port };
  }

  if (s === "localhost" || BLOCKED_SUFFIXES.some((sfx) => s.endsWith(sfx))) {
    return {
      ok: false,
      status: 422,
      slug: "blocked-target",
      title: "Blocked Target",
      detail: `Reserved or local hostname "${s}" cannot be scanned from the hosted checker. Use the local cryptodoom CLI with --allow-private for internal SSH hosts.`,
    };
  }

  if (!HOSTNAME_RE.test(s)) {
    return {
      ok: false,
      status: 400,
      slug: "invalid-target",
      title: "Invalid SSH Target",
      detail: `"${s}" is not a valid public DNS hostname or IP address.`,
    };
  }

  return { ok: true, host: s, port };
}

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

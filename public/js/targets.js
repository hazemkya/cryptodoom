// @ts-check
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

/** Use the platform's IDNA conversion before validating the ASCII name.
 * @param {string} name */
function dnsName(name) {
  if (/[^\x00-\x7f]/.test(name)) {
    if (/[\x00-\x20\\%]/.test(name)) return "";
    try { name = new URL("https://" + name).hostname; } catch { return ""; }
  }
  return name.replace(/\.+$/, "");
}

/** @param {string | null | undefined} raw */
function authorityOf(raw) {
  return String(raw ?? "").trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, "")
    .split(/[/?#]/)[0].replace(/^.*@/, "").toLowerCase();
}

/** Hosted Web checks always target HTTPS on 443. Never discard a different port.
 * @param {string | null | undefined} raw
 * @param {...(string | number | null | undefined)} ports
 * @returns {{ok: true, host: string, port: 443} | {ok: false, status: 400 | 422, slug: string, title: string, detail: string}}
 */
export function validatePublicHost(raw, ...ports) {
  const [name, suffix, extra] = authorityOf(raw).split(":");
  const host = dnsName(name);
  if (extra !== undefined || suffix === "" || ports.some(p => p != null && String(p).trim() === "") ||
      host.includes("[") || host.includes("]")) {
    return { ok: false, status: 400, slug: "invalid-host", title: "Invalid Hostname",
      detail: "Enter a public domain such as example.com. Web checks require a domain name." };
  }
  if ([suffix, ...ports].some(port => port != null && String(port).trim() !== "443")) {
    return { ok: false, status: 400, slug: "invalid-port", title: "Unsupported HTTPS port",
      detail: "Hosted Web checks use port 443. For other ports, use the local cryptodoom CLI." };
  }
  if (host === "localhost" || BLOCKED_SUFFIXES.some(s => host.endsWith(s))) {
    return { ok: false, status: 422, slug: "blocked-target", title: "Blocked Target",
      detail: "Use the local cryptodoom CLI with --allow-private for internal services." };
  }
  if (host.length > 253 || !HOSTNAME_RE.test(host) || /^\d+(?:\.\d+)+$/.test(host)) {
    return { ok: false, status: 400, slug: "invalid-host", title: "Invalid Hostname",
      detail: "Enter a public domain such as example.com." };
  }
  return { ok: true, host, port: 443 };
}

/** Keep the checker and Worker on one spelling per IPv6 target (RFC 5952).
 * IPv4-mapped addresses use dotted IPv4.
 * @param {number[]} groups
 */
export function canonicalIPv6(groups) {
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

/** @param {string} s */
function parseIPv4Octets(s) {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  const nums = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

/** @param {number[]} octets */
function isBlockedIPv4([a, b, c]) {
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  return false;
}

/** @param {string} raw */
export function parseIPv6Groups(raw) {
  if (!raw || raw.includes('%')) return null;
  const halves = raw.split('::');
  if (halves.length > 2) return null;
  /** @param {string} half */
  const parseHalf = (half) => {
    if (!half) return [];
    const tokens = half.split(':');
    const out = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes('.')) {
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
  if (halves.length === 1) {
    const groups = parseHalf(halves[0]);
    return groups && groups.length === 8 ? groups : null;
  }
  const left = parseHalf(halves[0]);
  const right = parseHalf(halves[1]);
  if (!left || !right || left.length + right.length >= 8) return null;
  return [...left, ...new Array(8 - left.length - right.length).fill(0), ...right];
}

/** @param {number[]} groups */
function isBlockedIPv6(groups) {
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups;
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return isBlockedIPv4([g6 >> 8, g6 & 0xff, g7 >> 8, g7 & 0xff]);
  }
  if ((g0 & 0xe000) !== 0x2000) return true;
  if (g0 === 0x2001 && (g1 === 0x0db8 || g1 === 0x0000 || (g1 === 0x0002 && g2 === 0))) return true;
  if (g0 === 0x2002) return true;
  return false;
}

/** @param {number} port */
export function isAllowedHostedSSHPort(port) {
  return Number.isInteger(port) && (port === 22 || port === 443 || (port >= 1024 && port <= 65535));
}

/** @param {string | null | undefined} raw
 * @param {number | string | null} [explicitPort]
 * @returns {{ok: true, host: string, port: number} | {ok: false, status: 400 | 422, slug: string, title: string, detail: string}} */
export function validatePublicSSHTarget(raw, explicitPort) {
  const invalid = /** @type {const} */ ({ ok: false, status: 400, slug: "invalid-target", title: "Invalid SSH Target",
    detail: "Enter a public SSH hostname, IP address or host:port." });
  const invalidPort = /** @type {const} */ ({ ok: false, status: 400, slug: "invalid-port", title: "Invalid Port",
    detail: "Hosted SSH checks allow port 22, 443 or 1024-65535." });
  const blocked = /** @type {const} */ ({ ok: false, status: 422, slug: "blocked-target", title: "Blocked Target",
    detail: "Use the local cryptodoom CLI with --allow-private for internal SSH services." });

  let name = authorityOf(raw);
  let suffix;
  if (name.startsWith("[")) {
    const match = name.match(/^\[([^\]]+)\](?::(\d{1,5}))?$/);
    if (!match || !match[1].includes(":")) return invalid;
    [, name, suffix] = match;
  } else if (name.indexOf(":") >= 0 && name.indexOf(":") === name.lastIndexOf(":")) {
    [name, suffix] = name.split(":");
    if (!/^\d{1,5}$/.test(suffix)) return invalidPort;
  }
  const rawPort = String(explicitPort ?? "").trim() || suffix || "22";
  const port = Number(rawPort);
  if (!/^\d{1,5}$/.test(rawPort) || !isAllowedHostedSSHPort(port)) return invalidPort;

  if (name.includes(":")) {
    const groups = parseIPv6Groups(name);
    if (!groups) return invalid;
    return isBlockedIPv6(groups) ? blocked : { ok: true, host: canonicalIPv6(groups), port };
  }
  const host = dnsName(name);
  if (!host || host.length > 253) return invalid;
  if (/^\d+(?:\.\d+)+$/.test(host)) {
    const octets = parseIPv4Octets(host);
    if (!octets) return invalid;
    return isBlockedIPv4(octets) ? blocked : { ok: true, host, port };
  }
  if (host === "localhost" || BLOCKED_SUFFIXES.some(s => host.endsWith(s))) return blocked;
  return HOSTNAME_RE.test(host) ? { ok: true, host, port } : invalid;
}

// @ts-check
import { evidenceMarkdown } from "./evidence.js";
import { ncaMarkdown } from "./nca.js";
/** @typedef {import("../../worker/types.ts").ProbeReport} ProbeReport */

/** @param {string | undefined} s */
function cleanInline(s, maxLen = 240) {
  if (!s) return "";
  return s.replace(/[\r\n\t\x00-\x1f\x7f]+/g, " ").trim().slice(0, maxLen);
}

/** @param {ProbeReport["tls"]["classical_tls12"]} handshake */
function tlsAlgorithms(handshake) {
  return handshake ? ` (${cleanInline(handshake.negotiated_group, 48)}, ${cleanInline(handshake.cipher_suite, 80)})` : "";
}

/** The API, MCP and browser downloads render the same observation.
 * @param {import("../../worker/nca.ts").ReportView} r */
export function formatReportMarkdown(r) {
  if ("nca_target" in r) return ncaMarkdown(r);
  const ssh = r.mode === "ssh";
  const host = cleanInline(r.host, 253);
  const target = r.port && r.port !== (ssh ? 22 : 443) ? `${host.includes(":") ? `[${host}]` : host}:${r.port}` : host;
  const lines = [
    `# Post-Quantum ${ssh ? "SSH" : "Readiness"} Check: ${target}`,
    "",
    r.grade
      ? `- **Grade:** ${cleanInline(r.grade, 8)} (${r.score} / 100), ${cleanInline(r.status_label, 60)}`
      : `- **Status:** ${cleanInline(r.status_label, 60)} (ungraded)`,
    `- **Verdict:** ${cleanInline(r.verdict, 320)}`,
    `- **Checked at:** ${cleanInline(r.checked_at, 40)} (${r.duration_ms} ms)`,
  ];

  if (ssh ? r.ssh?.negotiated_kex : r.tls.reachable) {
    const { traffic_encryption, certificate_chain } = r.breakdown;
    for (const [part, label] of /** @type {const} */ ([
      [traffic_encryption, ssh ? "Key exchange" : "Traffic encryption"],
      [certificate_chain, ssh ? "Host keys and hygiene" : "Certificate chain"],
    ])) {
      const points = r.grade ? `${part.score} / ${part.max}. ` : "";
      if (points || part.detail) lines.push(`- **${cleanInline(part.label, 40) || label}:** ${points}${cleanInline(part.detail, 320)}`);
    }
  }

  if (!ssh) appendWebSummary(lines, r);
  if (ssh || r.ssh?.checked) appendSSHSummary(lines, r.ssh, ssh ? r.port : 22);

  lines.push(...evidenceMarkdown(r));
  const profiles = Object.entries(r.compliance_profiles ?? {}).filter(([key]) => !key.startsWith("nca_"));
  if (profiles.length) {
    lines.push("", "## Compliance profiles", "");
    for (const [key, profile] of profiles) lines.push(`- **${key}** — ${profile.status.replaceAll("_", " ")}. ${profile.summary}`);
  }

  if (r.findings?.length) {
    lines.push("", "## Findings", "");
    for (const f of r.findings) {
      lines.push(`- **[${cleanInline(f.label, 32).toUpperCase()} | ${cleanInline(f.impact, 32)}] ${cleanInline(f.title, 180)}:** ${cleanInline(f.detail, 400)}`);
    }
  }

  if (r.openssl_verify_commands?.length) {
    lines.push("", `## Independent ${ssh ? "OpenSSH 10.0+" : "OpenSSL 3.5+"} Verification`, "", "```sh", ...r.openssl_verify_commands.map((cmd) => cleanInline(cmd, 768)), "```");
  }

  const guide = ssh ? " and https://cryptodoom.hazem.sa/guides/ssh-openssh-and-libs-pqc.md" : "";
  lines.push(
    "",
    "## Recommended Agent Action",
    "",
    `Read https://cryptodoom.hazem.sa/llms.txt${guide}, then ${cleanInline(r.fix_goal, 1600)} on ${target}.`,
    "",
    "For Saudi NCS-2:2026 use `nca=moderate`, `nca=advanced` or `nca=both`.",
    "",
  );
  return lines.join("\n");
}

/** @param {string[]} lines @param {ProbeReport} r */
function appendWebSummary(lines, r) {
  const tls = r.tls;
  const timedOut = new Set(tls.inconclusive_checks ?? []);
  /** @param {string} id @param {boolean} yes @param {string} yesText @param {string} noText */
  const state = (id, yes, yesText, noText) =>
    timedOut.has(id) ? "UNKNOWN (timed out)" : yes ? yesText : noText;

  lines.push("", "## TLS & Protocol Summary", "");
  if (!tls.reachable) {
    lines.push("- **TLS:** No completed handshake. Fallback and legacy protocol checks are unconfirmed.");
  } else {
    lines.push(
      `- **Protocol / Cipher:** ${cleanInline(tls.protocol, 32) || "unknown"} / ${cleanInline(tls.cipher_suite, 80) || "n/a"}`,
      `- **${tls.used_classical_fallback ? "Fallback group (default failed)" : "Negotiated group"}:** ${cleanInline(tls.negotiated_group, 48) || "none"} ${tls.negotiated_group_id ? `(${cleanInline(tls.negotiated_group_id, 16)})` : ""}`.trim(),
      `- **Classical TLS 1.3 fallback:** ${tls.protocol === "TLSv1.2" && !tls.classical_tls13_fallback_ok && !timedOut.has("classical_tls13_fallback") ? "N/A (TLS 1.2 negotiated)" : state("classical_tls13_fallback", tls.classical_tls13_fallback_ok, "OK" + tlsAlgorithms(tls.classical_tls13_fallback), "FAILED")}`,
      `- **Legacy hygiene:** TLS 1.0=${state("tls10", tls.tls10_accepted, "ACCEPTED", "off")}, TLS 1.1=${state("tls11", tls.tls11_accepted, "ACCEPTED", "off")}, Static RSA=${state("static_rsa", tls.static_rsa_accepted, "ACCEPTED", "off")}, Large ClientHello failure=${state("pq_clienthello_drop", tls.middlebox_mtu_drop, "observed (cause unconfirmed)", "not observed")}`,
    );
    if (tls.protocol !== "TLSv1.2" && tls.classical_tls12 && !timedOut.has("classical_tls12")) {
      lines.push(`- **Classical TLS 1.2:** Accepted${tlsAlgorithms(tls.classical_tls12)}`);
    }
  }

  if (timedOut.size) {
    lines.push(`- **Unconfirmed checks (timed out):** ${[...timedOut].map((id) => cleanInline(id, 48)).join(", ")}. Re-run with refresh=true.`);
  }
  if (tls.cdn_edge_only && tls.edge_provider) {
    lines.push(`- **CDN edge caveat:** ${cleanInline(tls.edge_provider, 60)} edge detected. Verify origin and internal services separately.`);
  }

  const { http3, email_mx, oidc, dnssec } = r;
  if (http3?.advertised) {
    const fallback = http3.classical_fallback_inconclusive ? "unknown" : `${http3.classical_fallback_ok}${tlsAlgorithms(http3.classical_fallback)}`;
    lines.push(http3.reachable
      ? `- **HTTP/3 (QUIC):** ${http3.error ? "default unconfirmed, fallback " : ""}group=${cleanInline(http3.negotiated_group, 48) || "none"}, pq=${http3.is_pq_hybrid}, classical_fallback=${fallback}`
      : "- **HTTP/3 (QUIC):** Handshake unconfirmed.");
  }
  if (email_mx?.port_25_blocked) {
    lines.push("- **Email MX:** Port 25 timed out. STARTTLS unconfirmed. Verify from a network with mail access.");
  } else if (email_mx?.error) {
    lines.push("- **Email MX:** Lookup unconfirmed.");
  } else if (email_mx?.hosts?.length) {
    const summary = email_mx.hosts.map((h) => {
      const host = cleanInline(h.host, 120);
      if (h.error || !h.reachable) return `${host} (STARTTLS unconfirmed)`;
      if (!h.starttls) return `${host} (STARTTLS not offered)`;
      return `${host} (STARTTLS=true, group=${cleanInline(h.negotiated_group, 48) || "none"}, pq=${h.is_pq_hybrid}${h.has_p256_ca ? ", P-256 CA" : ""})`;
    });
    lines.push(`- **Email MX:** ${summary.join("; ")}${email_mx.mta_sts_found ? ` | MTA-STS: ${cleanInline(email_mx.mta_sts_mode, 20)}` : ""}`);
  }
  if ((oidc?.error || oidc?.discovered) && !oidc.key_algorithms?.length) {
    lines.push("- **OIDC / JWKS:** Signing keys unconfirmed.");
  } else if (oidc?.discovered) {
    lines.push(`- **OIDC / JWKS:** ${cleanInline(oidc.jwks_uri)} | pq_jwk=${oidc.has_pq_jwk ? "true" : oidc.unconfirmed_keys ? "unconfirmed" : "false"} | algorithms=${oidc.key_algorithms?.map((a) => cleanInline(a, 60)).join(", ")}${oidc.unconfirmed_keys ? " · unconfirmed keys: " + oidc.unconfirmed_keys : ""}`);
  }
  if (dnssec?.checked) {
    lines.push(dnssec.error
      ? "- **DNSSEC:** Lookup unconfirmed."
      : `- **DNSSEC:** signed=${dnssec.signed}, validated_ad=${dnssec.validated_ad}, algorithms=${(dnssec.algorithms ?? []).map((a) => cleanInline(a, 48)).join(", ") || "none"}, tlsa_pins=${dnssec.has_tlsa_pins}`);
  }
}

/** @param {string[]} lines @param {ProbeReport["ssh"]} s @param {number} port */
function appendSSHSummary(lines, s, port) {
  lines.push(
    "",
    `## SSH Handshake Summary (port ${port})`,
    "",
    `- **Reachable:** ${s?.reachable ? "yes" : "no"}${s?.error ? ` (${cleanInline(s.error, 160)})` : ""}`,
    `- **Banner:** ${cleanInline(s?.banner, 120) || "n/a"}`,
  );
  if (s?.negotiated_kex) {
    const fallback = s.classical_fallback_inconclusive ? "UNKNOWN (timed out)" : s.classical_fallback_ok ? "OK" : "FAILED";
    const fallbackKex = s.classical_fallback?.negotiated_kex;
    lines.push(
      `- **Negotiated KEX:** ${cleanInline(s.negotiated_kex, 80)} (pq=${s.is_pq_kex})`,
      `- **Host key algorithm:** ${s.host_key_algorithm ? `${cleanInline(s.host_key_algorithm, 80)} (pq=${s.is_pq_host_key})` : "unknown"}`,
      `- **Classical KEX fallback:** ${fallback}${fallbackKex ? ` (${cleanInline(fallbackKex, 80)})` : ""}`,
    );
  } else {
    lines.push("- **SSH:** No completed key exchange. Host key and fallback are unconfirmed.");
  }

  if (s?.weak_algorithms?.length) {
    lines.push(`- **Weak algorithms:** ${s.weak_algorithms.map((a) => cleanInline(a, 64)).join(", ")}`);
  }
  if (s?.legacy_experimental_drafts?.length) {
    lines.push(`- **Deprecated experimental drafts:** ${s.legacy_experimental_drafts.map((a) => cleanInline(a, 64)).join(", ")}`);
  }
}

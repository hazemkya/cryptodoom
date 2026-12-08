import type { ProbeReport } from "./types.ts";

function cleanInline(s: string | undefined, maxLen = 240): string {
  if (!s) return "";
  return s.replace(/[\r\n\t\x00-\x1f\x7f]+/g, " ").trim().slice(0, maxLen);
}

/**
 * Formats a ProbeReport into concise, agent-ready Markdown for Accept: text/markdown
 * and MCP tool outputs.
 */
export function formatReportMarkdown(r: ProbeReport): string {
  if (r.mode === "ssh") {
    return formatSSHReportMarkdown(r);
  }

  // Checks that timed out twice carry no information; say so instead of printing their default.
  const timedOut = new Set(r.tls.inconclusive_checks ?? []);
  const state = (id: string, yes: boolean, yesText: string, noText: string) =>
    timedOut.has(id) ? "UNKNOWN (timed out)" : yes ? yesText : noText;

  const lines: string[] = [
    `# Post-Quantum Readiness Check: ${cleanInline(r.host)}`,
    "",
    `- **Grade:** ${cleanInline(r.grade, 8)} (${r.score} / 100), ${cleanInline(r.status_label, 60)}`,
    `- **Verdict:** ${cleanInline(r.verdict, 320)}`,
    `- **Checked at:** ${cleanInline(r.checked_at, 40)} (${r.duration_ms} ms)`,
    `- **Traffic encryption:** ${r.breakdown.traffic_encryption.score} / ${r.breakdown.traffic_encryption.max}. ${cleanInline(r.breakdown.traffic_encryption.detail, 320)}`,
    `- **Certificate chain:** ${r.breakdown.certificate_chain.score} / ${r.breakdown.certificate_chain.max}. ${cleanInline(r.breakdown.certificate_chain.detail, 320)}`,
    "",
    "## TLS 1.3 & Protocol Summary",
    "",
    `- **Protocol / Cipher:** ${cleanInline(r.tls.protocol, 32) || "unreachable"} / ${cleanInline(r.tls.cipher_suite, 80) || "n/a"}`,
    `- **Negotiated group:** ${cleanInline(r.tls.negotiated_group, 48) || "none"} ${r.tls.negotiated_group_id ? `(${cleanInline(r.tls.negotiated_group_id, 16)})` : ""}`.trim(),
    `- **Classical TLS 1.3 fallback:** ${state("classical_tls13_fallback", r.tls.classical_tls13_fallback_ok, "OK", "FAILED")}`,
    `- **Legacy hygiene:** TLS 1.0=${state("tls10", r.tls.tls10_accepted, "ACCEPTED", "off")}, TLS 1.1=${state("tls11", r.tls.tls11_accepted, "ACCEPTED", "off")}, Static RSA=${state("static_rsa", r.tls.static_rsa_accepted, "ACCEPTED", "off")}, Middlebox MTU drop=${state("pq_clienthello_drop", r.tls.middlebox_mtu_drop, "DETECTED", "no")}`,
  ];

  if (timedOut.size > 0) {
    lines.push(
      `- **Not confirmed (timed out twice, not scored):** ${[...timedOut].map((id) => cleanInline(id, 48)).join(", ")}. Re-run with refresh=true.`,
    );
  }

  if (r.tls.cdn_edge_only && r.tls.edge_provider) {
    lines.push(`- **CDN edge caveat:** ${cleanInline(r.tls.edge_provider, 60)} edge detected. Verify origin and internal services separately.`);
  }

  if (r.http3?.advertised) {
    lines.push(
      `- **HTTP/3 (QUIC):** reachable=${r.http3.reachable}, group=${cleanInline(r.http3.negotiated_group, 48) || "none"}, pq=${r.http3.is_pq_hybrid}, classical_fallback=${r.http3.classical_fallback_ok}`,
    );
  }
  if (r.email_mx?.checked && r.email_mx.hosts && r.email_mx.hosts.length > 0) {
    const summary = r.email_mx.hosts
      .map((h) => `${cleanInline(h.host, 120)} (STARTTLS=${h.starttls}, group=${cleanInline(h.negotiated_group, 48) || "none"}, pq=${h.is_pq_hybrid})`)
      .join("; ");
    lines.push(`- **Email MX:** ${summary}${r.email_mx.mta_sts_found ? ` | MTA-STS: ${cleanInline(r.email_mx.mta_sts_mode, 20)}` : ""}`);
  }
  if (r.ssh?.checked) {
    lines.push(
      `- **SSH (port 22):** reachable=${r.ssh.reachable}, kex=${cleanInline(r.ssh.negotiated_kex, 64) || "none"}, pq_kex=${r.ssh.is_pq_kex}, host_key=${cleanInline(r.ssh.host_key_algorithm, 64) || "none"}, classical_fallback=${r.ssh.classical_fallback_ok}`,
    );
  }
  if (r.oidc?.discovered) {
    lines.push(
      `- **OIDC / JWKS:** ${cleanInline(r.oidc.jwks_uri, 240)} | pq_jwk=${r.oidc.has_pq_jwk} | algorithms=${(r.oidc.key_algorithms ?? []).map((a) => cleanInline(a, 60)).join(", ") || "none"}`,
    );
  }
  if (r.dnssec?.checked) {
    lines.push(
      `- **DNSSEC:** signed=${r.dnssec.signed}, validated_ad=${r.dnssec.validated_ad}, algorithms=${(r.dnssec.algorithms ?? []).map((a) => cleanInline(a, 48)).join(", ") || "none"}, tlsa_pins=${r.dnssec.has_tlsa_pins}`,
    );
  }

  if (r.findings.length > 0) {
    lines.push("", "## Findings", "");
    for (const f of r.findings) {
      lines.push(`- **[${cleanInline(f.label, 32).toUpperCase()} | ${cleanInline(f.impact, 32)}] ${cleanInline(f.title, 180)}:** ${cleanInline(f.detail, 400)}`);
    }
  }

  if (r.openssl_verify_commands.length > 0) {
    lines.push("", "## Independent OpenSSL 3.5+ Verification", "", "```sh", ...r.openssl_verify_commands.map((cmd) => cleanInline(cmd, 240)), "```");
  }

  lines.push(
    "",
    "## Recommended Agent Action",
    "",
    `Read https://cryptodoom.hazem.sa/llms.txt and ${cleanInline(r.fix_goal, 300)} on ${cleanInline(r.host, 253)}.`,
  );

  return lines.join("\n") + "\n";
}

function formatSSHReportMarkdown(r: ProbeReport): string {
  const targetDisplay = r.port && r.port !== 22 ? `${cleanInline(r.host)}:${r.port}` : cleanInline(r.host);
  const s = r.ssh;
  const kexLabel = cleanInline(r.breakdown.traffic_encryption.label, 40) || "Key exchange";
  const hostKeyLabel = cleanInline(r.breakdown.certificate_chain.label, 40) || "Host keys and hygiene";

  const lines: string[] = [
    `# Post-Quantum SSH Check: ${targetDisplay}`,
    "",
    `- **Grade:** ${cleanInline(r.grade, 8)} (${r.score} / 100), ${cleanInline(r.status_label, 60)}`,
    `- **Verdict:** ${cleanInline(r.verdict, 320)}`,
    `- **Checked at:** ${cleanInline(r.checked_at, 40)} (${r.duration_ms} ms)`,
    `- **${kexLabel}:** ${r.breakdown.traffic_encryption.score} / ${r.breakdown.traffic_encryption.max}. ${cleanInline(r.breakdown.traffic_encryption.detail, 320)}`,
    `- **${hostKeyLabel}:** ${r.breakdown.certificate_chain.score} / ${r.breakdown.certificate_chain.max}. ${cleanInline(r.breakdown.certificate_chain.detail, 320)}`,
    "",
    "## SSH Handshake Summary",
    "",
    `- **Target:** ${cleanInline(r.host)} (port ${r.port || 22})`,
    `- **Reachable:** ${s?.reachable ? "yes" : "no"}${s?.error ? ` (${cleanInline(s.error, 160)})` : ""}`,
    `- **Banner:** ${cleanInline(s?.banner, 120) || "n/a"}`,
    `- **Negotiated KEX:** ${cleanInline(s?.negotiated_kex, 80) || "none"} (pq=${Boolean(s?.is_pq_kex)})`,
    `- **Host key algorithm:** ${cleanInline(s?.host_key_algorithm, 80) || "none"} (pq=${Boolean(s?.is_pq_host_key)})`,
    `- **Classical KEX fallback:** ${s?.classical_fallback_ok ? "OK" : "FAILED"}`,
  ];

  if (s?.advertised_kex && s.advertised_kex.length > 0) {
    lines.push(`- **Advertised KEX:** ${s.advertised_kex.map((a) => cleanInline(a, 64)).join(", ")}`);
  }
  if (s?.advertised_host_keys && s.advertised_host_keys.length > 0) {
    lines.push(`- **Advertised host keys:** ${s.advertised_host_keys.map((a) => cleanInline(a, 64)).join(", ")}`);
  }
  if (s?.weak_algorithms && s.weak_algorithms.length > 0) {
    lines.push(`- **Weak algorithms:** ${s.weak_algorithms.map((a) => cleanInline(a, 64)).join(", ")}`);
  }
  if (s?.legacy_experimental_drafts && s.legacy_experimental_drafts.length > 0) {
    lines.push(`- **Deprecated experimental drafts:** ${s.legacy_experimental_drafts.map((a) => cleanInline(a, 64)).join(", ")}`);
  }

  if (r.findings.length > 0) {
    lines.push("", "## Findings", "");
    for (const f of r.findings) {
      lines.push(`- **[${cleanInline(f.label, 32).toUpperCase()} | ${cleanInline(f.impact, 32)}] ${cleanInline(f.title, 180)}:** ${cleanInline(f.detail, 400)}`);
    }
  }

  if (r.openssl_verify_commands.length > 0) {
    lines.push("", "## Independent OpenSSH 10.0+ Verification", "", "```sh", ...r.openssl_verify_commands.map((cmd) => cleanInline(cmd, 240)), "```");
  }

  lines.push(
    "",
    "## Recommended Agent Action",
    "",
    `Read https://cryptodoom.hazem.sa/llms.txt and https://cryptodoom.hazem.sa/guides/ssh-openssh-and-libs-pqc.md, then ${cleanInline(r.fix_goal, 300)} on ${targetDisplay}.`,
  );

  return lines.join("\n") + "\n";
}

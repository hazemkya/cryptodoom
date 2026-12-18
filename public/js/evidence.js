// @ts-check
/** The same observations back the technical disclosure and both Markdown views.
 * @param {Partial<import("../../worker/types.ts").ProbeReport>} report
 * @returns {string[][]}
 */
export function evidenceRows({ mode, tls, certificates, ssh }) {
  const rows = [];
  if (mode !== "ssh") {
    for (const ip of tls?.ip_results ?? []) {
      const result = [ip.protocol, ip.negotiated_group, ip.cipher_suite].filter(Boolean).join(" · ");
      rows.push([ip.ip + (ip.primary ? " (primary)" : ""), ip.reachable && result ? result : "Handshake unconfirmed"]);
    }
    for (const group of tls?.supported_pq_groups ?? []) {
      const pending = group.inconclusive || tls?.inconclusive_checks?.includes("pq_group:" + group.name);
      rows.push([group.name, pending ? "Unconfirmed" : group.supported ? "Supported" : "Not negotiated"]);
    }
    /** @param {string} path @param {import("../../worker/types.ts").ProbeReport["certificates"]["chain"]} chain */
    function addChain(path, chain) {
      chain?.forEach((cert, i) => {
        const label = path + " " + (i + 1) + " · " + cert.role;
        const key = cert.key_bits_or_curve || cert.public_key_algorithm;
        rows.push([label, [cert.subject || "Unnamed", "issuer " + (cert.issuer || "unknown"), key, cert.signature_algorithm].filter(Boolean).join(" · ")]);
      });
    }
    addChain("Certificate", certificates?.chain ?? (certificates?.leaf && [certificates.leaf]));
    certificates?.alternate_chains?.forEach((chain, i) => addChain("Alternate " + (i + 1) + " ·", chain));
    addChain("Presented", certificates?.presented_chain);
  }
  if (ssh?.advertised_kex?.length) rows.push(["Advertised KEX", ssh.advertised_kex.join(", ")]);
  if (ssh?.advertised_host_keys?.length) rows.push(["Advertised host keys", ssh.advertised_host_keys.join(", ")]);
  if (ssh?.read_cipher || ssh?.write_cipher) rows.push(["SSH ciphers (read / write)", [ssh.read_cipher || "unknown", ssh.write_cipher || "unknown"].join(" / ")]);
  return rows;
}

/** Keep certificate names and other remote labels inside a single code span.
 * @param {Parameters<typeof evidenceRows>[0]} report */
export function evidenceMarkdown(report) {
  /** @param {string} value */
  const literal = value => "`" + value.replace(/[\x00-\x1f\x7f]+/g, " ").replaceAll("`", "'") + "`";
  const rows = evidenceRows(report);
  return rows.length ? ["", "## Observed evidence", "", ...rows.map(([label, value]) => "- **" + label + ":** " + literal(value))] : [];
}

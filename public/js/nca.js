// @ts-check
// Worker responses and browser downloads share the same immutable report view.
/** @typedef {import("../../worker/types.ts").ProbeReport} ProbeReport */
/** @typedef {import("../../worker/nca.ts").NCAAssessment} NCAAssessment */

// Invalidate stored evidence and policy results without resetting per-target counters.
/** @param {ProbeReport} r
 * @returns {r is ProbeReport & { nca: NCAAssessment }} */
export function isCurrentReport(r) {
  const a = r.nca;
  if (r.schema_version !== "1.1" || a?.edition !== "NCS-2:2026" || a.revision !== 3
    || !r.compliance_profiles?.nca_moderate || !r.compliance_profiles.nca_advanced
    || !Array.isArray(a.checks) || !a.checks.length || !Array.isArray(a.groups)) return false;
  // A broken index could hide a failed observation in every rendered view.
  const seen = new Set();
  for (const group of a.groups) {
    if (!group?.owner || !group.issue || !Array.isArray(group.checks) || !group.checks.length) return false;
    for (const i of group.checks) {
      if (!Number.isInteger(i) || !a.checks[i] || seen.has(i)) return false;
      seen.add(i);
    }
  }
  return seen.size === a.checks.length;
}

/** Only completed checks qualify for the normal cache lifetime.
 * @param {ProbeReport} r */
export function hasCompleteHandshake(r, includeSSH = false) {
  if (r.status === "incomplete") return false;
  if (r.mode !== "ssh" && (!r.tls?.reachable || r.tls.inconclusive_checks?.length)) return false;
  if (r.mode === "ssh" || includeSSH || r.ssh?.checked) {
    return !!r.ssh?.negotiated_kex && !r.ssh.classical_fallback_inconclusive;
  }
  return true;
}

export const staleAssessment = "The current NCA assessment is unavailable. Retry in a few seconds.";

// Select a view only after shared work finishes. Keep general migration advice out of NCA results.
/** @param {ProbeReport} r
 * @param {"moderate"|"advanced"|"both"} [target] */
export function reportView(r, target) {
  if (!target) return r;
  if (!isCurrentReport(r)) return undefined;
  const { schema_version, host, port, mode = "web", checked_at, nca } = r;
  const { nca_moderate, nca_advanced } = r.compliance_profiles;
  return {
    schema_version, host, port, mode, checked_at, nca_target: target,
    compliance_profiles: { nca_moderate, nca_advanced }, nca,
  };
}

export const labels = { moderate: "Moderate", advanced: "Advanced" };

/** @param {"moderate"|"advanced"|"both"} target
 * @returns {("moderate"|"advanced")[]} */
export function selectedLevels(target) {
  return target === "both" ? ["moderate", "advanced"] : [target];
}

/** @param {NCAAssessment} assessment
 * @param {ReturnType<typeof selectedLevels>} levels */
export function evidenceGroups(assessment, levels) {
  const priority = ["fail", "inconclusive", "not_assessed", "review", "not_applicable", "pass"];
  return assessment.groups.map(({ owner, issue, checks }) => {
    const members = checks.map(i => assessment.checks[i]);
    const states = levels.map(level => {
      const status = priority.find(s => members.some(c => c[level] === s)) ?? "inconclusive";
      return { level, status };
    });
    const rank = Math.min(...states.map(s => priority.indexOf(s.status)));
    const actions = [...new Set(members.map(c => c.action))];
    return { owner, issue, members, states, rank, actions };
  }).sort((a, b) => a.rank - b.rank);
}

/** @param {Exclude<ReturnType<typeof reportView>, ProbeReport | undefined>} r */
export function ncaMarkdown(r) {
  const levels = selectedLevels(r.nca_target);
  const host = r.host.includes(":") ? `[${r.host}]` : r.host;
  const lines = [
    `# Saudi NCA ${r.nca.edition} · ${r.mode.toUpperCase()} ${host}:${r.port}`,
    "",
    `Checked ${r.checked_at} · Policy revision ${r.nca.revision}`,
    "",
    r.nca.scope,
    "",
    ...levels.map((level) => `- **${labels[level]}** — ${r.compliance_profiles[`nca_${level}`].summary}`),
    "",
  ];
  for (const { owner, issue, members, actions } of evidenceGroups(r.nca, levels)) {
    lines.push(`## ${issue} — ${owner}`, "");
    for (const check of members) {
      const states = levels.map((level) => `${labels[level]} ${check[level].replaceAll("_", " ")}`);
      const observed = check.observed.replace(/[\x00-\x1f\x7f]+/g, " ").trim().replaceAll("`", "'");
      lines.push(`- **§${check.clause} · ${check.item}** — ${states.join(" · ")} — \`${observed}\``);
    }
    lines.push("", ...actions, "");
  }
  return [...lines, "[NCA guide and owner checklist](https://cryptodoom.hazem.sa/guides/nca.md)", ""].join("\n");
}

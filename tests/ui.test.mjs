import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import zlib from "node:zlib";
import { decodeSkullPoints } from "../public/js/ossuary-gl.js";
import { buildFixPrompt, buildProtocolRows, cleanHostname, cleanSSHTarget } from "../public/js/site.js";
import { evidenceGroups, ncaMarkdown, reportView } from "../public/js/nca.js";

const guidePaths = fs.readdirSync("public/guides").filter(name => name.endsWith(".md")).map(name => "/guides/" + name).sort();

test("missing protocol evidence stays unconfirmed", () => {
  const failure = {checked: true, error: "timeout"};
  const rows = buildProtocolRows({
    email_mx: failure, dnssec: failure, oidc: {...failure, discovered: true},
    ssh: {...failure, reachable: true, banner: "SSH-2.0-test"},
  });
  assert.equal(rows.length, 4);
  for (const row of rows) {
    assert.match(row.text, /unconfirmed/);
    assert.equal(row.tone, "muted");
  }
  const [mail] = buildProtocolRows({email_mx: {checked: true, hosts: [{host: "mx.example", ...failure}]}});
  assert.match(mail.text, /STARTTLS unconfirmed/);
  const [ssh] = buildProtocolRows({ssh: {checked: true, reachable: true, negotiated_kex: "mlkem768x25519-sha256", classical_fallback_inconclusive: true}});
  assert.match(ssh.text, /fallback unconfirmed/);
});

test("protocol rows reserve pass for complete HTTP/3 fallback and consistent mail hosts", () => {
  const http3 = { advertised: true, reachable: true, is_pq_hybrid: true, classical_fallback_ok: false };
  const mx = {host: "mail.example", reachable: true, starttls: true, is_pq_hybrid: true};
  const rows = other => buildProtocolRows({http3, email_mx: {checked: true, hosts: [mx, {...mx, ...other}]}});
  const [quic, mail] = rows({starttls: false, is_pq_hybrid: false});
  assert.equal(quic.tone, "warn");
  assert.match(quic.text, /fallback failed/);
  assert.equal(mail.tone, "fail");
  assert.equal(rows({is_pq_hybrid: false})[1].tone, "warn");
  http3.classical_fallback_ok = true;
  assert.deepEqual(rows({}).map(r => r.tone), ["pass", "pass"]);
  Object.assign(http3, {error: "timeout", negotiated_group: "X25519", udp_fragmentation_suspected: true});
  assert.match(rows({})[0].text, /Default handshake unconfirmed.*X25519.*cause unconfirmed/);
  assert.equal(rows({})[0].tone, "warn");
});

test("the focused search form opts out of the hero fade and uses full-size input text", () => {
  const css = fs.readFileSync("public/css/site.css", "utf8");
  const focused = css.match(/\.hero-lockup:focus-within[^{]*\{([^}]+)\}/)?.[1] ?? "";
  assert.match(focused, /animation:\s*none/);
  assert.match(focused, /opacity:\s*1\s*;/);
  assert.match(focused, /transform:\s*none/);
  const inputSizes = [...css.matchAll(/\.scan-input\s*\{[^}]*?font-size:\s*([^;]+)/g)].map(m => m[1]);
  assert.deepEqual(inputSizes, ["max(1rem, 16px)"]);
});

test("Go migration prompt respects the applicable policy", () => {
  const prompt = buildFixPrompt({page: "guide"});
  assert.match(prompt, /policy/);
  assert.doesNotMatch(prompt, /X25519MLKEM768|classical fallback/);
  for (const mode of ["web", "ssh"]) {
    const pending = buildFixPrompt({page: "checker", host: "example.com", mode});
    assert.match(pending, /confirm the applicable policy/);
    assert.doesNotMatch(pending, /X25519MLKEM768|upgrade SSH/);
  }
});

test("NCS-2 register covers the numbered sections, subclauses and notes of the 2026 edition", () => {
  const index = fs.readFileSync("public/guides/nca-coverage.txt", "utf8");
  const ids = new Set();
  const notes = new Set();
  for (const line of index.trim().split("\n").filter(line => !line.startsWith("#"))) {
    const [section, topic, page, method, refs, children] = line.split(" | ");
    assert.ok(topic && Number(page) && method);
    if (section === "9") {
      assert.equal(children, "A B C D E F G H");
      continue;
    }
    if (refs !== "-") refs.split(" ").forEach(n => notes.add(Number(n)));
    for (const id of [section, ...(children === "-" ? [] : children.split(" "))]) {
      assert.ok(!ids.has(id), id);
      if (id !== section) assert.ok(id.startsWith(section + "-") && ids.has(id.slice(0, id.lastIndexOf("-"))), id);
      ids.add(id);
    }
  }
  assert.equal(ids.size, 340);
  assert.deepEqual([...notes], Array.from({ length: 30 }, (_, i) => i + 1));
  const guide = fs.readFileSync("public/guides/nca.md", "utf8");
  const record = JSON.parse(guide.split("```json")[1].split("```")[0]);
  assert.ok(ids.has(record.clause) && record.owner && record.verify);
});

test("NCA reports preserve the sample and keep general fixes out of exports and prompts", () => {
  const sample = JSON.parse(fs.readFileSync("public/checker/sample-result.json", "utf8"));
  const checker = fs.readFileSync("public/checker/index.html", "utf8");
  for (const level of ["both", "moderate", "advanced"]) {
    assert.ok(checker.includes(`<option value="${level}">`));
    const view = reportView(sample, level);
    const md = ncaMarkdown(view);
    assert.match(md, /Checker rules v5/);
    assert.ok(md.includes(sample.checked_at) && md.includes(sample.host) && md.includes("§5-1-7"));
    assert.equal(md.match(/^## /gm).length, sample.nca.groups.length + 2);
    assert.equal(md.match(/^- \*\*§/gm).length, sample.nca.checks.length);
    assert.equal(md.match(/Verify an approved hybrid/g).length, 1);
    assert.ok(!md.includes(sample.fix_goal) && !("grade" in view));
    const args = { nca: level, host: sample.host, page: "checker", fixGoal: "general fix" };
    const prompt = buildFixPrompt({ ...args, includeSSH: true });
    assert.match(prompt, /guides\/nca\.md/);
    assert.ok(prompt.includes("nca=" + level) && prompt.includes("ssh=true"));
    assert.doesNotMatch(prompt, /general fix|X25519MLKEM768/);
    assert.match(buildFixPrompt({ ...args, mode: "ssh", port: 2222 }), /api\/v1\/ssh\?.*port=2222/);
  }
  assert.match(buildFixPrompt({ guidePath: "/guides/nca.md" }), /Confirm the required level/);
});

test("NCA group badges preserve mixed evidence and prioritize failures by selected level", () => {
  const { nca } = JSON.parse(fs.readFileSync("public/checker/sample-result.json", "utf8"));
  const suites = nca.groups.find(g => g.issue === "TLS cipher suites");
  const fallback = nca.checks[suites.checks.at(-1)];
  fallback.moderate = "inconclusive";
  fallback.advanced = "fail";
  const both = evidenceGroups(nca, ["moderate", "advanced"]);
  assert.equal(both[0].issue, suites.issue);
  assert.deepEqual(both[0].states.map(s => s.status), ["inconclusive", "fail"]);
  assert.equal(both[0].actions.length, 2);
  assert.notEqual(evidenceGroups(nca, ["moderate"])[0].issue, suites.issue);
});

test("cleanHostname validates public domains and blocks injection / SSRF targets", () => {
  assert.equal(cleanHostname("https://Cloudflare.COM:443/path?x=1"), "cloudflare.com");
  assert.equal(cleanHostname("user@a@cryptodoom.hazem.sa.:8443"), "");
  assert.equal(cleanHostname("example.com; rm -rf /"), "");
  assert.equal(cleanHostname("example.com$(whoami)"), "");
  assert.equal(cleanHostname("127.0.0.1"), "");
  assert.equal(cleanHostname("169.254.169.254"), "");
  assert.equal(cleanHostname("localhost"), "");
  assert.equal(cleanHostname("svc.internal"), "");
  assert.equal(cleanHostname("printer.local"), "");
  assert.equal(cleanHostname("singlelabel"), "");
});

test("cleanSSHTarget parses public hostnames, IPs, and ports while rejecting private IPs and disallowed ports", () => {
  assert.deepEqual(cleanSSHTarget("ssh://git@github.com:443"), {
    ok: true,
    host: "github.com",
    port: 443,
    display: "github.com:443",
  });
  assert.deepEqual(cleanSSHTarget("1.1.1.1:2222"), {
    ok: true,
    host: "1.1.1.1",
    port: 2222,
    display: "1.1.1.1:2222",
  });
  assert.deepEqual(cleanSSHTarget("[2606:4700:4700::1111]:2222"), {
    ok: true,
    host: "2606:4700:4700::1111",
    port: 2222,
    display: "[2606:4700:4700::1111]:2222",
  });
  assert.equal(cleanSSHTarget("[2606:4700:4700:0:0:0:0:1111]:2222").display, "[2606:4700:4700::1111]:2222");
  assert.equal(cleanSSHTarget("[::ffff:1.1.1.1]:2222").display, "1.1.1.1:2222");
  assert.equal(cleanSSHTarget("ssh://git@example.com:22", "2222").display, "example.com:2222");
  assert.equal(cleanSSHTarget("ssh://git@example.com", "bad").ok, false);
  assert.equal(cleanSSHTarget("10.0.0.1:22").ok, false);
  assert.equal(cleanSSHTarget("169.254.169.254").ok, false);
  assert.equal(cleanSSHTarget("localhost").ok, false);
  assert.equal(cleanSSHTarget("github.com:80").ok, false);

  const sshPrompt = buildFixPrompt({
    page: "checker",
    mode: "ssh",
    host: "bastion.example.com",
    port: 2222,
    fixGoal: "enable mlkem768x25519-sha256",
  });
  assert.match(sshPrompt, /\/guides\/ssh-openssh-and-libs-pqc\.md/);
  assert.match(sshPrompt, /bastion\.example\.com:2222/);
});

test("static HTML pages have exactly one h1, direct-copy Fix it controls, and no modal popups", () => {
  const pages = [
    { file: "public/index.html", page: "landing", host: "" },
    { file: "public/guide/index.html", page: "guides-index", host: "" },
    { file: "dist/site/guide/go-tls-mlkem/index.html", page: "guide", host: "" },
    { file: "public/checker/index.html", page: "checker", host: "" },
  ];

  for (const { file, page, host } of pages) {
    const html = fs.readFileSync(file, "utf8");
    const h1Count = (html.match(/<h1[\s>]/g) || []).length;
    assert.equal(h1Count, 1, `${file}: expected exactly 1 <h1>, got ${h1Count}`);
    assert.equal(html.includes("cryptodoom.org"), false, `${file}: stale cryptodoom.org reference found`);
    assert.equal(html.includes("<dialog"), false, `${file}: unexpected modal <dialog> found`);
    assert.equal(html.includes('command="show-modal"'), false, `${file}: unexpected show-modal trigger found`);

    const expectedPrompt = buildFixPrompt({ page, host });

    const triggerMatch = html.match(/<button\b([^>]*\bid="fix-it-trigger"[^>]*)>([\s\S]*?)<\/button>\s*<span\b[^>]*role="status"[^>]*><\/span>/);
    assert.ok(triggerMatch, `${file}: missing #fix-it-trigger copy button with adjacent role="status"`);
    const [, triggerAttrs, triggerBody] = triggerMatch;
    const copyTextMatch = triggerAttrs.match(/data-copy-text="([^"]+)"/);
    assert.ok(copyTextMatch, `${file}: #fix-it-trigger missing data-copy-text`);
    assert.equal(copyTextMatch[1], expectedPrompt, `${file}: #fix-it-trigger data-copy-text diverged from site.js`);
    assert.match(triggerBody, /class="fix-marks"[\s\S]*class="icon-copy"/, `${file}: expected .icon-copy on the right of .fix-marks`);
    assert.match(triggerBody, /class="icon-check"/, `${file}: missing .icon-check inside #fix-it-trigger`);
  }

  const checkerHtml = fs.readFileSync("public/checker/index.html", "utf8");
  const resultBtnMatch = checkerHtml.match(/<button\b([^>]*\bid="result-fix-btn"[^>]*)>([\s\S]*?)<\/button>\s*<span\b[^>]*role="status"[^>]*><\/span>/);
  assert.ok(resultBtnMatch, "public/checker/index.html: missing direct-copy #result-fix-btn with adjacent role=\"status\"");
  assert.equal(resultBtnMatch[1].match(/data-copy-text="([^"]+)"/)?.[1], buildFixPrompt({ page: "checker", host: "" }));
  assert.match(resultBtnMatch[2], /class="icon-copy"/, "public/checker/index.html: #result-fix-btn missing .icon-copy");

  const guidesHtml = fs.readFileSync("public/guide/index.html", "utf8");
  assert.equal(guidesHtml.includes("data-fix-guide"), false, "public/guide/index.html: stale data-fix-guide found");
  const guideCopyButtons = [...guidesHtml.matchAll(/<button\b[^>]*data-copy-guide="([^"]+)"[^>]*>([\s\S]*?)<\/button>\s*<span\b[^>]*role="status"[^>]*><\/span>/g)];
  assert.deepEqual(guideCopyButtons.map(([, path]) => path).sort(), guidePaths);
  assert.ok(guidesHtml.includes(`<span>${guidePaths.length} guides</span>`));
  for (const [, guidePath, body] of guideCopyButtons) {
    assert.ok(fs.existsSync(`public${guidePath}`), `missing guide file public${guidePath}`);
    assert.match(buildFixPrompt({ guidePath }), new RegExp(guidePath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
    assert.match(body, /class="icon-copy"/, `guide button for ${guidePath} missing .icon-copy`);
  }
});

test("sample-result.json is valid JSON and llms.txt references cryptodoom.hazem.sa", () => {
  const sample = JSON.parse(fs.readFileSync("public/checker/sample-result.json", "utf8"));
  assert.equal(sample.prototype_sample, true);
  assert.equal(sample.score, 45);

  const llms = fs.readFileSync("public/llms.txt", "utf8");
  assert.match(llms, /https:\/\/cryptodoom\.hazem\.sa\/api\/v1\/check/);
  assert.match(llms, /https:\/\/cryptodoom\.hazem\.sa\/mcp/);
  assert.equal(llms.includes("STATUS: PROTOTYPE DRAFT"), false);
});

test("every guide listed in /guides/index.txt and /llms.txt exists in public/", () => {
  const indexTxt = fs.readFileSync("public/guides/index.txt", "utf8");
  const lines = indexTxt
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#") && !l.startsWith("Format:"));
  assert.deepEqual(lines.map(line => line.split("|")[2].trim()).sort(), guidePaths);

  for (const line of lines) {
    const parts = line.split("|").map((p) => p.trim());
    assert.equal(parts[1], "available", `expected guide ${parts[0]} to be available`);
    const machinePath = parts[2];
    assert.ok(machinePath.startsWith("/guides/"), `unexpected machine path ${machinePath}`);
    assert.ok(fs.existsSync(`public${machinePath}`), `missing guide file public${machinePath}`);
    if (machinePath !== "/guides/nca.md") {
      assert.ok(fs.readFileSync("public" + machinePath, "utf8").includes("/guides/nca.md"), machinePath);
    }
  }

  const llms = fs.readFileSync("public/llms.txt", "utf8");
  const guideLinks = [...llms.matchAll(/\(\/guides\/([a-z0-9-]+\.(?:md|txt))\)/g)].map((m) => m[1]);
  for (const path of guidePaths) assert.ok(llms.includes(path), path);
  for (const name of guideLinks) {
    assert.ok(fs.existsSync(`public/guides/${name}`), `missing linked guide public/guides/${name}`);
  }
});

test("precomputed skull-points.v1.bin decodes cleanly at desktop, mobile, and receded counts", () => {
  const gz = fs.readFileSync("public/assets/skull-points.v1.bin");
  assert.equal(gz[0], 0x1f, "expected gzip magic byte 0");
  assert.equal(gz[1], 0x8b, "expected gzip magic byte 1");

  const raw = new Uint8Array(zlib.gunzipSync(gz));
  for (const target of [14500, 10500, 7000]) {
    const out = new Float32Array(target * 10);
    let seed = 420203;
    const rand = () => {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      return seed / 4294967296;
    };
    const count = decodeSkullPoints(raw, target, out, rand);
    assert.equal(count, target);

    const roles = new Set();
    for (let i = 0; i < count; i++) {
      const o = i * 10;
      assert.ok(Math.abs(out[o]) <= 1 && Math.abs(out[o + 1]) <= 1 && Math.abs(out[o + 2]) <= 1);
      const nLen = Math.hypot(out[o + 3], out[o + 4], out[o + 5]);
      assert.ok(Math.abs(nLen - 1) < 0.02, `expected unit normal at ${i}, got ${nLen}`);
      assert.ok(out[o + 6] >= 0 && out[o + 6] <= 1);
      assert.ok(out[o + 7] >= 0 && out[o + 7] <= 1);
      roles.add(out[o + 9]);
    }
    assert.deepEqual([...roles].sort(), [0, 2, 3]);
  }

  assert.throws(() => decodeSkullPoints(new Uint8Array([0, 1, 2, 3]), 10, new Float32Array(100), Math.random));
});

test("only the Cloudflare analytics beacon can load scripts from outside the site", () => {
  const headers = fs.readFileSync("dist/site/_headers", "utf8");
  const sources = headers.match(/script-src ([^;]+)/)[1].split(/\s+/);
  const beacon = "https://static.cloudflareinsights.com/beacon.min.js";
  assert.deepEqual(sources.filter(s => !s.startsWith("'sha256-")), ["'self'", beacon, beacon + "/"]);
});

test("HTML pages preload WebGL + font, keep skull-still.webp inside noscript, and avoid static flicker", () => {
  const pages = [
    "public/index.html",
    "public/checker/index.html",
    "public/guide/index.html",
    "dist/site/guide/go-tls-mlkem/index.html",
  ];

  for (const file of pages) {
    const html = fs.readFileSync(file, "utf8");
    const headMatch = html.match(/<head>([\s\S]*?)<\/head>/);
    assert.ok(headMatch, `${file}: missing <head>`);
    const head = headMatch[1];

    assert.match(head, /<meta name="color-scheme" content="dark">/, `${file}: missing dark color-scheme meta`);
    assert.match(head, /<style>html,body\{background:#020203;color:#F4F1EA;margin:0\}<\/style>/, `${file}: missing inline obsidian ground style`);
    assert.match(head, /<link rel="preload" href="\/assets\/fonts\/quicksand-latin\.woff2" as="font" type="font\/woff2" crossorigin(?:="")?>/, `${file}: missing font preload`);
    assert.match(head, /<link rel="modulepreload" href="\/js\/ossuary-gl\.js">/, `${file}: missing ossuary-gl modulepreload`);
    assert.match(head, /<link rel="preload" href="\/assets\/skull-points\.v1\.bin" as="fetch" crossorigin(?:="")? media="\(prefers-reduced-motion: no-preference\)">/, `${file}: missing skull-points preload`);
    assert.match(head, /<script type="module" src="\/js\/site\.js\?v=1\.4"><\/script>/, `${file}: site.js should be in <head>`);
    assert.match(head, /<noscript><style>\.js-only\{display:none!important\}<\/style><\/noscript>/, `${file}: missing js-only noscript style`);
    const cssIndex = head.indexOf('<link rel="stylesheet" href="/css/site.css?v=1.4">');
    assert.ok(
      cssIndex >= 0 && cssIndex < head.indexOf('rel="preload"'),
      `${file}: stylesheet should appear before preloads to avoid competing on first paint`,
    );

    const expectMatch = head.match(/<link rel="expect" href="#([a-z0-9-]+)" blocking="render">/);
    assert.ok(expectMatch, `${file}: missing render-blocking rel="expect"`);
    assert.ok(html.includes(`id="${expectMatch[1]}"`), `${file}: rel="expect" target #${expectMatch[1]} missing in document`);

    const withoutNoscript = html.replace(/<noscript>[\s\S]*?<\/noscript>/g, "");
    assert.equal(withoutNoscript.includes("skull-still.webp"), false, `${file}: skull-still.webp must only appear inside <noscript>`);
    assert.equal(html.includes("skull-still.webp"), true, `${file}: noscript skull-still.webp fallback missing`);
  }

  const css = fs.readFileSync("public/css/site.css", "utf8");
  assert.equal(/noscript\s*\{[^}]*display\s*:/i.test(css), false, "site.css must never override display on <noscript> (exposes raw text when JS is enabled)");
});

import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import { buildDeepLinks, buildFixPrompt, cleanHostname } from "../public/js/site.js";

test("cleanHostname validates public domains and blocks injection / SSRF targets", () => {
  assert.equal(cleanHostname("https://Cloudflare.COM:443/path?x=1"), "cloudflare.com");
  assert.equal(cleanHostname("user@a@cryptodoom.hazem.sa.:8443"), "cryptodoom.hazem.sa");
  assert.equal(cleanHostname("example.com; rm -rf /"), "");
  assert.equal(cleanHostname("example.com$(whoami)"), "");
  assert.equal(cleanHostname("127.0.0.1"), "");
  assert.equal(cleanHostname("169.254.169.254"), "");
  assert.equal(cleanHostname("localhost"), "");
  assert.equal(cleanHostname("svc.internal"), "");
  assert.equal(cleanHostname("printer.local"), "");
  assert.equal(cleanHostname("singlelabel"), "");
});

test("static HTML pages have exactly one h1 and match JS Fix it prompts & deep links byte-for-byte", () => {
  const pages = [
    { file: "public/index.html", page: "landing", host: "" },
    { file: "public/guide/index.html", page: "guides-index", host: "" },
    { file: "public/guide/go-tls-mlkem/index.html", page: "guide", host: "" },
    { file: "public/checker/index.html", page: "checker", host: "" },
  ];

  for (const { file, page, host } of pages) {
    const html = fs.readFileSync(file, "utf8");
    const h1Count = (html.match(/<h1[\s>]/g) || []).length;
    assert.equal(h1Count, 1, `${file}: expected exactly 1 <h1>, got ${h1Count}`);
    assert.equal(html.includes("cryptodoom.org"), false, `${file}: stale cryptodoom.org reference found`);

    const expectedPrompt = buildFixPrompt({ page, host });
    const expectedLinks = buildDeepLinks(expectedPrompt);

    const promptMatch = html.match(/id="fix-prompt-text"[^>]*>([^<]+)</);
    assert.ok(promptMatch, `${file}: missing #fix-prompt-text`);
    assert.equal(promptMatch[1], expectedPrompt, `${file}: static prompt diverged from site.js`);

    const claudeMatch = html.match(/data-app-link="claude" href="([^"]+)"/);
    const chatgptMatch = html.match(/data-app-link="chatgpt" href="([^"]+)"/);
    const grokMatch = html.match(/data-app-link="grok-build" href="([^"]+)"/);
    assert.equal(claudeMatch?.[1], expectedLinks.claude, `${file}: claude deep link diverged`);
    assert.equal(chatgptMatch?.[1], expectedLinks.chatgpt, `${file}: chatgpt deep link diverged`);
    assert.equal(grokMatch?.[1], expectedLinks.grokBuild, `${file}: grok-build deep link diverged`);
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
  assert.equal(lines.length, 9, `expected 9 published guides in index.txt, got ${lines.length}`);

  for (const line of lines) {
    const parts = line.split("|").map((p) => p.trim());
    assert.equal(parts[1], "available", `expected guide ${parts[0]} to be available`);
    const machinePath = parts[2];
    assert.ok(machinePath.startsWith("/guides/"), `unexpected machine path ${machinePath}`);
    assert.ok(fs.existsSync(`public${machinePath}`), `missing guide file public${machinePath}`);
  }

  const llms = fs.readFileSync("public/llms.txt", "utf8");
  const guideLinks = [...llms.matchAll(/\(\/guides\/([a-z0-9-]+\.(?:md|txt))\)/g)].map((m) => m[1]);
  assert.ok(guideLinks.length >= 10, `expected >=10 guide links in llms.txt, got ${guideLinks.length}`);
  for (const name of guideLinks) {
    assert.ok(fs.existsSync(`public/guides/${name}`), `missing linked guide public/guides/${name}`);
  }
});

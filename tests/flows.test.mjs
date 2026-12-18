import { resolveObjectURL } from 'node:buffer';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { setImmediate as settle } from 'node:timers/promises';
import { buildFixPrompt, DEFAULT_ORIGIN } from '../public/js/site.js';
import { Window } from 'happy-dom';

const sample = JSON.parse(readFileSync('public/checker/sample-result.json'));
sample.checked_at = new Date().toISOString();
const file = path => readFileSync('public' + path + 'index.html', 'utf8');

async function page(t, path = '/checker/') {
  const window = new Window({
    url: 'https://example.test' + path,
    settings: { fetch: { interceptor: { beforeAsyncRequest: async () => new window.Response() } } },
  });
  const { document, history, location, sessionStorage } = window;
  document.write(file(location.pathname));
  window.matchMedia = () => ({ matches: true, addEventListener() {} });
  const calls = [];
  const fetch = (url, { signal }) => new Promise(resolve => calls.push({
    url, signal, reply: (body, status = 200) => resolve(body instanceof Response ? body : Response.json(body, { status })),
  }));
  Object.assign(globalThis, { window, document, sessionStorage, fetch,
    requestAnimationFrame: window.requestAnimationFrame.bind(window),
    cancelAnimationFrame: window.cancelAnimationFrame.bind(window) });
  t.after(() => {
    document.getElementById('cancel-probe')?.click();
    return window.happyDOM.close();
  });
  await import('../public/js/site.js?' + t.name);
  const get = id => document.getElementById(id);
  const input = get('scan-host');
  function submit(value) {
    input.value = value;
    input.form.requestSubmit();
  }
  function profile(value) {
    get('report-target').value = value;
    get('report-target').dispatchEvent(new window.Event('change'));
  }
  return { document, get, input, submit, profile, calls, history, location };
}

test('invalid homepage input gives a linked correction that clears on edit', async t => {
  const { input, submit, get } = await page(t, '/');
  submit('https://staging.example.com:8443/index.html');
  assert.match(get('scan-error').textContent, /443.*CLI/);
  submit('bad host');
  const error = get(input.getAttribute('aria-describedby'));
  assert.equal(input.getAttribute('aria-invalid'), 'true');
  assert.equal(error.getAttribute('role'), 'alert');
  assert.match(error.textContent, /example.com/);
  const original = error.textContent;
  submit('bad host');
  assert.notEqual(error.textContent, original);
  assert.equal(error.textContent.trim(), original);
  input.dispatchEvent(new window.Event('input'));
  assert.equal(error.textContent, '');
  assert.equal(input.hasAttribute('aria-invalid'), false);
});

test('changing mode or rejecting input retires pending work and every result action', async t => {
  const { document, get, submit, calls, location } = await page(t);
  const mode = value => document.querySelector(`.mode-btn[data-check-mode="${value}"]`).click();
  function cleared() {
    assert.ok(get('score-readout').hidden && get('check-result').hidden);
    assert.equal(get('result-json-link').hasAttribute('href'), false);
    assert.equal(get('result-md-link').hasAttribute('href'), false);
    assert.ok(!get('fix-it-trigger').dataset.copyText.includes(sample.host));
    assert.equal(get('checker-announce').textContent, '');
    assert.equal(get('report-target').disabled, false);
    assert.doesNotMatch(location.search, /host=|target=/);
  }
  submit(sample.host);
  calls[0].reply(sample);
  await settle();
  assert.ok(get('fix-it-trigger').dataset.copyText.includes(sample.host));
  mode('ssh');
  cleared();
  submit('ssh.example.com:2222');
  assert.match(get('check-in-progress').textContent, /Waiting for results/);
  assert.equal(get('check-in-progress').querySelector('progress, li'), null);
  mode('web');
  assert.ok(calls[1].signal.aborted);
  calls[1].reply({ ...sample, mode: 'ssh', host: 'ssh.example.com', port: 2222, ssh: {} });
  await settle();
  cleared();
  submit(sample.host);
  assert.equal(calls.length, 2);
  assert.equal(get('main-content').textContent, sample.host);
  submit('bad host');
  cleared();
  assert.ok(get('scan-error').textContent && get('retry-probe').hidden);
});

test('profiles share a report and Back restores the last target, profile and idle state', async t => {
  const { get, profile, submit, calls, history, document } = await page(t);
  submit(sample.host);
  calls[0].reply(sample);
  await settle();
  get('report-target').focus();
  profile('both');
  assert.match(get('checker-announce').textContent, /Moderate.*Advanced/);
  const names = Array.from(get('nca-list').querySelectorAll('summary'), s => s.textContent);
  assert.equal(new Set(names).size, names.length);
  const cipher = [...get('nca-list').querySelectorAll('summary')].find(s => s.textContent.startsWith('TLS cipher suites'));
  assert.ok(!cipher.parentElement.open);
  assert.match(cipher.parentElement.textContent, /TLS operator · 3 checks · NCA clauses 4-3-1, 4-3-3–6/);
  assert.match(get('checker-announce').textContent, /Moderate 5 .*Advanced 5.*Owner review required/);
  assert.ok(get('general-report').hidden);
  assert.ok(document.querySelector('.score-figure').hidden);
  assert.equal(get('nca-list').querySelectorAll(':scope > details > summary .state-fail').length, 3);
  assert.equal(get('nca-list').textContent.split('4-3-1, 4-3-3–6').length, 2);
  assert.match(get('nca-scope').textContent, /Checker rules v5/);
  profile('');
  assert.match(get('checker-announce').textContent, /grade D/);
  assert.equal(document.activeElement, get('report-target'));
  profile('moderate');
  submit('second.example');
  const second = structuredClone(sample);
  second.host = 'second.example';
  second.nca.checks[second.nca.groups.find(g => g.issue === 'TLS cipher suites').checks[0]].clause = '4-3-1';
  calls[1].reply(second);
  await settle();
  const mixed = [...get('nca-list').querySelectorAll('summary')].find(s => s.textContent.startsWith('TLS cipher suites')).parentElement;
  assert.match(mixed.textContent, /NCA clause 4-3-1 .*NCA clauses 4-3-1, 4-3-3–6/);
  profile('');
  history.back();
  await settle();
  assert.equal(get('scan-host').value, sample.host);
  assert.equal(get('report-target').value, 'moderate');
  assert.equal(get('nca-report').hidden, false);
  history.back();
  await settle();
  assert.equal(document.body.dataset.checkerState, 'idle');
  history.forward();
  await settle();
  assert.equal(get('main-content').textContent, sample.host);
  assert.equal(calls.length, 2);
});

test('reject a mismatched response, keep retry on one history entry and focus the outcome', async t => {
  const { get, submit, document, calls, history } = await page(t);
  submit(sample.host);
  const length = history.length;
  calls[0].reply({ ...sample, host: 'different.example' });
  await settle();
  assert.equal(get('checker-error-title').textContent, 'Unexpected response');
  get('retry-probe').click();
  calls[1].reply({ title: 'Please retry' }, 503);
  await settle();
  assert.equal(document.activeElement.id, 'checker-error-title');
  get('retry-probe').click();
  calls[2].reply(sample);
  await settle();
  assert.equal(document.activeElement.id, 'main-content');
  get('replay-probe').focus();
  get('replay-probe').click();
  assert.match(calls[3].url, /refresh=true/);
  assert.equal(get('check-result').hidden, false);
  calls[3].reply({ ...sample, breakdown: {} });
  await settle();
  assert.equal(document.activeElement.id, 'checker-error-title');
  assert.equal(get('checker-error-title').textContent, 'Unexpected response');
  assert.equal(history.length, length);
});

test('a custom HTTPS port never falls through to a cached or fresh port 443 result', async t => {
  const { get, calls, submit } = await page(t, '/checker/?host=example.com&port=8443');
  assert.match(get('scan-error').textContent, /443.*CLI/);
  submit('example.com:8443');
  assert.equal(calls.length, 0);
  submit('https://example.com:443/path');
  assert.equal(calls[0].url, '/api/v1/check?host=example.com&view=full');
  calls[0].reply({ ...sample, host: 'example.com' });
  await settle();
  submit('example.com:8443');
  assert.equal(calls.length, 1);
  assert.ok(get('check-result').hidden);
});

test('re-scan keeps one request, retry permits a cache hit and exports match the displayed observation', async t => {
  const { get, calls, submit, profile } = await page(t);
  const replay = get('replay-probe');
  const download = id => resolveObjectURL(get(id).href).text();
  submit(sample.host);
  calls[0].reply(sample);
  await settle();
  profile('both');
  replay.click();
  replay.click();
  submit(sample.host);
  assert.equal(calls.length, 2);
  assert.equal(get('probe-status').textContent, 'Updating results');
  assert.equal(get('check-in-progress').hidden, false);
  assert.equal(replay.getAttribute('aria-disabled'), 'true');
  calls[1].reply({ title: 'Target rate limit', detail: 'Omit refresh=true.' }, 429);
  await settle();
  assert.equal(get('check-result').hidden, false);
  assert.match(get('checker-error-detail').textContent, /previous result/);
  assert.equal(JSON.parse(await download('result-json-link')).checked_at, sample.checked_at);
  get('retry-probe').click();
  assert.doesNotMatch(calls[2].url, /refresh/);
  calls[2].reply(sample);
  await settle();
  replay.click();
  const newer = { ...sample, checked_at: '2026-12-18T12:00:00Z' };
  calls[3].reply(newer);
  await settle();
  assert.match(replay.textContent, /Re-scan/);
  assert.equal(replay.getAttribute('aria-disabled'), 'false');
  for (const level of ['both', '']) {
    profile(level);
    const json = JSON.parse(await download('result-json-link'));
    assert.equal(json.checked_at, newer.checked_at);
    assert.equal(json.nca_target || '', level);
    assert.ok((await download('result-md-link')).includes(newer.checked_at));
    assert.ok(get('result-json-link').download.includes(sample.host));
  }
  assert.equal(calls.length, 4);
});

test('stopping a check keeps the draft and ignores late replies, including on re-scan', async t => {
  const { get, calls, input, document, location, history, submit } = await page(t);
  submit(sample.host);
  const length = history.length;
  get('cancel-probe').click();
  assert.ok(calls[0].signal.aborted);
  assert.equal(input.value, sample.host);
  assert.equal(document.activeElement, input);
  assert.equal(location.search, '');
  assert.equal(document.body.dataset.checkerState, 'idle');
  submit('another.example');
  assert.equal(history.length, length);
  calls[0].reply(sample);
  await settle();
  assert.equal(document.body.dataset.checkerState, 'scanning');
  const other = { ...sample, host: 'another.example' };
  calls[1].reply(other);
  await settle();
  const link = get('result-json-link').href;
  get('replay-probe').click();
  document.dispatchEvent(new window.KeyboardEvent('keydown', { key: 'Escape' }));
  assert.ok(calls[2].signal.aborted);
  calls[2].reply({ ...other, score: 1 });
  await settle();
  assert.ok(get('check-in-progress').hidden);
  assert.equal(get('report-target').disabled, false);
  assert.equal(get('result-json-link').href, link);
  assert.equal(get('replay-probe').textContent, 'Re-scan');
  assert.equal(document.querySelector('[data-res-total]').textContent, '45/100');
});

test('a stalled request times out once, ignores the late body and allows retry', async t => {
  const { calls, get, submit } = await page(t);
  t.mock.timers.enable({ apis: ['setTimeout', 'setInterval'] });
  submit(sample.host);
  const response = Response.json({});
  let complete;
  response.json = () => new Promise(resolve => { complete = resolve; });
  calls[0].reply(response);
  await settle();
  t.mock.timers.tick(50_000);
  assert.ok(calls[0].signal.aborted);
  assert.equal(get('checker-error-title').textContent, 'Probe timed out');
  assert.ok(get('check-in-progress').hidden);
  assert.equal(calls.length, 1);
  complete(sample);
  await settle();
  assert.ok(get('check-result').hidden);
  get('retry-probe').click();
  calls[1].reply(sample);
  await settle();
  t.mock.timers.tick(50_000);
  assert.equal(get('check-result').hidden, false);
  assert.ok(get('checker-error').hidden);
});

test('malformed findings cannot strand the checker or poison the session cache', async t => {
  const { get, calls, submit } = await page(t);
  submit(sample.host);
  calls[0].reply({ ...sample, findings: [null] });
  await settle();
  assert.ok(get('check-in-progress').hidden);
  assert.equal(get('checker-error-title').textContent, 'Unexpected response');
  assert.ok(!get('result-json-link').hasAttribute('href'));
  submit('bad host');
  submit(sample.host);
  assert.equal(calls.length, 2);
  calls[1].reply(sample);
  await settle();
  assert.equal(get('check-result').hidden, false);
  submit(sample.host);
  calls[2].reply({ ...sample, score: 1, findings: [null] });
  await settle();
  assert.match(get('checker-error-detail').textContent, /previous result/);
  assert.equal(get('score-readout').querySelector('[data-res-total]').textContent, '45/100');
  assert.equal(JSON.parse(await resolveObjectURL(get('result-json-link').href).text()).score, 45);
});

test('failures precede warnings and passes, with explanations and guide links inside each row', async t => {
  const { get, document, calls, submit } = await page(t);
  submit(sample.host);
  const [fail, warn] = sample.findings;
  calls[0].reply({ ...sample, findings: [{ severity: 'pass', title: 'A pass' }, warn, fail] });
  await settle();
  const [first, second, other] = document.querySelectorAll('.findings-ledger > details');
  assert.equal(first.open, false);
  assert.ok(first.querySelector('summary').textContent.startsWith(fail.title));
  assert.equal(first.querySelector('p').textContent, fail.detail);
  assert.equal(first.querySelector('a').getAttribute('href'), '/guide/go-tls-mlkem/');
  assert.ok(second.querySelector('summary').textContent.startsWith(warn.title));
  assert.equal(other.open, false);
  assert.match(other.textContent, /A pass/);
  assert.equal(get('details-score').open, false);
});

test('the session cache never restarts the five-minute lifetime of an old observation', async t => {
  const { calls, submit } = await page(t);
  submit(sample.host);
  calls[0].reply({ ...sample, checked_at: new Date(Date.now() - 301000).toISOString() });
  await settle();
  submit('bad host');
  submit(sample.host);
  assert.equal(calls.length, 2);
  calls[1].reply(sample);
  await settle();
});

test('a retry notice never replaces timed-out hygiene evidence', async t => {
  const { document, calls, submit } = await page(t);
  submit(sample.host);
  calls[0].reply({ ...sample, tls: { ...sample.tls, hello_retry_request: true, inconclusive_checks: ['tls10', 'static_rsa'] } });
  await settle();
  assert.match(document.querySelector('[data-res-hygiene]').textContent, /HRR observed.*Timed out: tls10, static_rsa/);
});

test('returning to General recovers a report even when the NCA rules are outdated', async t => {
  const { document, get, calls, profile } = await page(t);
  document.querySelector('.preset-btn').click();
  assert.equal(document.activeElement.id, 'main-content');
  calls[0].reply({ ...sample, host: get('scan-host').value, nca: null });
  await settle();
  profile('moderate');
  assert.equal(get('checker-error-title').textContent, 'Assessment unavailable');
  assert.match(get('checker-announce').textContent, /Assessment unavailable/);
  assert.ok(get('check-result').hidden);
  profile('');
  assert.ok(get('checker-error').hidden);
  assert.match(get('checker-announce').textContent, /grade D/);
  assert.equal(calls.length, 1);
});

test('an SSH deep link preserves the port and recognizes a timeout while reading the body', async t => {
  const { get, calls } = await page(t, '/checker/?target=2606:4700:4700:0::1111&port=2222');
  assert.equal(get('scan-host').value, '[2606:4700:4700::1111]:2222');
  assert.match(calls[0].url, /port=2222/);
  const response = Response.json({});
  response.json = async () => { throw new DOMException('expired', 'TimeoutError'); };
  calls[0].reply(response);
  await settle();
  assert.equal(get('checker-error-title').textContent, 'Probe timed out');
  assert.match(get('checker-announce').textContent, /Probe timed out/);
});

test('every guide has one web destination, working section links and an agent-readable source', async t => {
  const { document } = await page(t, '/guide/');
  const index = readFileSync('public/guides/index.txt', 'utf8').split('\n');
  for (const row of document.querySelectorAll('.guide-row')) {
    const raw = row.querySelector('[data-copy-guide]').dataset.copyGuide;
    const path = row.querySelector('.guide-row-title').getAttribute('href');
    assert.equal(row.querySelector('[data-copy-path]').dataset.copyPath, path);
    assert.equal(index.find(line => line.includes(raw)).split('|')[3].trim(), path);
    const source = row.querySelector('.guide-row-actions a');
    assert.equal(source.getAttribute('href'), raw);
    assert.match(source.getAttribute('aria-label'), /^Raw Markdown for .+/);
    const html = readFileSync('dist/site' + path + 'index.html', 'utf8');
    const page = new window.DOMParser().parseFromString(html, 'text/html');
    assert.equal(page.querySelectorAll('h1').length, 1);
    assert.equal(page.querySelector('#fix-it-trigger').dataset.copyText, buildFixPrompt({guidePath: raw}).replaceAll(window.location.origin, DEFAULT_ORIGIN));
    const snippets = page.querySelectorAll('article pre code');
    assert.equal(snippets.length, page.querySelectorAll('article button[command="--copy"]').length);
    for (const code of snippets) assert.ok(page.querySelector('button[commandfor="' + code.id + '"]'));
    for (const cell of page.querySelectorAll('article td')) assert.ok(cell.dataset.label && cell.dataset.label !== 'undefined');
    assert.equal(page.querySelector('link[rel=alternate]').getAttribute('href'), raw);
    const links = page.querySelectorAll('.guide-toc a');
    assert.ok(links.length);
    for (const link of links) assert.ok(page.getElementById(link.hash.slice(1)), link.href);
    if (path === '/guide/nca/') {
      assert.ok(page.querySelector('article a[href="/guide/inventory/"]'));
      assert.match(page.querySelector('table').textContent, /ML-KEM/);
    }
  }
});

test('ungraded observations survive profile switches and downloads without a score', async t => {
  const { get, submit, calls, profile, document } = await page(t);
  const report = structuredClone(sample);
  report.grade = '';
  report.status_label = 'Mixed rollout';
  report.tls.split_rollout_detected = true;
  report.tls.ip_results = [
    {ip:'192.0.2.10', primary:true, reachable:true, negotiated_group:'X25519'},
    {ip:'2001:db8::7', reachable:true, negotiated_group:'X25519MLKEM768'},
  ];
  report.tls.supported_pq_groups[1].inconclusive = true;
  report.ssh = {checked:true, advertised_kex:['mlkem768x25519-sha256'], advertised_host_keys:['ssh-ed25519']};
  submit(report.host);
  calls[0].reply(report);
  await settle();
  assert.match(get('result-fix-btn').dataset.copyText, /api\/v1\/check\?format=md&host=payments/);
  assert.equal(document.querySelector('[data-res-cert-detail]').textContent, report.breakdown.certificate_chain.detail);
  assert.equal(document.querySelector('.score-figure').hidden, true);
  assert.equal(document.querySelector('[data-res-traffic]').textContent, '');
  assert.equal(document.querySelector('[data-res-cert]').textContent, '');
  assert.equal(get('details-score').querySelector('summary').textContent, 'Observed results');
  assert.doesNotMatch(get('compliance-list').textContent, /NCA/);
  for (const level of ['', 'advanced']) {
    profile(level);
    const md = await resolveObjectURL(get('result-md-link').href).text();
    const json = JSON.parse(await resolveObjectURL(get('result-json-link').href).text());
    assert.equal(Boolean(json.nca), Boolean(level));
    assert.equal(json.certificates.chain[1].subject, report.certificates.chain[1].subject);
    for (const text of [get('observed-evidence').textContent, md]) {
      for (const item of ['192.0.2.10','2001:db8::7','Unconfirmed','Northstar Example RSA CA','ssh-ed25519','mlkem768x25519-sha256']) {
        assert.ok(text.includes(item), item);
      }
    }
    assert.doesNotMatch(md, /\*\*Grade|\/ 100|\/ 40|\/ 60/);
    if (level) {
      assert.doesNotMatch(get('checker-verify-cmd').textContent, /-groups/);
      assert.equal(get('details-technical').querySelector('.state'), null);
    } else assert.ok(md.includes(report.breakdown.certificate_chain.detail));
  }
  assert.equal(calls.length, 1);
});

test('TLS 1.2, incomplete mail and mixed signing keys keep distinct evidence', async t => {
  const { get, submit, calls, document } = await page(t);
  const report = structuredClone(sample);
  Object.assign(report.tls, {protocol:'TLSv1.2', classical_tls13_fallback_ok:false, classical_tls13_fallback:null});
  report.email_mx = {checked:true, port_25_blocked:true, hosts:[{host:'mail.example'}]};
  report.oidc = {checked:true, discovered:true, key_algorithms:['ML-DSA-65 (AKP)', 'RSA (alg omitted)'], has_pq_jwk:true, unconfirmed_keys:1};
  submit(report.host);
  calls[0].reply(report);
  await settle();
  assert.match(document.querySelector('[data-res-fallback]').textContent, /N\/A/);
  const md = await resolveObjectURL(get('result-md-link').href).text();
  assert.match(md, /N\/A \(TLS 1.2 negotiated\)/);
  assert.doesNotMatch(md, /Classical TLS 1.2:|FAILED/);
  for (const text of [md, get('protocol-summary-body').textContent]) {
    assert.match(text,/port 25 timed out/i);
    assert.match(text,/ML-DSA-65.*unconfirmed keys: 1/);
  }
});

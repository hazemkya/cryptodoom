/**
 * cryptodoom — Core Client Controller (Zero External Dependencies)
 * - Single-source constant for the /llms.txt path
 * - Direct-copy agent prompt controls (top-right pill, checker results, and guides index)
 * - Session cache, elapsed time and in-place refresh
 * - Filterable guides ledger, scroll-spy TOC, and quiet WCAG 2.2.2 motion toggle
 */

import { validatePublicHost, validatePublicSSHTarget } from './targets.js';
import { evidenceGroups, hasCompleteHandshake, isCurrentReport, labels, reportView, selectedLevels, staleAssessment } from './nca.js';
import { evidenceRows } from './evidence.js';
import { formatReportMarkdown } from './markdown.js';

export const LLMS_PATH = '/llms.txt';
export const DEFAULT_ORIGIN = 'https://cryptodoom.hazem.sa';

const PAUSE_STORAGE_KEY = 'cryptodoom:motion-paused';
const CACHE_PREFIX = 'cryptodoom:report:v1.2:';
const CACHE_TTL_MS = 300_000;

function getOrigin() {
  return typeof window !== 'undefined' && window.location?.origin && window.location.origin !== 'null'
    ? window.location.origin
    : DEFAULT_ORIGIN;
}

function prefersReducedMotion() {
  if (typeof window === 'undefined') return true;
  return (
    window.matchMedia('(prefers-reduced-motion: reduce)').matches ||
    document.body?.classList.contains('is-motion-paused')
  );
}

export function cleanHostname(raw) {
  return validatePublicHost(raw).host || '';
}

function sshTargetLabel(host, port, showDefault = false) {
  if (!port || (port === 22 && !showDefault)) return host;
  return host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;
}

export function cleanSSHTarget(raw, explicitPort) {
  const result = validatePublicSSHTarget(raw, explicitPort);
  return result.ok ? { ...result, display: sshTargetLabel(result.host, result.port) } : result;
}

// --- 1. Context-Aware Agent Prompts ---
export function buildFixPrompt({ page, host, mode, port, fixGoal, guidePath, nca, includeSSH } = {}) {
  const origin = getOrigin();
  const instructionsUrl = `${origin}${LLMS_PATH}`;
  let source = 'Start from the local inventory.';
  if (host) {
    const query = new URLSearchParams({ format: 'md' });
    if (nca) query.set('nca', nca);
    if (mode === 'ssh') {
      query.set('target', host);
      query.set('port', String(port || 22));
    } else {
      query.set('host', host);
      if (includeSSH) query.set('ssh', 'true');
    }
    source = `Review the current report at ${origin}/api/v1/${mode === 'ssh' ? 'ssh' : 'check'}?${query} and verify its timestamp.`;
  }
  if (nca || guidePath === '/guides/nca.md') {
    const target = nca === 'moderate' || nca === 'advanced'
      ? `Assess the NCS-2:2026 ${labels[nca]} target state.`
      : 'Compare both levels of NCS-2:2026. Confirm the required level before editing.';
    return `Read ${origin}/guides/nca.md. ${target} ${source} Address confirmed gaps by clause and verify the changes. Keep owner evidence local and list unresolved items.`;
  }
  if (guidePath === '/guides/go-tls-mlkem.md' || (page === 'guide' && !guidePath)) {
    return `Read ${instructionsUrl} and ${origin}/guides/go-tls-mlkem.md. Confirm the applicable policy, then migrate Go TLS and key establishment. Test permitted peers and verify that prohibited options are rejected.`;
  }
  if (guidePath && guidePath.startsWith('/guides/')) {
    return `Read ${instructionsUrl} and ${origin}${guidePath}, then apply its post-quantum migration steps to this codebase.`;
  }
  if (page === 'checker' && host) {
    const goal = fixGoal || 'confirm the applicable policy, complete the check and address confirmed findings';
    if (mode === 'ssh') {
      const target = sshTargetLabel(host, port);
      return `${source} Read ${instructionsUrl} and ${origin}/guides/ssh-openssh-and-libs-pqc.md, then ${goal} on ${target}.`;
    }
    return `${source} Read ${instructionsUrl}, then ${goal} on ${host}.`;
  }
  return `Read ${instructionsUrl} and follow its post-quantum cryptography migration instructions.`;
}

function syncFixPrompt(request = {}) {
  const prompt = buildFixPrompt({
    page: document.body.dataset.page,
    guidePath: document.body.dataset.guidePath,
    nca: document.getElementById('report-target')?.value,
    ...request,
  });
  for (const id of ['fix-it-trigger', 'result-fix-btn']) {
    const el = document.getElementById(id);
    if (el && el.dataset.copyText !== prompt) {
      resetCopyVisual(el);
      el.dataset.copyText = prompt;
    }
  }
}

// --- 2. Accessible Direct Copy Controls ---
const copyTimers = new WeakMap();
const copyRafs = new WeakMap();
let lastAnnouncement = '';

// Repeated actions need a distinct live-region update even when the message is unchanged.
function announcement(message) {
  lastAnnouncement = message === lastAnnouncement ? message + '\u00A0' : message;
  return lastAnnouncement;
}

function legacyCopy(text) {
  const prevFocus = document.activeElement;
  const field = document.createElement('textarea');
  field.value = text;
  field.setAttribute('readonly', '');
  field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0;pointer-events:none';
  document.body.append(field);
  field.select();
  try {
    return document.execCommand('copy');
  } catch {
    return false;
  } finally {
    field.remove();
    if (prevFocus && typeof prevFocus.focus === 'function') {
      prevFocus.focus({ preventScroll: true });
    }
  }
}

function resetCopyVisual(button) {
  if (!button) return;
  clearTimeout(copyTimers.get(button));
  cancelAnimationFrame(copyRafs.get(button));
  button.removeAttribute('data-copied');
  button.removeAttribute('data-failed');
  delete button.dataset.origLabel;
  const status = button.nextElementSibling?.matches('[role="status"]') ? button.nextElementSibling : null;
  if (status) status.textContent = '';
}

function setCopyVisual(button, state, message) {
  const status = button.nextElementSibling?.matches('[role="status"]') ? button.nextElementSibling : null;
  const wasShowingFeedback = button.hasAttribute('data-copied') || button.hasAttribute('data-failed');
  clearTimeout(copyTimers.get(button));
  cancelAnimationFrame(copyRafs.get(button));
  button.removeAttribute('data-copied');
  button.removeAttribute('data-failed');

  const announced = announcement(message);

  if (status) status.textContent = '';
  void button.offsetWidth;
  button.setAttribute(state === 'ok' ? 'data-copied' : 'data-failed', '');

  const labelEl = button.querySelector('[data-copy-label]');
  if (labelEl) {
    if (!wasShowingFeedback) button.dataset.origLabel = labelEl.textContent;
    labelEl.textContent = state === 'ok' ? 'Copied' : 'Copy failed';
  }

  const feedbackEl = button.querySelector('[data-copy-feedback]');
  if (feedbackEl) {
    feedbackEl.textContent = state === 'ok' ? 'Prompt copied' : 'Copy failed';
  }

  copyRafs.set(
    button,
    requestAnimationFrame(() => {
      if (status) status.textContent = announced;
    }),
  );

  copyTimers.set(
    button,
    setTimeout(() => {
      button.removeAttribute('data-copied');
      button.removeAttribute('data-failed');
      if (status) status.textContent = '';
      if (labelEl && button.dataset.origLabel) {
        labelEl.textContent = button.dataset.origLabel;
      }
      delete button.dataset.origLabel;
    }, 2200),
  );
}

async function performCopyText(button, text) {
  if (!text) return;
  let ok = false;
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      ok = true;
    } catch {
      ok = legacyCopy(text);
    }
  } else {
    ok = legacyCopy(text);
  }
  if (ok) {
    setCopyVisual(button, 'ok', button.matches('[data-copy-text], [data-copy-guide]') ? 'Prompt copied. Paste it into your coding agent.' : 'Copied');
  } else {
    setCopyVisual(button, 'fail', 'Copy failed');
  }
}

async function performCopy(button, target) {
  const text = target.matches('input, textarea') ? target.value : target.textContent;
  await performCopyText(button, text);
}

function wireCopyControls() {
  document
    .querySelectorAll('.code-copy-btn[hidden], [data-copy-path][hidden], [data-copy-text][hidden], [data-copy-guide][hidden]')
    .forEach((btn) => {
      btn.hidden = false;
    });

  if ('CommandEvent' in window) {
    document.addEventListener(
      'command',
      (event) => {
        if (event.command === '--copy' && event.source && event.target) {
          performCopy(event.source, event.target);
        }
      },
      true,
    );
  } else {
    document.addEventListener('click', (event) => {
      if (event.defaultPrevented) return;
      const button = event.target.closest('button[command="--copy"]');
      if (!button) return;
      const targetId = button.getAttribute('commandfor');
      const target = targetId ? document.getElementById(targetId) : null;
      if (target) performCopy(button, target);
    });
  }

  document.addEventListener('click', (event) => {
    if (event.defaultPrevented) return;
    const textBtn = event.target.closest('[data-copy-text]');
    if (textBtn) {
      const text = textBtn.getAttribute('data-copy-text') || '';
      performCopyText(textBtn, text);
      return;
    }
    const guideBtn = event.target.closest('[data-copy-guide]');
    if (guideBtn) {
      const guidePath = guideBtn.getAttribute('data-copy-guide') || '';
      performCopyText(guideBtn, buildFixPrompt({ guidePath }));
      return;
    }
    const btn = event.target.closest('[data-copy-path]');
    if (!btn) return;
    const path = btn.getAttribute('data-copy-path') || '';
    const full = path.startsWith('http') ? path : `${getOrigin()}${path}`;
    performCopyText(btn, full);
  });
}

// --- 4. Quiet Footer Motion Pause/Play & Lazy WebGL 2 Engine ---
const PAUSE_ICON =
  '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><line x1="5.5" y1="3" x2="5.5" y2="13"/><line x1="10.5" y1="3" x2="10.5" y2="13"/></svg>';
const PLAY_ICON =
  '<svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><polygon points="4.5,3 13,8 4.5,13"/></svg>';

let activeBackdropEngine = null;

function setBackdropScanning(active) {
  activeBackdropEngine?.setScanning?.(active);
}

function pulseBackdrop(tone) {
  if (!prefersReducedMotion()) {
    activeBackdropEngine?.pulse?.(tone);
  }
}

function initBackdropMotion() {
  const toggleBtn = document.getElementById('motion-toggle');
  const stage = document.querySelector('.backdrop-stage');
  const canvas = document.querySelector('.backdrop-canvas');
  if (!toggleBtn || !stage || !canvas) return;

  const reducedQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
  const savedPaused = (() => {
    try {
      return sessionStorage.getItem(PAUSE_STORAGE_KEY) === '1';
    } catch {
      return false;
    }
  })();

  let engine = null;
  let loading = false;
  let webglUnavailable = false;
  let isPaused = reducedQuery.matches || savedPaused;

  function showStillFallback() {
    if (stage.querySelector('.backdrop-still')) return;
    const img = document.createElement('img');
    img.className = 'backdrop-still';
    img.src = '/assets/skull-still.webp';
    img.alt = '';
    img.width = 1152;
    img.height = 720;
    img.decoding = 'async';
    stage.insertBefore(img, canvas);
  }

  function syncToggleUI() {
    toggleBtn.hidden = false;
    document.body.classList.toggle('is-motion-paused', isPaused);

    if (webglUnavailable) {
      toggleBtn.innerHTML = `${PAUSE_ICON}<span>Still backdrop</span>`;
      toggleBtn.disabled = true;
      return;
    }

    toggleBtn.innerHTML = isPaused
      ? `${PLAY_ICON}<span>Play motion</span>`
      : `${PAUSE_ICON}<span>Pause motion</span>`;
  }

  async function ensureEngineAndStart() {
    if (engine) {
      engine.resume();
      stage.classList.add('has-live-gl');
      return;
    }
    if (loading || webglUnavailable) return;
    loading = true;
    try {
      const mod = await import('/js/ossuary-gl.js');
      const mode = document.body.dataset.backdrop === 'receded' ? 'receded' : 'hero';
      engine = await mod.mountOssuary(canvas, {
        mode,
        startPaused: isPaused,
        onReady() {
          stage.classList.add('has-live-gl');
        },
        onFallback() {
          webglUnavailable = true;
          stage.classList.remove('has-live-gl');
          showStillFallback();
          syncToggleUI();
        },
      });
      if (!engine) {
        webglUnavailable = true;
        showStillFallback();
        syncToggleUI();
      } else {
        activeBackdropEngine = engine;
        if (isPaused) engine.pause();
        else engine.resume();
      }
    } catch {
      webglUnavailable = true;
      stage.classList.remove('has-live-gl');
      showStillFallback();
      syncToggleUI();
    } finally {
      loading = false;
    }
  }

  toggleBtn.addEventListener('click', () => {
    if (webglUnavailable) return;
    isPaused = !isPaused;
    try {
      sessionStorage.setItem(PAUSE_STORAGE_KEY, isPaused ? '1' : '0');
    } catch {
      // ignore storage errors
    }
    if (isPaused) {
      if (engine) engine.pause();
      else showStillFallback();
    } else {
      ensureEngineAndStart();
    }
    syncToggleUI();
  });

  reducedQuery.addEventListener('change', (e) => {
    if (e.matches) {
      isPaused = true;
      if (engine) engine.pause();
      else showStillFallback();
      syncToggleUI();
    }
  });

  syncToggleUI();
  if (isPaused) {
    showStillFallback();
    return;
  }

  // Mount immediately once the module runs (already preloaded in <head>, never waits for window.load).
  ensureEngineAndStart();
}

// --- 6. Session Cache for Checker Reports ---
function cacheKey(mode, host, portOrFlag) {
  return `${CACHE_PREFIX}${mode}|${host}|${portOrFlag}`;
}

function readCachedReport(mode, host, portOrFlag) {
  try {
    const raw = sessionStorage.getItem(cacheKey(mode, host, portOrFlag));
    if (!raw) return null;
    const report = JSON.parse(raw);
    if (!report || !isCurrentReport(report)) return null;
    const age = Date.now() - Date.parse(report.checked_at);
    if (!Number.isFinite(age) || age < 0 || age >= CACHE_TTL_MS) {
      sessionStorage.removeItem(cacheKey(mode, host, portOrFlag));
      return null;
    }
    return report;
  } catch {
    return null;
  }
}

function writeCachedReport(mode, host, portOrFlag, report) {
  try {
    if (!hasCompleteHandshake(report, mode === 'web' && portOrFlag === '1')) {
      sessionStorage.removeItem(cacheKey(mode, host, portOrFlag));
      return;
    }
    sessionStorage.setItem(cacheKey(mode, host, portOrFlag), JSON.stringify(report));
  } catch {
    // ignore quota errors
  }
}

// --- 7. Live Multi-Protocol Checker ---
function fallbackStatus(result) {
  if (result.classical_fallback_inconclusive || result.classical_fallback_ok == null) return 'unconfirmed';
  return result.classical_fallback_ok ? 'OK' : 'failed';
}

export function buildProtocolRows(report) {
  const rows = [];

  if (report.http3) {
    let text = 'Not advertised';
    let tone = 'muted';
    if (report.http3.advertised) {
      if (report.http3.error && report.http3.reachable) {
        text = `Default handshake unconfirmed · classical fallback negotiated ${report.http3.negotiated_group || 'an unknown group'} · cause unconfirmed`;
        tone = 'warn';
      } else if (report.http3.reachable) {
        text = `${report.http3.negotiated_group || 'connected'} (ALPN ${report.http3.alpn || 'h3'}, classical fallback ${fallbackStatus(report.http3)})`;
        tone = report.http3.is_pq_hybrid && fallbackStatus(report.http3) === 'OK' ? 'pass' : 'warn';
      } else {
        text = `Advertised, unreachable (${report.http3.error || 'timeout'})`;
        tone = 'warn';
      }
    }
    rows.push({ label: 'HTTP/3 (QUIC)', tone, text });
  }

  if (report.email_mx?.checked) {
    let text = report.email_mx.error ? 'MX lookup unconfirmed' : 'No MX records published';
    let tone = 'muted';
    const hosts = report.email_mx.hosts || [];
    if (hosts.length > 0) {
      if (report.email_mx.port_25_blocked) {
        text = `${hosts.map((h) => h.host).join(', ')}, port 25 timed out; verify with local CLI`;
        tone = 'muted';
      } else {
        const allPQ = hosts.every(h => h.starttls && h.is_pq_hybrid && !h.has_p256_ca);
        const parts = hosts.map((h) =>
          h.error || !h.reachable ? `${h.host}: STARTTLS unconfirmed` : h.starttls ? `${h.host}: ${h.negotiated_group || h.protocol || 'STARTTLS'}${h.has_p256_ca ? ' · P-256 CA' : ''}` : `${h.host}: no STARTTLS`,
        );
        if (report.email_mx.mta_sts_found) parts.push(`MTA-STS: ${report.email_mx.mta_sts_mode}`);
        if (report.email_mx.dane_rotation_hazard) parts.push('DANE TLSA present');
        text = parts.join(' · ');
        if (hosts.some(h => h.reachable && !h.error && !h.starttls)) tone = 'fail';
        else if (hosts.some(h => h.error || !h.reachable) || report.email_mx.error) tone = 'muted';
        else tone = allPQ && !report.email_mx.dane_rotation_hazard ? 'pass' : 'warn';
      }
    }
    rows.push({ label: 'Email MX STARTTLS', tone, text });
  }

  if (report.ssh?.checked) {
    let text = `Unreachable (${report.ssh.error || 'no response on port 22'})`;
    let tone = 'muted';
    if (report.ssh.reachable && !report.ssh.negotiated_kex) {
      text = 'Key exchange unconfirmed';
    } else if (report.ssh.negotiated_kex) {
      text = `KEX ${report.ssh.negotiated_kex || 'unknown'} · host key ${report.ssh.host_key_algorithm || 'unknown'} · classical fallback ${fallbackStatus(report.ssh)}`;
      tone = report.ssh.is_pq_kex && fallbackStatus(report.ssh) === 'OK' ? 'pass' : 'warn';
    }
    rows.push({ label: 'SSH (port 22)', tone, text });
  }

  const oidc = report.oidc;
  if (oidc?.checked && (oidc.discovered || oidc.error)) {
    const confirmed = oidc.key_algorithms?.length;
    rows.push({
      label: 'OIDC and JWKS',
      tone: confirmed ? 'info' : 'muted',
      text: confirmed ? `Published keys: ${oidc.key_algorithms.join(', ')}${oidc.unconfirmed_keys ? ' · unconfirmed keys: ' + oidc.unconfirmed_keys : ''}` : 'Signing keys unconfirmed',
    });
  }

  const dns = report.dnssec;
  if (dns?.checked) {
    const algs = (dns.algorithms || []).join(', ');
    let text = dns.error ? 'DNSSEC unconfirmed' : dns.signed
      ? `Signed${dns.validated_ad ? ' (AD validated)' : ''}${algs ? ` · ${algs}` : ''}`
      : 'Unsigned (advisory only)';
    if (dns.has_tlsa_pins) text += ` · DANE TLSA pin on :${report.port}`;
    rows.push({
      label: 'DNSSEC and TLSA',
      tone: dns.has_tlsa_pins ? 'warn' : !dns.error && dns.signed ? 'pass' : 'muted',
      text,
    });
  }

  return rows;
}

function iconForState(tone) {
  if (tone === 'fail') {
    return '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><circle cx="8" cy="8" r="6.2"/><line x1="5.5" y1="5.5" x2="10.5" y2="10.5"/><line x1="10.5" y1="5.5" x2="5.5" y2="10.5"/></svg>';
  }
  if (tone === 'warn') {
    return '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M8 2.2 14.2 13H1.8Z"/><line x1="8" y1="6.3" x2="8" y2="9.4"/><circle cx="8" cy="11.3" r="0.6" fill="currentColor" stroke="none"/></svg>';
  }
  if (tone === 'info' || tone === 'muted') {
    return '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><circle cx="8" cy="8" r="6.2"/><line x1="8" y1="7" x2="8" y2="11"/><circle cx="8" cy="5" r="0.6" fill="currentColor" stroke="none"/></svg>';
  }
  return '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><circle cx="8" cy="8" r="6.2"/><polyline points="5.2,8.2 7.2,10.2 10.9,6"/></svg>';
}

function makeStateBadge(tone, label) {
  const span = document.createElement('span');
  span.className = `state state-${tone}`;
  span.innerHTML = iconForState(tone);
  const text = document.createElement('span');
  text.textContent = label;
  span.append(text);
  return span;
}

export function guidePagePath(href) {
  return href.replace(/^\/guides\/([a-z0-9-]+)\.md$/, '/guide/$1/');
}

function isSafeRelativeHref(href) {
  return typeof href === 'string' && href.startsWith('/') && !href.startsWith('//');
}

function shakeForm(form) {
  if (!form) return;
  form.setAttribute('data-invalid', '');
  form.removeAttribute('data-shake');
  void form.offsetWidth;
  form.setAttribute('data-shake', '');
  setTimeout(() => form.removeAttribute('data-shake'), 280);
}

function initScanAndChecker() {
  const scanForm = document.querySelector('.scan-form');
  const scanInput = document.getElementById('scan-host');
  const isCheckerPage = document.body.dataset.page === 'checker';

  if (!scanForm || !scanInput) return;
  const scanError = document.getElementById('scan-error');
  scanForm.noValidate = true;

  function clearValidation() {
    scanInput.removeAttribute('aria-invalid');
    scanForm.removeAttribute('data-invalid');
    scanError.textContent = '';
  }

  function invalidInput(message) {
    scanInput.setAttribute('aria-invalid', 'true');
    scanError.textContent = announcement(message);
    shakeForm(scanForm);
    scanInput.focus();
  }

  scanInput.addEventListener('input', clearValidation);
  if (!isCheckerPage) {
    scanForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const { host, detail } = validatePublicHost(scanInput.value);
      if (!host) return invalidInput(detail);
      const submitBtn = scanForm.querySelector('.scan-submit');
      if (submitBtn) {
        submitBtn.setAttribute('data-busy', '');
        submitBtn.textContent = 'Scanning...';
      }
      window.location.href = `/checker/?host=${encodeURIComponent(host)}`;
    });
    return;
  }

  const titleEl = document.getElementById('main-content');
  const idleSubEl = document.getElementById('checker-idle-sub');
  const statusSlot = document.getElementById('checker-status-slot');
  const scoreReadout = document.getElementById('score-readout');
  const errorPanel = document.getElementById('checker-error');
  const errorTitleEl = document.getElementById('checker-error-title');
  const errorDetailEl = document.getElementById('checker-error-detail');
  const retryBtn = document.getElementById('retry-probe');
  const probeTelemetry = document.getElementById('check-in-progress');
  const probeElapsedEl = document.getElementById('probe-elapsed');
  const probeStatus = document.getElementById('probe-status');
  const cancelBtn = document.getElementById('cancel-probe');
  const resultPanel = document.getElementById('check-result');
  const announceEl = document.getElementById('checker-announce');
  const submitBtn = document.getElementById('replay-probe');
  const resultFixBtn = document.getElementById('result-fix-btn');
  const profile = document.getElementById('report-target');
  const ncaPanel = document.getElementById('nca-report');
  const modeBtns = Array.from(document.querySelectorAll('.mode-btn[data-check-mode]'));
  const scanLabelEl = document.getElementById('scan-host-label');
  const exampleDatalist = document.getElementById('example-hosts');
  const presetBtns = Array.from(document.querySelectorAll('.preset-btn[data-preset]'));

  let activeMode = 'web';
  let activeController = null;
  let currentSearch;
  let lastRequest;
  let lastRenderedReport = null;
  let lastCacheHeader;
  let telemetryTimer = 0;
  let deadlineTimer = 0;
  // Allow two bounded container starts and one check. Do not resubmit automatically.
  const timeoutSeconds = 50;

  const MODE_META = {
    web: {
      idleTitle: 'Check a domain',
      idleSub: 'Test post-quantum readiness over HTTPS.',
      label: 'Scan a domain',
      placeholder: 'example.com',
      inputMode: 'url',
      examples: ['cloudflare.com', 'github.com', 'letsencrypt.org'],
    },
    ssh: {
      idleTitle: 'Check an SSH host',
      idleSub: 'Test post-quantum key exchange over SSH.',
      label: 'Scan an SSH hostname, IP, or host:port',
      placeholder: 'Host, IP or host:port',
      inputMode: 'text',
      examples: ['github.com', 'gitlab.com', 'ssh.github.com:443'],
    },
  };

  function setActiveMode(mode) {
    activeMode = mode === 'ssh' ? 'ssh' : 'web';
    const meta = MODE_META[activeMode];
    document.body.dataset.checkMode = activeMode;

    modeBtns.forEach((btn) => {
      btn.setAttribute('aria-pressed', btn.dataset.checkMode === activeMode ? 'true' : 'false');
    });

    if (scanLabelEl) scanLabelEl.textContent = meta.label;
    if (scanInput) {
      scanInput.placeholder = meta.placeholder;
      scanInput.setAttribute('inputmode', meta.inputMode);
    }
    if (exampleDatalist) {
      exampleDatalist.replaceChildren(
        ...meta.examples.map((val) => {
          const opt = document.createElement('option');
          opt.value = val;
          return opt;
        }),
      );
    }
    presetBtns.forEach((btn) => {
      const matchesMode = (btn.dataset.presetMode || 'web') === activeMode;
      btn.hidden = !matchesMode;
    });

    titleEl.textContent = meta.idleTitle;
    idleSubEl.textContent = meta.idleSub;
  }

  function clearResult(keepReport = false) {
    finishProbe();
    if (!keepReport) {
      lastRenderedReport = null;
      lastCacheHeader = null;
    }
    announceEl.textContent = '';
    ncaPanel.hidden = true;
    for (const id of ['result-json-link', 'result-md-link']) {
      const link = document.getElementById(id);
      if (link.protocol === 'blob:') URL.revokeObjectURL(link.href);
      link.removeAttribute('href');
      link.removeAttribute('download');
    }
    syncFixPrompt();
  }

  function resetChecker(mode) {
    activeController?.abort();
    lastRequest = null;
    clearResult();
    clearValidation();
    setActiveMode(mode);
    scanInput.value = '';
    retryBtn.hidden = true;
    resultPanel.querySelectorAll('details[open]').forEach(el => { el.open = false; });
    setCheckerState('idle');
  }

  function updateSubmit() {
    const same = scanInput.value === lastRequest?.target;
    const busy = same && !!activeController;
    submitBtn.setAttribute('aria-disabled', String(busy));
    submitBtn.textContent = busy ? 'Checking' : same && !resultPanel.hidden ? 'Re-scan' : 'Scan';
  }

  function finishProbe() {
    activeController = null;
    clearInterval(telemetryTimer);
    clearTimeout(deadlineTimer);
    if (document.activeElement === cancelBtn) titleEl.focus();
    probeTelemetry.hidden = true;
    resultPanel.removeAttribute('aria-busy');
    profile.disabled = false;
    setBackdropScanning(false);
    updateSubmit();
  }

  function startProbe(controller, refresh) {
    activeController = controller;
    profile.disabled = true;
    setBackdropScanning(true);
    probeTelemetry.hidden = false;
    resultPanel.setAttribute('aria-busy', 'true');
    errorPanel.hidden = true;
    probeStatus.textContent = refresh ? 'Updating results' : 'Waiting for results';
    announceEl.textContent = `${probeStatus.textContent} for ${lastRequest.target}.`;
    updateSubmit();
    const start = performance.now();
    let slow = false;
    probeElapsedEl.textContent = '0s';
    telemetryTimer = setInterval(() => {
      const seconds = Math.floor((performance.now() - start) / 1000);
      probeElapsedEl.textContent = `${seconds}s`;
      if (seconds >= 10 && !slow) {
        slow = true;
        probeStatus.textContent = `Still checking · ${timeoutSeconds}s limit`;
        announceEl.textContent = probeStatus.textContent;
      }
    }, 1000);
    deadlineTimer = setTimeout(() => {
      if (activeController !== controller) return;
      controller.abort();
      showTimeout();
    }, timeoutSeconds * 1000);
  }

  function stopWaiting() {
    if (!activeController) return;
    const draft = scanInput.value;
    const refresh = !resultPanel.hidden;
    if (refresh) {
      activeController.abort();
      finishProbe();
    } else {
      resetChecker(activeMode);
      scanInput.value = draft;
      saveLocation(false, true);
    }
    announceEl.textContent = refresh ? 'Stopped waiting. Showing the previous result.' : 'Stopped waiting.';
    scanInput.focus();
  }

  function setCheckerState(state) {
    document.body.dataset.checkerState = state;
    idleSubEl.hidden = state !== 'idle';
    errorPanel.hidden = state !== 'error';
    scoreReadout.hidden = state !== 'result';
    resultPanel.hidden = state !== 'result';
    updateSubmit();
  }

  function showTimeout() {
    showError('Probe timed out', `No result after ${timeoutSeconds} seconds. Try again.`);
  }

  function showError(title, detail, { keepReport = false } = {}) {
    const focus = document.activeElement;
    const moveFocus = focus === titleEl || focus === submitBtn || focus === cancelBtn || resultPanel.contains(focus) || scoreReadout.contains(focus);
    // A failed update must not discard a usable report or its downloads.
    const previous = activeController && !resultPanel.hidden;
    if (previous) {
      finishProbe();
      detail = `Showing the previous result. ${detail}`;
      errorPanel.hidden = false;
    } else {
      clearResult(keepReport);
      setCheckerState('error');
    }
    titleEl.textContent = lastRequest.target;
    if (errorTitleEl) errorTitleEl.textContent = title;
    if (errorDetailEl) errorDetailEl.textContent = detail;
    retryBtn.hidden = false;
    announceEl.textContent = announcement(`${lastRequest.target}. ${title}. ${detail}`);
    if (moveFocus) errorTitleEl.focus();
  }

  function renderComplianceProfiles(report) {
    const details = document.getElementById('details-compliance');
    const list = document.getElementById('compliance-list');
    const hint = document.getElementById('compliance-summary-hint');
    if (!details || !list) return;

    const profiles = report.compliance_profiles || {};
    const defs = [
      { key: 'commercial_nist', name: 'Commercial web (NIST IR 8547)' },
      { key: 'eu_uk_au', name: 'EU, UK, and Australia' },
      { key: 'us_cnsa2', name: 'US national security (CNSA 2.0)' },
    ];

    const entries = defs.filter((d) => profiles[d.key]);
    if (entries.length === 0) {
      details.hidden = true;
      return;
    }

    let aligned = 0;
    let interim = 0;
    let inconclusive = 0;
    let action = 0;

    const items = entries.map((d) => {
      const v = profiles[d.key];
      let tone = 'fail';
      let label = 'Action required';
      if (v.status === 'aligned') {
        tone = 'pass';
        label = 'Aligned';
        aligned++;
      } else if (v.status === 'interim') {
        tone = 'warn';
        label = 'Interim';
        interim++;
      } else if (v.status === 'inconclusive' || v.status === 'incomplete') {
        tone = 'info';
        label = v.status === 'incomplete' ? 'Incomplete' : 'Inconclusive';
        inconclusive++;
      } else {
        action++;
      }

      const li = document.createElement('li');
      li.className = 'compliance-row';

      const head = document.createElement('div');
      head.className = 'compliance-row-head';
      const name = document.createElement('span');
      name.className = 'compliance-name';
      name.textContent = d.name;
      head.append(name, makeStateBadge(tone, label));

      const p = document.createElement('p');
      p.textContent = v.summary || '';

      li.append(head, p);
      return li;
    });

    list.replaceChildren(...items);
    if (hint) {
      const parts = [];
      if (aligned > 0) parts.push(`${aligned} aligned`);
      if (interim > 0) parts.push(`${interim} interim`);
      if (inconclusive > 0) parts.push(`${inconclusive} unresolved`);
      if (action > 0) parts.push(`${action} action needed`);
      hint.textContent = parts.join(' · ');
    }
    details.hidden = false;
  }

  function clauseLabel(clause) {
    return `NCA ${/[,–]/.test(clause) ? 'clauses' : 'clause'} ${clause}`;
  }

  function disclosure(title, badges = []) {
    const row = document.createElement('details');
    row.className = 'disclosure';
    const summary = document.createElement('summary');
    const label = document.createElement('span');
    label.textContent = title;
    summary.append(label, ...badges);
    const body = document.createElement('div');
    body.className = 'disclosure-body';
    row.append(summary, body);
    return { row, body };
  }

  function paragraph(body, text) {
    const p = document.createElement('p');
    p.textContent = text;
    body.append(p);
  }

  function renderNCA(view) {
    const levels = selectedLevels(view.nca_target);
    const groups = evidenceGroups(view.nca, levels);
    const hasFailures = groups.some(g => g.states.some(s => s.status === 'fail'));
    const profiles = levels.map(level => `${labels[level]} · ${view.compliance_profiles['nca_' + level].summary}`);
    let summary = profiles[0];
    if (levels.length > 1) {
      const counts = levels.map(level => {
        const count = view.nca.checks.filter(c => c[level] === 'fail').length;
        return `${labels[level]} ${count}`;
      });
      summary = hasFailures ? `Failed checks · ${counts.join(' / ')}. Owner review required.`
        : `Both levels · ${view.compliance_profiles.nca_moderate.summary}`;
    }
    statusSlot.replaceChildren(hasFailures ? makeStateBadge('fail', 'Action required') : makeStateBadge('warn', 'Incomplete'));
    scoreReadout.querySelector('[data-res-verdict]').textContent = summary;
    document.getElementById('nca-title').textContent = `NCA ${view.nca.edition} checks`;
    const scope = document.getElementById('nca-scope');
    scope.textContent = `${view.mode.toUpperCase()} · port ${view.port} · ${view.checked_at} · Checker rules v${view.nca.revision}. ${view.nca.scope}`;
    if (levels.length > 1) scope.append(' ' + profiles.join(' '));
    const tones = { pass: 'pass', fail: 'fail', review: 'warn' };
    const list = document.getElementById('nca-list');
    list.replaceChildren();
    const review = disclosure('Needs review');
    const passed = disclosure('Passed checks');
    for (const { issue, owner, members, states, actions } of groups) {
      const same = states.length > 1 && states[0].status === states[1].status;
      const badges = (same ? states.slice(0, 1) : states).map(({ level, status }) => {
        const prefix = same ? 'Both · ' : levels.length > 1 ? labels[level] + ' · ' : '';
        const name = (status[0].toUpperCase() + status.slice(1)).replaceAll('_', ' ');
        return makeStateBadge(tones[status] || 'info', prefix + name);
      });
      const { row, body } = disclosure(issue, badges);
      const context = document.createElement('span');
      context.className = 'visually-hidden';
      context.textContent = ` for ${owner}`;
      row.querySelector('summary').append(context);
      const commonClause = members.every(c => c.clause === members[0].clause);
      paragraph(body, [owner, members.length > 1 && `${members.length} checks`, commonClause && clauseLabel(members[0].clause)].filter(Boolean).join(' · '));
      paragraph(body, actions.join(' ').replaceAll('§', 'clause '));
      for (const c of members) {
        const outcomes = members.length > 1 ? levels.map(level => `${labels[level]} ${c[level].replaceAll('_', ' ')}`) : [];
        paragraph(body, [commonClause ? '' : clauseLabel(c.clause), c.item === issue ? '' : c.item, c.observed, ...outcomes].filter(Boolean).join(' · '));
      }
      if (states.every(s => s.status === 'pass')) passed.body.append(row);
      else if (!hasFailures || states.some(s => s.status === 'fail')) list.append(row);
      else review.body.append(row);
    }
    for (const group of [review, passed]) {
      if (group.body.childElementCount) list.append(group.row);
    }
    return summary;
  }

  function showResult(message) {
    setCheckerState('result');
    announceEl.textContent = `${lastRequest.target}. ${message}`;
  }

  function renderTechnical(report, view, isSSH, port) {
    // The policy assessment above owns the pass/fail decisions in NCA mode.
    const observation = view.nca_target ? (_, label) => document.createTextNode(label) : makeStateBadge;
    const evidence = document.getElementById('observed-evidence');
    const rows = [['Checked at', report.checked_at], ['Duration', `${report.duration_ms} ms`], ...evidenceRows(report)];
    evidence.hidden = false;
    evidence.querySelector('tbody').replaceChildren(...rows.map(([label, value]) => {
      const tr = document.createElement('tr');
      const th = document.createElement('th');
      th.scope = 'row';
      th.textContent = label;
      const td = document.createElement('td');
      td.dataset.label = 'Observation';
      td.textContent = value;
      tr.append(th, td);
      return tr;
    }));

    const tool = isSSH ? 'OpenSSH 10.0+' : 'OpenSSL 3.5+';
    document.getElementById('verify-summary-hint').textContent = tool;
    document.getElementById('verify-head-label').textContent = 'Default connection' + (view.openssl_verify_commands?.length > 1 ? ' followed by capability checks' : '');
    document.getElementById('details-verify').hidden = !view.openssl_verify_commands?.length;
    document.getElementById('checker-verify-cmd').textContent = (view.openssl_verify_commands || []).join('\n');

    const tlsWrap = document.getElementById('tls-details-wrap');
    const sshWrap = document.getElementById('ssh-details-wrap');
    const protoWrap = document.getElementById('protocol-summary-wrap');
    const techHint = document.getElementById('tech-summary-hint');

    if (isSSH) {
      if (tlsWrap) tlsWrap.hidden = true;
      if (protoWrap) protoWrap.hidden = true;
      if (sshWrap) sshWrap.hidden = false;

      const s = report.ssh || {};
      const unavailable = !s.reachable ? 'Unreachable' : !s.negotiated_kex ? 'Unconfirmed' : '';
      if (techHint) {
        const parts = [s.negotiated_kex, s.host_key_algorithm, `:${port}`].filter(Boolean);
        techHint.textContent = parts.join(' · ') || `SSH :${port}`;
      }

      const targetEl = resultPanel.querySelector('[data-ssh-target]');
      if (targetEl) targetEl.textContent = sshTargetLabel(report.host, port, true);
      const bannerEl = resultPanel.querySelector('[data-ssh-banner]');
      if (bannerEl) bannerEl.textContent = s.banner || (s.reachable ? 'n/a' : 'Unreachable');

      const kexCell = resultPanel.querySelector('[data-ssh-kex]');
      if (kexCell) {
        const kexCode = document.createElement('code');
        kexCode.textContent = s.negotiated_kex || 'none';
        let kexTone = 'fail';
        let kexWord = 'Classical negotiated';
        if (unavailable) {
          kexTone = 'muted';
          kexWord = unavailable;
        } else if (s.negotiated_kex && (s.negotiated_kex.startsWith('mlkem768') || s.negotiated_kex.startsWith('mlkem1024'))) {
          kexTone = 'pass';
          kexWord = 'RFC 10042 ML-KEM';
        } else if (s.is_pq_kex) {
          kexTone = 'warn';
          kexWord = 'Pre-NIST hybrid';
        }
        kexCell.replaceChildren(kexCode, document.createTextNode(' '), observation(kexTone, kexWord));
      }

      const hostKeyCell = resultPanel.querySelector('[data-ssh-hostkey]');
      if (hostKeyCell) {
        const hkCode = document.createElement('code');
        hkCode.textContent = s.host_key_algorithm || 'none';
        let hkTone = 'info';
        let hkWord = 'Classical interim';
        if (unavailable || !s.host_key_algorithm) {
          hkTone = 'muted';
          hkWord = unavailable || 'Unconfirmed';
        } else if (s.is_pq_host_key) {
          hkTone = 'pass';
          hkWord = 'Post-quantum';
        } else if (s.host_key_algorithm === 'ssh-dss' || s.host_key_algorithm === 'ssh-rsa') {
          hkTone = 'fail';
          hkWord = 'Weak legacy';
        }
        hostKeyCell.replaceChildren(hkCode, document.createTextNode(' '), observation(hkTone, hkWord));
      }

      const sshFbCell = resultPanel.querySelector('[data-ssh-fallback]');
      if (sshFbCell) {
        const pending = unavailable || s.classical_fallback_inconclusive;
        sshFbCell.replaceChildren(observation(
          pending ? 'muted' : s.classical_fallback_ok ? 'pass' : 'warn',
          unavailable || `Classical KEX ${fallbackStatus(s)}`,
        ));
      }

      const sshHygieneCell = resultPanel.querySelector('[data-ssh-hygiene]');
      if (sshHygieneCell) {
        if (unavailable) {
          sshHygieneCell.replaceChildren(observation('muted', unavailable));
        } else {
          const issues = [
            ...(s.weak_algorithms || []).map((a) => `Weak: ${a}`),
            ...(s.legacy_experimental_drafts || []).map((a) => `Deprecated draft: ${a}`),
          ];
          sshHygieneCell.replaceChildren(
            observation(
              issues.length === 0 ? 'pass' : 'warn',
              issues.length === 0 ? 'Clean (no SHA-1 KEX, DSA, or deprecated drafts)' : issues.join(' · '),
            ),
          );
        }
      }
    } else {
      if (tlsWrap) tlsWrap.hidden = false;
      if (sshWrap) sshWrap.hidden = true;

      const protoRows = buildProtocolRows(report);
      if (techHint) {
        const hintParts = [report.tls.protocol, report.tls.negotiated_group].filter(Boolean);
        if (protoRows.length > 0) {
          hintParts.push(`${protoRows.length} protocol${protoRows.length === 1 ? '' : 's'}`);
        }
        techHint.textContent = hintParts.join(' · ') || 'TLS and protocols';
      }

      resultPanel.querySelector('[data-res-protocol]').textContent = report.tls.protocol || 'Unreachable';
      resultPanel.querySelector('[data-res-cipher]').textContent = report.tls.cipher_suite || 'n/a';
      resultPanel.querySelector('[data-res-offered]').textContent = report.tls.offered_pq_group || 'X25519MLKEM768 (0x11EC)';

      const negCell = resultPanel.querySelector('[data-res-negotiated]');
      const negCode = document.createElement('code');
      negCode.textContent = report.tls.negotiated_group
        ? `${report.tls.negotiated_group}${report.tls.negotiated_group_id ? ` (${report.tls.negotiated_group_id})` : ''}`
        : 'none';
      let negTone = 'fail';
      let negWord = report.tls.used_classical_fallback ? 'Classical fallback' : 'Classical';
      if (!report.tls.reachable) {
        negTone = 'muted';
        negWord = 'Unreachable';
      } else if (report.tls.is_browser_default_pq) {
        negTone = 'pass';
        negWord = 'Hybrid PQ';
      } else if (report.tls.is_pq_hybrid) {
        negTone = 'warn';
        negWord = 'NIST-curve hybrid';
      } else if (report.tls.pqc_level === 'pure_mlkem') {
        negTone = 'warn';
        negWord = 'Pure ML-KEM';
      } else if (report.tls.pqc_level === 'draft_kyber') {
        negTone = 'fail';
        negWord = 'Draft Kyber (deprecated)';
      } else if (report.tls.server_prefers_classical_over_pq) {
        negTone = 'fail';
        negWord = 'Prefers classical';
      }
      negCell.replaceChildren(negCode, document.createTextNode(' '), observation(negTone, negWord));

      // A timeout cannot establish whether the server supports a feature.
      const timedOut = new Set(report.tls.inconclusive_checks || []);
      const fbCell = resultPanel.querySelector('[data-res-fallback]');
      if (!report.tls.reachable) {
        fbCell.replaceChildren(observation('muted', 'Unreachable'));
      } else if (report.tls.protocol === 'TLSv1.2' && !report.tls.classical_tls13_fallback_ok && !timedOut.has('classical_tls13_fallback')) {
        fbCell.replaceChildren(observation('muted', 'N/A (TLS 1.2 negotiated)'));
      } else if (timedOut.has('classical_tls13_fallback')) {
        fbCell.replaceChildren(observation('info', 'Classical TLS 1.3 not confirmed (timed out)'));
      } else {
        fbCell.replaceChildren(
          observation(
            report.tls.classical_tls13_fallback_ok ? 'pass' : 'fail',
            report.tls.classical_tls13_fallback_ok ? 'Classical TLS 1.3 OK' : 'Classical TLS 1.3 failed',
          ),
        );
      }

      const hygieneCell = resultPanel.querySelector('[data-res-hygiene]');
      if (!report.tls.reachable) {
        hygieneCell.replaceChildren(observation('muted', 'Unreachable'));
      } else {
        const hygieneIssues = [];
        if (report.tls.tls10_accepted) hygieneIssues.push('TLS 1.0 accepted');
        if (report.tls.tls11_accepted) hygieneIssues.push('TLS 1.1 accepted');
        if (report.tls.static_rsa_accepted) hygieneIssues.push('Static RSA accepted');
        if (report.tls.draft_kyber_accepted) hygieneIssues.push('Draft Kyber accepted');
        const failed = hygieneIssues.length > 0;
        if (report.tls.middlebox_mtu_drop) hygieneIssues.push('Larger ClientHello failed · cause unconfirmed');
        if (report.tls.hello_retry_request) hygieneIssues.push('HRR observed');
        const unconfirmed = ['tls10', 'tls11', 'static_rsa', 'draft_kyber', 'pq_clienthello_drop'].filter(id => timedOut.has(id));
        if (unconfirmed.length) hygieneIssues.push('Timed out: ' + unconfirmed.join(', '));
        hygieneCell.replaceChildren(observation(
          failed ? 'fail' : hygieneIssues.length ? 'info' : 'pass',
          hygieneIssues.join(' · ') || 'Clean (no TLS 1.0/1.1 or static RSA)',
        ));
      }

      // Other protocols table
      const protoBody = document.getElementById('protocol-summary-body');
      if (protoWrap && protoBody && protoRows.length > 0) {
        const trs = protoRows.map((row) => {
          const tr = document.createElement('tr');
          const th = document.createElement('th');
          th.scope = 'row';
          th.textContent = row.label;
          const td = document.createElement('td');
          td.setAttribute('data-label', 'Observed posture');
          td.append(observation(row.tone, row.text));
          tr.append(th, td);
          return tr;
        });
        protoBody.replaceChildren(...trs);
        protoWrap.hidden = false;
      } else if (protoWrap) {
        protoWrap.hidden = true;
      }
    }
  }

  function renderFindings(report) {
    const findings = report.findings || [];
    const list = resultPanel.querySelector('.findings-ledger');
    const order = { fail: 0, warn: 1, info: 2, pass: 3 };
    const secondary = disclosure('Other findings');
    const heading = document.getElementById('remediation');
    heading.textContent = findings.some(f => f.severity === 'fail' || f.severity === 'warn') ? 'What to fix' : 'Findings';
    list.replaceChildren();
    for (const f of [...findings].sort((a, b) => (order[a.severity] ?? 2) - (order[b.severity] ?? 2))) {
      const badge = makeStateBadge(f.severity || 'info', f.label || f.severity || 'Info');
      const { row, body } = disclosure(f.title, [badge]);
      paragraph(body, f.detail);
      const actions = document.createElement('div');
      actions.className = 'finding-actions';
      if (f.impact) actions.append(f.impact);
      for (const [href, label] of [[f.fix_href, f.fix_label], [f.ref_href, f.ref_label]]) {
        if (!label || !isSafeRelativeHref(href)) continue;
        const link = document.createElement('a');
        link.href = guidePagePath(href);
        link.textContent = label;
        actions.append(link);
      }
      if (actions.childNodes.length) body.append(actions);
      // A ready result already explains the edge-only limit in the verdict.
      if (f.severity === 'pass' || (report.status === 'ready' && f.id === 'cdn-edge-caveat')) secondary.body.append(row);
      else list.append(row);
    }
    if (secondary.body.childElementCount) list.append(secondary.row);
    if (!findings.length) paragraph(list, 'No findings reported.');
  }

  function renderGeneral(report, isSSH) {
    const tone = report.grade === 'F' ? 'fail' : report.tone || 'warn';
    statusSlot.replaceChildren(makeStateBadge(tone, report.status_label || report.status));
    scoreReadout.querySelector('[data-res-verdict]').textContent = report.verdict;
    const figure = scoreReadout.querySelector('.score-figure');
    if (report.grade) {
      figure.dataset.tone = tone;
      figure.style.setProperty('--score', `${report.score}%`);
      figure.querySelector('[data-res-grade]').textContent = report.grade;
      figure.querySelector('[data-res-total]').textContent = `${report.score}/100`;
      pulseBackdrop(tone);
    }
    const score = document.getElementById('details-score');
    score.hidden = isSSH ? !report.ssh.negotiated_kex : !report.tls.reachable;
    score.querySelector('summary').textContent = report.grade ? 'Score breakdown' : 'Observed results';
    for (const [id, part, fallback] of [
      ['traffic', report.breakdown.traffic_encryption, isSSH ? 'Key exchange' : 'Traffic encryption'],
      ['cert', report.breakdown.certificate_chain, isSSH ? 'Host keys and hygiene' : 'Certificate chain'],
    ]) {
      score.querySelector(`[data-res-${id}-label]`).textContent = part.label || fallback;
      score.querySelector(`[data-res-${id}]`).textContent = report.grade ? `${part.score} / ${part.max}` : '';
      score.querySelector(`[data-res-${id}-detail]`).textContent = part.detail;
    }
    renderComplianceProfiles(report);
    renderFindings(report);
    return report.grade ? `${report.status_label}. Score ${report.score} out of 100, grade ${report.grade}.` : report.verdict;
  }

  function paintReport(report, cacheHeader, view) {
    const isSSH = report.mode === 'ssh';
    const port = report.port;
    const kind = profile.value ? 'nca-' + profile.value : lastRequest.mode;
    const name = [report.host, port, kind, report.checked_at].join('-').replaceAll(':', '_');
    function download(ext, type, contents) {
      const link = document.getElementById('result-' + ext + '-link');
      if (link.protocol === 'blob:') URL.revokeObjectURL(link.href);
      link.href = URL.createObjectURL(new Blob([contents], { type: type + ';charset=utf-8' }));
      link.download = name + '.' + ext;
    }
    renderTechnical(report, view, isSSH, port);
    titleEl.textContent = lastRequest.target;
    const cached = cacheHeader === 'HIT';
    const time = new Date(report.checked_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    document.getElementById('result-cache-badge').textContent =
      `${isSSH ? 'SSH :' + port : 'HTTPS'} · ${cached ? 'Cached' : 'Checked'} ${time}`;
    ncaPanel.hidden = !profile.value;
    document.getElementById('general-report').hidden = !!profile.value;
    scoreReadout.querySelector('.score-figure').hidden = !!profile.value || !report.grade;
    const summary = profile.value ? renderNCA(view) : renderGeneral(report, isSSH);
    resetCopyVisual(resultFixBtn);
    resultFixBtn.querySelector('[data-copy-label]').textContent = profile.value ? 'Copy NCA prompt'
      : report.tone !== 'pass' ? 'Copy fix prompt' : isSSH ? 'Copy SSH prompt' : 'Copy audit prompt';
    syncFixPrompt({ host: report.host, mode: lastRequest.mode, port, fixGoal: report.fix_goal, includeSSH: lastRequest.legacyIncludeSSH });
    download('md', 'text/markdown', formatReportMarkdown(view));
    download('json', 'application/json', JSON.stringify(view, null, 2));
    return (cached ? 'Cached. ' : '') + summary;
  }

  function renderResult(report, cacheHeader) {
    const updating = activeController && !resultPanel.hidden;
    const view = reportView(report, profile.value);
    if (!view) {
      // Keep a usable General report when the selected NCA view is unavailable.
      if (!updating) {
        lastRenderedReport = report;
        lastCacheHeader = cacheHeader;
      }
      return showError('Assessment unavailable', staleAssessment, { keepReport: true });
    }
    let message;
    try {
      message = paintReport(report, cacheHeader, view);
    } catch {
      // A malformed update can fail after some of its fields are on screen.
      if (updating) {
        paintReport(lastRenderedReport, lastCacheHeader, reportView(lastRenderedReport, profile.value));
      }
      return showError('Unexpected response', 'Could not display this report. Try again.');
    }
    lastRenderedReport = report;
    lastCacheHeader = cacheHeader;
    finishProbe();
    showResult(message);
    return true;
  }

  // A mode change or rejected input temporarily clears a result. Replace that
  // empty entry on submit so Back returns to the last valid target.
  function saveLocation(push = false, replaceDraft = false) {
    const params = new URLSearchParams();
    if (activeMode === 'ssh') params.set('mode', 'ssh');
    if (lastRequest) {
      params.set(activeMode === 'ssh' ? 'target' : 'host', lastRequest.target);
      if (lastRequest.legacyIncludeSSH) params.set('ssh', 'true');
    }
    if (profile.value) params.set('nca', profile.value);
    const url = '/checker/' + (params.size ? '?' + params : '');
    const history = window.history;
    const draft = !lastRequest && (push || replaceDraft || !!history.state?.draft);
    if (push && !history.state?.draft) history.pushState({ draft }, '', url);
    else history.replaceState({ draft }, '', url);
    currentSearch = window.location.search;
  }

  function clearTarget(mode) {
    const hadTarget = !!lastRequest;
    resetChecker(mode);
    saveLocation(hadTarget);
  }

  async function runLiveProbe(rawInput, {
    mode: runMode = activeMode, explicitPort, restore = false, legacyIncludeSSH = false, retry = false,
  } = {}) {
    const isSSH = runMode === 'ssh';
    const parsed = isSSH ? cleanSSHTarget(rawInput, explicitPort) : validatePublicHost(rawInput, explicitPort);
    const { host, port } = parsed;
    if (!host) {
      clearTarget(runMode);
      scanInput.value = rawInput;
      return invalidInput(parsed.detail);
    }

    const display = parsed.display || host;
    const sameTarget = !restore && lastRequest?.mode === runMode && lastRequest.target === display;
    if (sameTarget && activeController) return;
    if (sameTarget) legacyIncludeSSH = lastRequest.legacyIncludeSSH;
    // Retry can read the coordinator cache after a rate limit. Only a visible result can be refreshed.
    const refresh = sameTarget && !resultPanel.hidden;
    if (!refresh) resetChecker(runMode);
    lastRequest = { mode: runMode, target: display, legacyIncludeSSH };
    scanInput.value = display;
    if (!restore) saveLocation(!sameTarget);

    const cacheSubKey = isSSH ? String(port) : legacyIncludeSSH ? '1' : '0';
    function matchesTarget(report) {
      const protocol = isSSH ? report?.ssh : report?.tls;
      return report?.host === host && report.port === port && (report.mode ?? 'web') === runMode &&
        protocol && typeof protocol === 'object' && report.breakdown?.traffic_encryption && report.breakdown.certificate_chain;
    }
    if (!sameTarget) {
      const cached = readCachedReport(runMode, host, cacheSubKey);
      if (matchesTarget(cached)) return renderResult(cached, 'HIT');
    }

    const controller = new AbortController();
    if (!refresh) {
      titleEl.textContent = display;
      setCheckerState('scanning');
    }
    startProbe(controller, refresh);

    const query = new URLSearchParams(isSSH ? { target: host } : { host });
    if (isSSH && port !== 22) query.set('port', String(port));
    if (legacyIncludeSSH) query.set('ssh', 'true');
    query.set('view', 'full');
    if (refresh && !retry) query.set('refresh', 'true');
    const endpoint = `/api/v1/${isSSH ? 'ssh' : 'check'}?${query}`;
    let res, payload;
    try {
      res = await fetch(endpoint, {
        headers: { Accept: 'application/json' },
        cache: 'no-store',
        signal: controller.signal,
      });
      if (activeController !== controller) return;
      if (res.headers.get('Content-Type')?.includes('json')) payload = await res.json();
    } catch (err) {
      if (activeController !== controller) return;
      if (err?.name === 'TimeoutError') return showTimeout();
      if (!res) return showError('Network error', 'Check your connection and try again.');
      // A malformed body still has a useful HTTP status.
    }
    if (activeController !== controller) return;
    if (!res.ok) {
      return showError(
        payload?.title || `Check failed (HTTP ${res.status})`,
        payload?.detail || 'Try again in a moment.',
      );
    }
    if (!matchesTarget(payload)) {
      return showError('Unexpected response', 'The response did not match this check. Try again.');
    }
    if (renderResult(payload, res.headers.get('X-Cryptodoom-Cache'))) {
      writeCachedReport(runMode, host, cacheSubKey, payload);
    }
  }

  modeBtns.forEach(btn => btn.addEventListener('click', () => {
    if (btn.dataset.checkMode === activeMode) return;
    clearTarget(btn.dataset.checkMode);
    scanInput.focus();
  }));

  cancelBtn.addEventListener('click', stopWaiting);
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && !e.defaultPrevented && !e.isComposing) stopWaiting();
  });
  scanInput.addEventListener('input', updateSubmit);
  scanForm.addEventListener('submit', e => {
    e.preventDefault();
    runLiveProbe(scanInput.value);
    if (document.activeElement === scanInput && !scanInput.hasAttribute('aria-invalid')) titleEl.focus();
  });
  // Presets and Retry disappear when the request starts. Preserve keyboard focus.
  function checkFromButton(target, retry = false) {
    runLiveProbe(target, { retry });
    titleEl.focus();
  }
  presetBtns.forEach(btn => btn.addEventListener('click', () => checkFromButton(btn.dataset.preset)));
  retryBtn.addEventListener('click', () => {
    if (lastRequest) checkFromButton(lastRequest.target, true);
  });

  profile.addEventListener('change', () => {
    saveLocation();
    if (lastRenderedReport) renderResult(lastRenderedReport, lastCacheHeader);
    else syncFixPrompt();
  });

  function restoreLocation() {
    // Following an in-page link must not restart a check or erase a draft.
    if (currentSearch === window.location.search) return;
    currentSearch = window.location.search;
    const params = new URLSearchParams(currentSearch);
    profile.value = params.get('nca') || '';
    if (profile.selectedIndex === -1) profile.value = 'both';
    const target = params.get('target') || '';
    const mode = target || params.get('mode')?.toLowerCase() === 'ssh' ? 'ssh' : 'web';
    const raw = target || params.get('host');
    if (!raw) return resetChecker(mode);
    const legacyIncludeSSH = mode === 'web' && /^(1|true)$/i.test(params.get('ssh'));
    runLiveProbe(raw, { mode, explicitPort: params.get('port'), restore: true, legacyIncludeSSH });
  }
  window.addEventListener('popstate', restoreLocation);
  restoreLocation();
}

// --- 8. Guides Index Instant Filtering ---
function initGuideFilters() {
  if (document.body.dataset.page !== 'guides-index') return;
  const buttons = Array.from(document.querySelectorAll('.filter-btn[data-filter]'));
  const rows = Array.from(document.querySelectorAll('.guide-row[data-category]'));
  const statusEl = document.getElementById('guide-filter-status');
  if (buttons.length === 0 || rows.length === 0) return;

  buttons.forEach((btn) => {
    btn.addEventListener('click', () => {
      const filter = btn.dataset.filter || 'all';
      buttons.forEach((b) => b.setAttribute('aria-pressed', b === btn ? 'true' : 'false'));
      let shown = 0;
      rows.forEach((row) => {
        const match = filter === 'all' || row.dataset.category === filter;
        row.hidden = !match;
        if (match) shown++;
      });
      if (statusEl) {
        statusEl.textContent = `Showing ${shown} of ${rows.length} guides.`;
      }
    });
  });
}

// --- 9. Guide Scroll-Spy TOC & Fallback Reading Progress ---
function initGuideReadingLiveness() {
  if (document.body.dataset.page !== 'guide') return;

  const tocLinks = Array.from(document.querySelectorAll('.guide-toc a[href^="#"]'));
  const sections = tocLinks
    .map((link) => {
      const id = link.getAttribute('href').slice(1);
      const section = document.getElementById(id);
      return section ? { link, section } : null;
    })
    .filter(Boolean);

  if (sections.length > 0 && 'IntersectionObserver' in window) {
    const setCurrent = (activeLink) => {
      tocLinks.forEach((a) => {
        if (a === activeLink) a.setAttribute('aria-current', 'location');
        else a.removeAttribute('aria-current');
      });
    };

    setCurrent(sections[0].link);

    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((e) => e.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible.length > 0) {
          const match = sections.find((s) => s.section === visible[0].target);
          if (match) setCurrent(match.link);
        }
      },
      { rootMargin: '-18% 0px -65% 0px', threshold: 0 },
    );

    sections.forEach(({ section }) => observer.observe(section));
  }

  // Fallback reading progress for browsers without CSS scroll-driven animations
  const bar = document.querySelector('.read-progress');
  if (bar && !CSS.supports?.('animation-timeline', 'scroll()')) {
    let ticking = false;
    const update = () => {
      ticking = false;
      const max = document.documentElement.scrollHeight - window.innerHeight;
      const pct = max > 0 ? Math.min(Math.max(window.scrollY / max, 0), 1) : 0;
      bar.style.setProperty('--read-progress', pct.toFixed(4));
    };
    window.addEventListener(
      'scroll',
      () => {
        if (!ticking) {
          ticking = true;
          requestAnimationFrame(update);
        }
      },
      { passive: true },
    );
    update();
  }
}

// --- 10. Cross-Browser Mobile Craft (iOS :active, <details> WAAPI, Hero Scroll Fallback) ---
function initDisclosureFallback() {
  if (window.CSS?.supports?.('interpolate-size', 'allow-keywords')) return;
  const activeAnims = new WeakMap();

  document.addEventListener('click', (event) => {
    if (event.defaultPrevented) return;
    if (event.target.closest('a, button')) return;
    const summary = event.target.closest('details.disclosure > summary');
    if (!summary) return;
    const details = summary.parentElement;
    if (!(details instanceof HTMLDetailsElement)) return;
    if (prefersReducedMotion()) return;

    const body = details.querySelector(':scope > .disclosure-body');
    if (!body || typeof body.animate !== 'function') return;

    event.preventDefault();
    const prev = activeAnims.get(details);
    if (prev) prev.cancel();

    const isExpanding = !details.open || details.hasAttribute('data-collapsing');
    if (isExpanding) {
      details.removeAttribute('data-collapsing');
      details.open = true;
      const cs = getComputedStyle(body);
      const fullH = body.getBoundingClientRect().height;
      const padTop = cs.paddingTop;
      const padBottom = cs.paddingBottom;
      body.style.overflow = 'hidden';

      const anim = body.animate(
        [
          { height: '0px', paddingTop: '0px', paddingBottom: '0px', opacity: 0.78 },
          { height: `${fullH}px`, paddingTop: padTop, paddingBottom: padBottom, opacity: 1 },
        ],
        { duration: 220, easing: 'cubic-bezier(0.16, 1, 0.3, 1)' },
      );
      activeAnims.set(details, anim);
      const cleanup = () => {
        if (activeAnims.get(details) !== anim) return;
        body.style.overflow = '';
        activeAnims.delete(details);
      };
      anim.addEventListener('finish', cleanup, { once: true });
      anim.addEventListener('cancel', cleanup, { once: true });
    } else {
      details.setAttribute('data-collapsing', '');
      const cs = getComputedStyle(body);
      const fullH = body.getBoundingClientRect().height;
      const padTop = cs.paddingTop;
      const padBottom = cs.paddingBottom;
      body.style.overflow = 'hidden';

      const anim = body.animate(
        [
          { height: `${fullH}px`, paddingTop: padTop, paddingBottom: padBottom, opacity: 1 },
          { height: '0px', paddingTop: '0px', paddingBottom: '0px', opacity: 0.75 },
        ],
        { duration: 160, easing: 'cubic-bezier(0.2, 0, 0.35, 1)' },
      );
      activeAnims.set(details, anim);
      anim.addEventListener(
        'finish',
        () => {
          if (activeAnims.get(details) !== anim) return;
          details.open = false;
          details.removeAttribute('data-collapsing');
          body.style.overflow = '';
          activeAnims.delete(details);
        },
        { once: true },
      );
      anim.addEventListener(
        'cancel',
        () => {
          if (activeAnims.get(details) !== anim) return;
          body.style.overflow = '';
          activeAnims.delete(details);
        },
        { once: true },
      );
    }
  });
}

function initHeroScrollFallback() {
  const stage = document.querySelector('.hero-stage');
  const lockup = stage?.querySelector('.hero-lockup');
  if (!stage || !lockup) return;
  if (window.CSS?.supports?.('(animation-timeline: view()) and (animation-range: entry)')) return;

  let ticking = false;
  const update = () => {
    ticking = false;
    if (prefersReducedMotion()) {
      lockup.style.setProperty('--hero-scroll', '0');
      return;
    }
    const span = Math.max(stage.offsetHeight * 0.42, 1);
    const ratio = Math.min(Math.max(window.scrollY / span, 0), 1);
    lockup.style.setProperty('--hero-scroll', ratio.toFixed(4));
  };
  window.addEventListener(
    'scroll',
    () => {
      if (!ticking) {
        ticking = true;
        requestAnimationFrame(update);
      }
    },
    { passive: true },
  );
  window.addEventListener('resize', update, { passive: true });
  update();
}

function initTouchPressSupport() {
  // Enables CSS :active press feedback on iOS Safari without blocking scroll
  document.addEventListener('touchstart', () => {}, { passive: true });
}

// --- Boot ---
if (typeof document !== 'undefined') {
  syncFixPrompt();
  wireCopyControls();
  initScanAndChecker();
  initBackdropMotion();
  initGuideFilters();
  initGuideReadingLiveness();
  initDisclosureFallback();
  initHeroScrollFallback();
  initTouchPressSupport();
}

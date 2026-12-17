/**
 * cryptodoom — Core Client Controller (Zero External Dependencies)
 * - Single-source constant for the /llms.txt path
 * - Direct-copy agent prompt controls (top-right pill, checker results, and guides index)
 * - Optimistic SWR checker cache, live probe telemetry, in-place refresh, and impact lock-in
 * - Filterable guides ledger, scroll-spy TOC, and quiet WCAG 2.2.2 motion toggle
 */

import { evidenceGroups, hasCompleteHandshake, isCurrentReport, labels, ncaMarkdown, reportView, selectedLevels, staleAssessment } from './nca.js?v=1.2';

export const LLMS_PATH = '/llms.txt';
export const DEFAULT_ORIGIN = 'https://cryptodoom.hazem.sa';

const PAUSE_STORAGE_KEY = 'cryptodoom:motion-paused';
const CACHE_PREFIX = 'cryptodoom:report:v1.1:';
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

const HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

const BLOCKED_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.arpa',
  '.home.arpa',
  '.localdomain',
];

export function cleanHostname(raw) {
  let s = String(raw || '')
    .trim()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
    .split(/[/?#]/)[0]
    .replace(/^.*@/, '')
    .toLowerCase()
    .replace(/\.+$/, '');
  if ((s.match(/:/g) || []).length === 1) {
    s = s.replace(/:\d+$/, '');
  }
  s = s.replace(/\.+$/, '');
  if (!s || s.length > 253 || !HOSTNAME_RE.test(s) || /^\d+(?:\.\d+)+$/.test(s)) return '';
  if (s === 'localhost' || BLOCKED_SUFFIXES.some((sfx) => s.endsWith(sfx))) return '';
  return s;
}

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

function parseIPv6Groups(raw) {
  if (!raw || raw.includes('%')) return null;
  const halves = raw.split('::');
  if (halves.length > 2) return null;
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

export function cleanSSHTarget(raw) {
  let s = String(raw || '')
    .trim()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
    .split(/[/?#]/)[0]
    .replace(/^.*@/, '')
    .toLowerCase()
    .trim();

  if (!s) {
    return {
      ok: false,
      title: 'Invalid SSH target',
      detail: 'Enter a public SSH hostname, public IP address, or host:port such as github.com or ssh.example.com:2222.',
    };
  }

  let port = 22;
  if (s.startsWith('[')) {
    const closeIdx = s.indexOf(']');
    if (closeIdx < 1) {
      return { ok: false, title: 'Invalid SSH target', detail: `Malformed IPv6 target "${s}".` };
    }
    const rest = s.slice(closeIdx + 1);
    s = s.slice(1, closeIdx);
    if (rest) {
      if (!/^:\d{1,5}$/.test(rest)) {
        return { ok: false, title: 'Invalid SSH port', detail: `Invalid port suffix "${rest}".` };
      }
      port = Number.parseInt(rest.slice(1), 10);
    }
  } else if ((s.match(/:/g) || []).length === 1) {
    const [hostPart, portPart] = s.split(':');
    if (!/^\d{1,5}$/.test(portPart)) {
      return { ok: false, title: 'Invalid SSH port', detail: `Invalid port "${portPart}".` };
    }
    s = hostPart;
    port = Number.parseInt(portPart, 10);
  }

  if (!(port === 22 || port === 443 || (port >= 1024 && port <= 65535))) {
    return {
      ok: false,
      title: 'Disallowed SSH port',
      detail: `Hosted SSH checks allow port 22, 443, or 1024-65535 (got ${port}). Use the local cryptodoom CLI for other ports.`,
    };
  }

  s = s.replace(/\.+$/, '');
  if (!s || s.length > 253) {
    return { ok: false, title: 'Invalid SSH target', detail: 'Enter a valid public hostname or IP address.' };
  }

  if (/^\d+(?:\.\d+)+$/.test(s)) {
    const octets = parseIPv4Octets(s);
    if (!octets) {
      return { ok: false, title: 'Invalid IP address', detail: `"${s}" is not a valid IPv4 address.` };
    }
    if (isBlockedIPv4(octets)) {
      return {
        ok: false,
        title: 'Blocked private IP',
        detail: `Private, loopback, or reserved IP "${s}" cannot be scanned from the hosted checker. Use the local cryptodoom CLI with --allow-private for internal or VPN SSH hosts.`,
      };
    }
    const host = octets.join('.');
    return { ok: true, host, port, display: port === 22 ? host : `${host}:${port}` };
  }

  if (s.includes(':')) {
    const groups = parseIPv6Groups(s);
    if (!groups) {
      return { ok: false, title: 'Invalid IP address', detail: `"${s}" is not a valid IPv6 address.` };
    }
    if (isBlockedIPv6(groups)) {
      return {
        ok: false,
        title: 'Blocked private IP',
        detail: `Non-global or reserved IPv6 address "${s}" cannot be scanned from the hosted checker. Use the local cryptodoom CLI with --allow-private for internal SSH hosts.`,
      };
    }
    return { ok: true, host: s, port, display: port === 22 ? s : `[${s}]:${port}` };
  }

  if (s === 'localhost' || BLOCKED_SUFFIXES.some((sfx) => s.endsWith(sfx))) {
    return {
      ok: false,
      title: 'Blocked local hostname',
      detail: `Local or reserved hostname "${s}" cannot be scanned from the hosted checker. Use the local cryptodoom CLI with --allow-private for internal SSH hosts.`,
    };
  }

  if (!HOSTNAME_RE.test(s)) {
    return {
      ok: false,
      title: 'Invalid SSH target',
      detail: 'Enter a public SSH hostname, public IP address, or host:port such as github.com or ssh.example.com:2222.',
    };
  }

  return { ok: true, host: s, port, display: port === 22 ? s : `${s}:${port}` };
}

// --- 1. Context-Aware Agent Prompts ---
export function buildFixPrompt({ page, host, mode, port, fixGoal, guidePath, nca, includeSSH } = {}) {
  const origin = getOrigin();
  const instructionsUrl = `${origin}${LLMS_PATH}`;
  if (nca || guidePath === '/guides/nca.md') {
    const target = nca === 'moderate' || nca === 'advanced'
      ? `Assess the NCS-2:2026 ${labels[nca]} target state.`
      : 'Compare both levels of NCS-2:2026. Confirm the required level before editing.';
    let source = 'Start from the local inventory.';
    if (host) {
      const query = new URLSearchParams({ nca, format: 'md' });
      if (mode === 'ssh') {
        query.set('target', host);
        query.set('port', String(port || 22));
      } else {
        query.set('host', host);
        if (includeSSH) query.set('ssh', 'true');
      }
      source = `Review the current report at ${origin}/api/v1/${mode === 'ssh' ? 'ssh' : 'check'}?${query} and verify its timestamp.`;
    }
    return `Read ${origin}/guides/nca.md. ${target} ${source} Address confirmed gaps by clause and verify the changes. Keep owner evidence local and list unresolved items.`;
  }
  if (guidePath && guidePath.startsWith('/guides/')) {
    return `Read ${instructionsUrl} and ${origin}${guidePath}, then apply its post-quantum migration steps to this codebase.`;
  }
  if (page === 'checker' && host) {
    const goal = fixGoal || 'confirm the applicable policy, complete the check and address confirmed findings';
    if (mode === 'ssh') {
      const target = port && port !== 22 ? `${host}:${port}` : host;
      return `Read ${instructionsUrl} and ${origin}/guides/ssh-openssh-and-libs-pqc.md, then ${goal} on ${target}.`;
    }
    return `Read ${instructionsUrl}, then ${goal} on ${host}.`;
  }
  if (page === 'guide') {
    return `Read ${instructionsUrl} and ${origin}/guides/go-tls-mlkem.md. Confirm the applicable policy, then migrate Go TLS and key establishment. Test permitted peers and verify that prohibited options are rejected.`;
  }
  return `Read ${instructionsUrl} and follow its post-quantum cryptography migration instructions.`;
}

function syncFixPrompt(opts = {}) {
  const page = opts.page || document.body.dataset.page || 'landing';
  const host = opts.host ?? document.body.dataset.checkedHost ?? '';
  const mode = opts.mode || document.body.dataset.checkedMode || 'web';
  const port = opts.port ?? Number(document.body.dataset.checkedPort || 0);
  const fixGoal = opts.fixGoal ?? document.body.dataset.checkedFixGoal ?? '';
  const nca = document.getElementById('report-target')?.value;
  const prompt = buildFixPrompt({ page, host, mode, port, fixGoal, nca, includeSSH: opts.includeSSH });

  for (const id of ['fix-it-trigger', 'result-fix-btn']) {
    const el = document.getElementById(id);
    if (el) el.setAttribute('data-copy-text', prompt);
  }
}

// --- 2. Accessible Direct Copy Controls ---
const copyTimers = new WeakMap();
const copyRafs = new WeakMap();
let lastAnnouncement = '';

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

  let announced = message;
  if (announced === lastAnnouncement) announced += '\u00A0';
  lastAnnouncement = announced;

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
    feedbackEl.textContent = state === 'ok' ? 'Copied' : 'Copy failed';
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
    setCopyVisual(button, 'ok', 'Copied');
  } else {
    setCopyVisual(button, 'fail', 'Copy failed');
  }
}

async function performCopy(button, target) {
  const text = target.matches('input, textarea') ? target.value : target.innerText.trim();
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

// --- 6. Optimistic SWR Client Cache for Checker Reports ---
function cacheKey(mode, host, portOrFlag) {
  return `${CACHE_PREFIX}${mode}|${host}|${portOrFlag}`;
}

function readCachedReport(mode, host, portOrFlag) {
  try {
    const raw = sessionStorage.getItem(cacheKey(mode, host, portOrFlag));
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed.savedAt !== 'number' || !parsed.report || !isCurrentReport(parsed.report)) return null;
    if (Date.now() - parsed.savedAt > CACHE_TTL_MS) {
      sessionStorage.removeItem(cacheKey(mode, host, portOrFlag));
      return null;
    }
    return parsed.report;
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
    sessionStorage.setItem(
      cacheKey(mode, host, portOrFlag),
      JSON.stringify({ savedAt: Date.now(), report }),
    );
  } catch {
    // ignore quota errors
  }
}

// --- 7. Live Multi-Protocol Checker ---
function fallbackStatus(result) {
  if (result.classical_fallback_inconclusive) return 'unconfirmed';
  return result.classical_fallback_ok ? 'OK' : 'failed';
}

export function buildProtocolRows(report) {
  const rows = [];

  if (report.http3) {
    let text = 'Not advertised';
    let tone = 'muted';
    if (report.http3.advertised) {
      if (report.http3.udp_fragmentation_suspected) {
        text = 'PQ QUIC failed while classical QUIC succeeded, likely UDP MTU drop';
        tone = 'warn';
      } else if (report.http3.reachable) {
        text = `${report.http3.negotiated_group || 'connected'} (ALPN ${report.http3.alpn || 'h3'}, classical fallback ${fallbackStatus(report.http3)})`;
        tone = report.http3.is_pq_hybrid && !report.http3.classical_fallback_inconclusive ? 'pass' : 'warn';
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
        const anyPQ = hosts.some((h) => h.is_pq_hybrid);
        const anySTARTTLS = hosts.some((h) => h.starttls);
        const parts = hosts.map((h) =>
          h.error || !h.reachable ? `${h.host}: STARTTLS unconfirmed` : h.starttls ? `${h.host}: ${h.negotiated_group || h.protocol || 'STARTTLS'}` : `${h.host}: no STARTTLS`,
        );
        if (report.email_mx.mta_sts_found) parts.push(`MTA-STS: ${report.email_mx.mta_sts_mode}`);
        if (report.email_mx.dane_rotation_hazard) parts.push('DANE TLSA present');
        text = parts.join(' · ');
        tone = hosts.some(h => h.error || !h.reachable) ? 'muted' : anyPQ ? 'pass' : anySTARTTLS ? 'warn' : 'fail';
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
      tone = report.ssh.is_pq_kex && report.ssh.classical_fallback_ok ? 'pass' : 'warn';
    }
    rows.push({ label: 'SSH (port 22)', tone, text });
  }

  const oidc = report.oidc;
  if (oidc?.checked && (oidc.discovered || oidc.error)) {
    const confirmed = !oidc.error && oidc.key_algorithms?.length;
    rows.push({
      label: 'OIDC and JWKS',
      tone: confirmed ? 'info' : 'muted',
      text: confirmed ? `Published keys: ${oidc.key_algorithms.join(', ')}` : 'Signing keys unconfirmed',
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

function isSafeRelativeHref(href) {
  return typeof href === 'string' && href.startsWith('/') && !href.startsWith('//');
}

function animateNumber(el, from, to, duration, onFormat) {
  if (prefersReducedMotion() || from === to) {
    onFormat(to);
    return () => {};
  }
  onFormat(from);
  let raf = 0;
  let start = null;
  function frame(now) {
    if (start === null) start = now;
    const t = Math.max(0, Math.min((now - start) / duration, 1));
    const eased = 1 - Math.pow(1 - t, 3);
    const val = Math.round(from + (to - from) * eased);
    onFormat(val);
    if (t < 1) {
      raf = requestAnimationFrame(frame);
    }
  }
  raf = requestAnimationFrame(frame);
  return () => cancelAnimationFrame(raf);
}

function setScoreMeter(meter, score, max, tone, { sweep = true } = {}) {
  if (!meter) return;
  const safeMax = max || 100;
  const ratio = Math.max(0, Math.min(score / safeMax, 1));
  meter.setAttribute('aria-valuemax', String(safeMax));
  meter.setAttribute('aria-valuenow', String(score));
  meter.dataset.tone = tone;
  meter.style.setProperty('--meter-ratio', ratio.toFixed(4));
  meter.classList.remove('is-sweeping');
  if (sweep && !prefersReducedMotion()) {
    void meter.offsetWidth;
    meter.classList.add('is-sweeping');
  }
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

  if (scanInput && scanForm) {
    scanInput.addEventListener('input', () => {
      scanForm.removeAttribute('data-invalid');
    });
  }

  if (scanForm && !isCheckerPage) {
    scanForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const host = cleanHostname(scanInput?.value);
      if (!host) {
        shakeForm(scanForm);
        scanInput?.focus();
        return;
      }
      const submitBtn = scanForm.querySelector('.scan-submit');
      if (submitBtn) {
        submitBtn.setAttribute('data-busy', '');
        submitBtn.textContent = 'Scanning...';
      }
      window.location.href = `/checker/?host=${encodeURIComponent(host)}`;
    });
    return;
  }

  if (!isCheckerPage) return;

  const titleEl = document.getElementById('main-content');
  const idleSubEl = document.getElementById('checker-idle-sub');
  const statusSlot = document.getElementById('checker-status-slot');
  const scoreReadout = document.getElementById('score-readout');
  const errorPanel = document.getElementById('checker-error');
  const errorTitleEl = document.getElementById('checker-error-title');
  const errorDetailEl = document.getElementById('checker-error-detail');
  const retryBtn = document.getElementById('retry-probe');
  const probeTelemetry = document.getElementById('check-in-progress');
  const probePhaseEl = document.getElementById('probe-phase-label');
  const probeElapsedEl = document.getElementById('probe-elapsed');
  const probeProgressBar = document.getElementById('probe-progress-bar');
  const probeStepEls = Array.from(document.querySelectorAll('#probe-steps li'));
  const skeletonPanel = document.getElementById('checker-skeleton');
  const resultPanel = document.getElementById('check-result');
  const announceEl = document.getElementById('checker-announce');
  const replayBtn = document.getElementById('replay-probe');
  const resultFixBtn = document.getElementById('result-fix-btn');
  const profile = document.getElementById('report-target');
  const ncaPanel = document.getElementById('nca-report');
  const modeBtns = Array.from(document.querySelectorAll('.mode-btn[data-check-mode]'));
  const scanLabelEl = document.getElementById('scan-host-label');
  const exampleDatalist = document.getElementById('example-hosts');
  const presetBtns = Array.from(document.querySelectorAll('.preset-btn[data-preset]'));

  let activeMode = 'web';
  let activeController = null;
  let lastRequest;
  let lastRenderedReport = null;
  let lastCacheHeader;
  let telemetryTimer = 0;
  let scanningDelayTimer = 0;
  let cancelAnims = [];

  const MODE_META = {
    web: {
      idleTitle: 'Check a domain',
      idleSub: 'Score live TLS, certificates, and post-quantum readiness.',
      label: 'Scan a domain',
      placeholder: 'Enter a domain...',
      inputMode: 'url',
      examples: ['cloudflare.com', 'github.com', 'letsencrypt.org'],
      steps: ['TLS 1.3 and ML-KEM', 'Fallback and cert chain', 'HTTP/3, MX, and DNSSEC', 'Score'],
    },
    ssh: {
      idleTitle: 'Check an SSH host',
      idleSub: 'Test a public SSH hostname, IP, or host:port for hybrid ML-KEM key exchange.',
      label: 'Scan an SSH hostname, IP, or host:port',
      placeholder: 'hostname, IP, or host:port...',
      inputMode: 'text',
      examples: ['github.com', 'gitlab.com', 'ssh.github.com:443'],
      steps: ['TCP and SSH banner', 'Pre-auth ML-KEM KEX', 'Classical fallback and host keys', 'Score'],
    },
  };

  function setActiveMode(mode, { focusInput = false } = {}) {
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

    const state = document.body.dataset.checkerState || 'idle';
    if (state === 'idle' || state === 'error') {
      if (titleEl) titleEl.textContent = meta.idleTitle;
      if (idleSubEl) idleSubEl.textContent = meta.idleSub;
      if (state === 'error') setCheckerState('idle');
    }

    scanForm?.removeAttribute('data-invalid');
    if (focusInput && scanInput) {
      scanInput.focus();
      scanInput.select();
    }
  }

  function stopAnimations() {
    cancelAnims.forEach((fn) => fn());
    cancelAnims = [];
  }

  function clearScanDelay() {
    if (scanningDelayTimer) {
      clearTimeout(scanningDelayTimer);
      scanningDelayTimer = 0;
    }
    const submitBtn = scanForm?.querySelector('.scan-submit');
    if (submitBtn) submitBtn.removeAttribute('data-busy');
  }

  function stopTelemetry() {
    clearScanDelay();
    if (telemetryTimer) {
      clearInterval(telemetryTimer);
      telemetryTimer = 0;
    }
    setBackdropScanning(false);
  }

  function setRefreshing(active) {
    document.body.dataset.refreshing = active ? 'true' : 'false';
    resultPanel?.setAttribute('aria-busy', active ? 'true' : 'false');
    if (replayBtn) {
      if (active) replayBtn.setAttribute('data-refreshing', '');
      else replayBtn.removeAttribute('data-refreshing');
    }
    const cacheBadge = document.getElementById('result-cache-badge');
    if (active && cacheBadge) {
      cacheBadge.innerHTML = '<span class="live-dot is-pulsing" aria-hidden="true"></span><span>Refreshing...</span>';
    }
    setBackdropScanning(active);
  }

  function startTelemetry(mode, includeLegacySSH = false) {
    stopTelemetry();
    setBackdropScanning(true);
    const startTs = performance.now();
    const isSSH = mode === 'ssh';
    const stepLabels = MODE_META[isSSH ? 'ssh' : 'web'].steps;
    probeStepEls.forEach((li, idx) => {
      if (stepLabels[idx]) li.textContent = stepLabels[idx];
    });
    const phases = isSSH
      ? [
          { at: 0, text: 'Connecting to SSH port and reading server banner' },
          { at: 450, text: 'Handshaking pre-auth mlkem768x25519-sha256 KEX' },
          { at: 1050, text: 'Testing classical fallback and inspecting host keys' },
          { at: 1750, text: 'Scoring SSH post-quantum readiness' },
        ]
      : [
          { at: 0, text: 'Handshaking TLS 1.3 with X25519MLKEM768' },
          { at: 450, text: 'Checking classical fallback and certificate chain' },
          { at: 1050, text: includeLegacySSH ? 'Checking HTTP/3, MX, DNSSEC, and SSH :22' : 'Checking HTTP/3, MX, and DNSSEC' },
          { at: 1850, text: 'Scoring post-quantum readiness' },
        ];

    const renderTick = () => {
      const elapsedMs = performance.now() - startTs;
      if (probeElapsedEl) {
        probeElapsedEl.textContent = `${(elapsedMs / 1000).toFixed(1)}s`;
      }
      let activeIdx = 0;
      for (let i = 0; i < phases.length; i++) {
        if (elapsedMs >= phases[i].at) activeIdx = i;
      }
      if (probePhaseEl) {
        probePhaseEl.textContent =
          elapsedMs > 3800
            ? 'Waiting on probe container or remote host...'
            : phases[activeIdx].text;
      }
      probeStepEls.forEach((li, idx) => {
        if (idx < activeIdx) li.dataset.stepState = 'done';
        else if (idx === activeIdx) li.dataset.stepState = 'active';
        else li.dataset.stepState = 'pending';
      });
      if (probeProgressBar) {
        const pct = Math.min(92, Math.round(18 + 74 * (1 - Math.exp(-elapsedMs / 1600))));
        probeProgressBar.value = pct;
      }
    };

    renderTick();
    telemetryTimer = setInterval(renderTick, 100);
  }

  function applyCheckerState(state) {
    document.body.dataset.checkerState = state;
    if (idleSubEl) idleSubEl.hidden = state !== 'idle';
    if (probeTelemetry) probeTelemetry.hidden = state !== 'scanning';
    if (skeletonPanel) skeletonPanel.hidden = state !== 'scanning';
    if (errorPanel) errorPanel.hidden = state !== 'error';
    if (statusSlot) statusSlot.hidden = state !== 'result';
    if (scoreReadout) scoreReadout.hidden = state !== 'result';
    if (resultPanel) resultPanel.hidden = state !== 'result';
  }

  function setCheckerState(state) {
    if (document.body.dataset.checkerState === state) return;
    applyCheckerState(state);
  }

  function showError(title, detail, hostLabel) {
    stopTelemetry();
    setRefreshing(false);
    profile.disabled = false;
    if (titleEl) titleEl.textContent = hostLabel || MODE_META[activeMode].idleTitle;
    if (errorTitleEl) errorTitleEl.textContent = title;
    if (errorDetailEl) errorDetailEl.textContent = detail;
    setCheckerState('error');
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
      { key: 'nca_moderate', name: 'Saudi NCA Moderate' },
      { key: 'nca_advanced', name: 'Saudi NCA Advanced' },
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

  function renderNCA(view) {
    const levels = selectedLevels(view.nca_target);
    const summary = levels.map((level) => `${labels[level]} — ${view.compliance_profiles['nca_' + level].summary}`).join(' ');
    const groups = evidenceGroups(view.nca, levels);
    const tone = groups.some(g => g.states.some(s => s.status === 'fail')) ? 'fail' : 'warn';
    const badge = makeStateBadge(tone, tone === 'fail' ? 'NCA · Action required' : 'NCA · Incomplete');
    badge.dataset.resStatus = '';
    statusSlot.replaceChildren(badge);
    scoreReadout.querySelector('[data-res-verdict]').textContent = summary;
    resetCopyVisual(resultFixBtn);
    resultFixBtn.className = 'primary-pill-btn js-only';
    resultFixBtn.querySelector('[data-copy-label]').textContent = 'Copy NCA prompt';
    document.getElementById('nca-title').textContent = `${view.nca.edition} · ${levels.map((level) => labels[level]).join(' and ')}`;
    document.getElementById('nca-scope').textContent = `${view.mode.toUpperCase()} · port ${view.port} · ${view.checked_at} · revision ${view.nca.revision}. ${view.nca.scope}`;
    const tones = { pass: 'pass', fail: 'fail', review: 'warn' };
    document.getElementById('nca-list').replaceChildren(...groups.map(({ issue, owner, members, states, actions }) => {
      const row = document.createElement('li');
      row.className = 'compliance-row';
      const head = document.createElement('div');
      head.className = 'compliance-row-head';
      const name = document.createElement('strong');
      name.className = 'compliance-name';
      name.textContent = `${issue} — ${owner}`;
      head.append(name);
      for (const { level, status } of states) {
        head.append(makeStateBadge(tones[status] || 'info', `${labels[level]} · ${status.replaceAll('_', ' ')}`));
      }
      const action = document.createElement('p');
      action.textContent = actions.join(' ');
      row.append(head, action);
      let evidence = row;
      if (members.length > 1) {
        evidence = document.createElement('details');
        const summary = document.createElement('summary');
        summary.textContent = `${members.length} checks`;
        evidence.append(summary);
        row.append(evidence);
      }
      for (const c of members) {
        const detail = document.createElement('p');
        const states = members.length > 1 ? levels.map(level => `${labels[level]} ${c[level].replaceAll('_', ' ')}`) : [];
        detail.textContent = [`§${c.clause}`, c.item === issue ? '' : c.item, c.observed, ...states].filter(Boolean).join(' · ');
        evidence.append(detail);
      }
      return row;
    }));
    if (announceEl) announceEl.textContent = `${view.host}. ${summary}`;
    setCheckerState('result');
  }

  function renderResult(report, cacheHeader, { impact = true, inPlace = false } = {}) {
    if (!resultPanel || !scoreReadout) return;

    stopTelemetry();
    stopAnimations();
    setRefreshing(false);
    profile.disabled = false;

    const isSSH = report.mode === 'ssh';
    const port = report.port || (isSSH ? 22 : 443);
    const displayTarget =
      isSSH && port !== 22
        ? report.host.includes(':')
          ? `[${report.host}]:${port}`
          : `${report.host}:${port}`
        : report.host;

    const prevScore = inPlace && lastRenderedReport ? lastRenderedReport.score : 0;
    lastRenderedReport = report;
    lastCacheHeader = cacheHeader;

    document.body.dataset.checkedHost = report.host;
    document.body.dataset.checkedMode = isSSH ? 'ssh' : 'web';
    document.body.dataset.checkedPort = String(port);
    document.body.dataset.checkedFixGoal = report.fix_goal || '';
    syncFixPrompt({
      page: 'checker',
      host: report.host,
      mode: isSSH ? 'ssh' : 'web',
      port,
      fixGoal: report.fix_goal,
      includeSSH: lastRequest?.legacyIncludeSSH,
    });

    const jsonLink = document.getElementById('result-json-link');
    const mdLink = document.getElementById('result-md-link');
    ncaPanel.hidden = !profile.value;
    scoreReadout.toggleAttribute('data-nca', !!profile.value);
    if (profile.value) {
      const view = reportView(report, profile.value);
      if (!view) return showError('Assessment unavailable', staleAssessment, displayTarget);
      if (titleEl) titleEl.textContent = displayTarget;
      jsonLink.href = 'data:application/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(view, null, 2));
      mdLink.href = 'data:text/markdown;charset=utf-8,' + encodeURIComponent(ncaMarkdown(view));
      jsonLink.download = `nca-${profile.value}.json`;
      mdLink.download = `nca-${profile.value}.md`;
      return renderNCA(view);
    }
    jsonLink.removeAttribute('download');
    mdLink.removeAttribute('download');
    if (isSSH) {
      const sshParams = new URLSearchParams({ target: report.host });
      if (port !== 22) sshParams.set('port', String(port));
      if (jsonLink) jsonLink.setAttribute('href', `/api/v1/ssh?${sshParams.toString()}`);
      const sshMdParams = new URLSearchParams(sshParams);
      sshMdParams.set('format', 'md');
      if (mdLink) mdLink.setAttribute('href', `/api/v1/ssh?${sshMdParams.toString()}`);
    } else {
      const apiParams = new URLSearchParams({ host: report.host });
      if (lastRequest?.legacyIncludeSSH) apiParams.set('ssh', 'true');
      if (jsonLink) jsonLink.setAttribute('href', `/api/v1/check?${apiParams.toString()}`);
      const mdParams = new URLSearchParams(apiParams);
      mdParams.set('format', 'md');
      if (mdLink) mdLink.setAttribute('href', `/api/v1/check?${mdParams.toString()}`);
    }

    const cacheBadge = document.getElementById('result-cache-badge');
    if (cacheBadge) {
      const isLive = cacheHeader !== 'HIT';
      cacheBadge.innerHTML = '';
      if (isLive) {
        const dot = document.createElement('span');
        dot.className = 'live-dot state-pass';
        dot.setAttribute('aria-hidden', 'true');
        cacheBadge.append(dot);
      }
      const txt = document.createElement('span');
      const modeTag = isSSH ? `SSH :${port} · ` : '';
      txt.textContent = `${modeTag}${isLive ? 'Live' : 'Cached'} · ${report.duration_ms} ms`;
      cacheBadge.append(txt);
    }

    const statusTone = report.tone || 'warn';
    const gradeTone = report.grade === 'F' ? 'fail' : statusTone;
    scoreReadout.setAttribute('data-tone', gradeTone);

    if (resultFixBtn) {
      const needsFix = gradeTone !== 'pass';
      resetCopyVisual(resultFixBtn);
      resultFixBtn.className = needsFix ? 'primary-pill-btn js-only' : 'quiet-btn js-only';
      const labelEl = resultFixBtn.querySelector('[data-copy-label]');
      if (labelEl) {
        labelEl.textContent = needsFix ? 'Copy fix prompt' : isSSH ? 'Copy SSH prompt' : 'Copy audit prompt';
      }
    }

    const statusEl = statusSlot?.querySelector('[data-res-status]');
    if (statusEl) {
      const nextStatus = makeStateBadge(gradeTone, report.status_label || report.status);
      nextStatus.dataset.resStatus = '';
      statusEl.replaceWith(nextStatus);
    }

    if (titleEl) titleEl.textContent = displayTarget;
    scoreReadout.querySelector('[data-res-verdict]').textContent = report.verdict;

    scoreReadout.querySelector('.score-figure').hidden = !report.grade;
    resultPanel.querySelector('.score-pillars').hidden = !report.grade;
    const gradeEl = scoreReadout.querySelector('[data-res-grade]');
    gradeEl.textContent = report.grade;
    gradeEl.setAttribute('aria-label', `Grade ${report.grade}`);

    const totalEl = scoreReadout.querySelector('[data-res-total]');
    const digitWidth = `${String(report.score).length}ch`;
    const numSpan = document.createElement('span');
    numSpan.className = 'score-num';
    numSpan.style.minInlineSize = digitWidth;
    const denomSpan = document.createElement('span');
    denomSpan.className = 'score-denom';
    denomSpan.textContent = ' / 100';
    totalEl.replaceChildren(numSpan, denomSpan);
    const renderScoreText = (val) => {
      numSpan.textContent = String(val);
    };

    const traffic = report.breakdown.traffic_encryption;
    const cert = report.breakdown.certificate_chain;
    const trafficTone = traffic.score >= 50 ? 'pass' : traffic.score >= 30 ? 'warn' : 'fail';
    const certTone = cert.score >= 36 ? 'pass' : cert.score === 0 ? 'fail' : 'warn';

    const trafficLabelEl = resultPanel.querySelector('[data-res-traffic-label]');
    if (trafficLabelEl) trafficLabelEl.textContent = traffic.label || (isSSH ? 'Key exchange' : 'Traffic encryption');
    const trafficEl = resultPanel.querySelector('[data-res-traffic]');
    trafficEl.textContent = `${traffic.score} / ${traffic.max}`;
    trafficEl.className = `score-pillar-val tabular state-${trafficTone}`;
    resultPanel.querySelector('[data-res-traffic-detail]').textContent = traffic.detail;
    const trafficMeter = document.getElementById('traffic-meter');
    trafficMeter?.setAttribute('aria-label', `${traffic.label || (isSSH ? 'Key exchange' : 'Traffic encryption')} score`);

    const certLabelEl = resultPanel.querySelector('[data-res-cert-label]');
    if (certLabelEl) certLabelEl.textContent = cert.label || (isSSH ? 'Host keys and hygiene' : 'Certificate chain');
    const certEl = resultPanel.querySelector('[data-res-cert]');
    certEl.textContent = `${cert.score} / ${cert.max}`;
    certEl.className = `score-pillar-val tabular state-${certTone}`;
    resultPanel.querySelector('[data-res-cert-detail]').textContent = cert.detail;
    const certMeter = document.getElementById('cert-meter');
    certMeter?.setAttribute('aria-label', `${cert.label || (isSSH ? 'Host keys and hygiene' : 'Certificate chain')} score`);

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
      if (targetEl) targetEl.textContent = `${report.host}:${port}`;
      const bannerEl = resultPanel.querySelector('[data-ssh-banner]');
      if (bannerEl) bannerEl.textContent = s.banner || (s.reachable ? 'n/a' : 'Unreachable');

      const kexCell = resultPanel.querySelector('[data-ssh-kex]');
      if (kexCell) {
        const kexCode = document.createElement('code');
        kexCode.textContent = s.negotiated_kex || 'none';
        let kexTone = 'fail';
        let kexWord = 'Classical only';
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
        kexCell.replaceChildren(kexCode, document.createTextNode(' '), makeStateBadge(kexTone, kexWord));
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
        hostKeyCell.replaceChildren(hkCode, document.createTextNode(' '), makeStateBadge(hkTone, hkWord));
      }

      const sshFbCell = resultPanel.querySelector('[data-ssh-fallback]');
      if (sshFbCell) {
        const pending = unavailable || s.classical_fallback_inconclusive;
        sshFbCell.replaceChildren(makeStateBadge(
          pending ? 'muted' : s.classical_fallback_ok ? 'pass' : 'warn',
          unavailable || `Classical KEX ${fallbackStatus(s)}`,
        ));
      }

      const sshHygieneCell = resultPanel.querySelector('[data-ssh-hygiene]');
      if (sshHygieneCell) {
        if (unavailable) {
          sshHygieneCell.replaceChildren(makeStateBadge('muted', unavailable));
        } else {
          const issues = [
            ...(s.weak_algorithms || []).map((a) => `Weak: ${a}`),
            ...(s.legacy_experimental_drafts || []).map((a) => `Deprecated draft: ${a}`),
          ];
          sshHygieneCell.replaceChildren(
            makeStateBadge(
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
      negCell.replaceChildren(negCode, document.createTextNode(' '), makeStateBadge(negTone, negWord));

      // A timeout cannot establish whether the server supports a feature.
      const timedOut = new Set(report.tls.inconclusive_checks || []);
      const fbCell = resultPanel.querySelector('[data-res-fallback]');
      if (!report.tls.reachable) {
        fbCell.replaceChildren(makeStateBadge('muted', 'Unreachable'));
      } else if (timedOut.has('classical_tls13_fallback')) {
        fbCell.replaceChildren(makeStateBadge('info', 'Classical TLS 1.3 not confirmed (timed out)'));
      } else {
        fbCell.replaceChildren(
          makeStateBadge(
            report.tls.classical_tls13_fallback_ok ? 'pass' : 'fail',
            report.tls.classical_tls13_fallback_ok ? 'Classical TLS 1.3 OK' : 'Classical TLS 1.3 failed',
          ),
        );
      }

      const hygieneCell = resultPanel.querySelector('[data-res-hygiene]');
      if (!report.tls.reachable) {
        hygieneCell.replaceChildren(makeStateBadge('muted', 'Unreachable'));
      } else {
        const hygieneIssues = [];
        if (report.tls.tls10_accepted) hygieneIssues.push('TLS 1.0 accepted');
        if (report.tls.tls11_accepted) hygieneIssues.push('TLS 1.1 accepted');
        if (report.tls.static_rsa_accepted) hygieneIssues.push('Static RSA accepted');
        if (report.tls.middlebox_mtu_drop) hygieneIssues.push('Middlebox MTU drop');
        if (report.tls.hello_retry_request) hygieneIssues.push('HRR observed');
        const unconfirmed = ['tls10', 'tls11', 'static_rsa', 'pq_clienthello_drop'].filter((id) => timedOut.has(id));
        if (hygieneIssues.length === 0 && unconfirmed.length > 0) {
          hygieneCell.replaceChildren(makeStateBadge('info', `Not confirmed (timed out): ${unconfirmed.join(', ')}`));
        } else {
          hygieneCell.replaceChildren(
            makeStateBadge(
              hygieneIssues.length === 0 ? 'pass' : report.tls.hello_retry_request && hygieneIssues.length === 1 ? 'info' : 'fail',
              hygieneIssues.length === 0 ? 'Clean (no TLS 1.0/1.1 or static RSA)' : hygieneIssues.join(' · '),
            ),
          );
        }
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
          td.append(makeStateBadge(row.tone, row.text));
          tr.append(th, td);
          return tr;
        });
        protoBody.replaceChildren(...trs);
        protoWrap.hidden = false;
      } else if (protoWrap) {
        protoWrap.hidden = true;
      }
    }

    renderComplianceProfiles(report);

    // Findings ledger with capped stagger entrance
    const findingsHeading = document.getElementById('remediation');
    const rawFindings = report.findings || [];
    const hasActionable = rawFindings.some((f) => f.severity === 'fail' || f.severity === 'warn');
    if (findingsHeading) {
      findingsHeading.textContent = hasActionable ? 'What to fix' : 'Findings';
    }

    const list = resultPanel.querySelector('.findings-ledger');
    const items = rawFindings.map((f, idx) => {
      const li = document.createElement('li');
      li.className = impact ? 'finding-row is-entering' : 'finding-row';
      if (impact) {
        li.style.setProperty('--stagger-delay', `${Math.min(idx * 25, 75)}ms`);
      }
      li.dataset.severity = f.severity || 'info';

      const head = document.createElement('div');
      head.className = 'finding-head';
      const impactSpan = document.createElement('span');
      impactSpan.className = 'finding-impact tabular';
      impactSpan.textContent = f.impact || '';
      head.append(makeStateBadge(f.severity || 'info', f.label || f.severity || 'Info'), impactSpan);

      const h3 = document.createElement('h3');
      h3.className = 'finding-title';
      h3.textContent = f.title || '';

      const p = document.createElement('p');
      p.textContent = f.detail || '';

      li.append(head, h3, p);

      const actions = document.createElement('div');
      actions.className = 'finding-actions';
      if (isSafeRelativeHref(f.fix_href) && f.fix_label) {
        const a1 = document.createElement('a');
        a1.href = f.fix_href;
        a1.textContent = f.fix_label;
        actions.append(a1);
      }
      if (isSafeRelativeHref(f.ref_href) && f.ref_label) {
        const a2 = document.createElement('a');
        a2.href = f.ref_href;
        a2.textContent = f.ref_label;
        actions.append(a2);
      }
      if (actions.childNodes.length > 0) li.append(actions);
      return li;
    });
    if (items.length === 0) {
      const li = document.createElement('li');
      li.className = 'finding-row';
      const head = document.createElement('div');
      head.className = 'finding-head';
      head.append(makeStateBadge('pass', 'Pass'));
      const p = document.createElement('p');
      p.textContent = isSSH ? 'No SSH issues found.' : 'No issues found across checked protocols.';
      li.append(head, p);
      items.push(li);
    }
    list.replaceChildren(...items);

    const verifyHint = document.getElementById('verify-summary-hint');
    const verifyHead = document.getElementById('verify-head-label');
    if (verifyHint) verifyHint.textContent = isSSH ? 'OpenSSH 10.0+ and CLI' : 'OpenSSL 3.5+ and CLI';
    if (verifyHead) verifyHead.textContent = isSSH ? 'Independent local check with OpenSSH 10.0+' : 'Independent local check with OpenSSL 3.5+';

    const verifyCmd = document.getElementById('checker-verify-cmd');
    if (verifyCmd) {
      if (isSSH) {
        verifyCmd.textContent =
          report.openssl_verify_commands && report.openssl_verify_commands.length > 0
            ? `# 1) Hybrid PQ KEX (RFC 10042)\n${report.openssl_verify_commands[0]}\n# 2) Classical KEX fallback\n${report.openssl_verify_commands[1] || ''}`
            : `# 1) Hybrid PQ KEX (RFC 10042)\nssh -vvv -o BatchMode=yes -o PreferredAuthentications=none -o KexAlgorithms=mlkem768x25519-sha256 -p ${port} ${report.host} 2>&1 | grep -E 'kex: algorithm|host key algorithm'`;
      } else {
        verifyCmd.textContent =
          report.openssl_verify_commands && report.openssl_verify_commands.length > 0
            ? `# 1) Hybrid PQ negotiation\n${report.openssl_verify_commands[0]}\n# 2) Classical TLS 1.3 fallback\n${report.openssl_verify_commands[1] || ''}`
            : `# 1) Hybrid PQ negotiation\nopenssl s_client -connect ${report.host}:${port} -servername ${report.host} -tls1_3 -groups X25519MLKEM768 -brief </dev/null`;
      }
    }

    setCheckerState('result');

    // Focal impact-frame lock-in + synchronized CSS meter sweep and tabular roll-up
    const doImpact = report.grade && impact && !prefersReducedMotion();
    setScoreMeter(trafficMeter, traffic.score, traffic.max || 60, trafficTone, { sweep: doImpact });
    setScoreMeter(certMeter, cert.score, cert.max || 40, certTone, { sweep: doImpact });

    if (doImpact) {
      scoreReadout.classList.remove('is-impact');
      void scoreReadout.offsetWidth;
      scoreReadout.classList.add('is-impact');
      pulseBackdrop(gradeTone);
      cancelAnims.push(animateNumber(totalEl, prevScore, report.score, 260, renderScoreText));
    } else {
      scoreReadout.classList.remove('is-impact');
      renderScoreText(report.score);
    }
  }

  async function runLiveProbe(
    rawInput,
    { mode = activeMode, pushUrl = true, refresh = false, preserveView = false, legacyIncludeSSH = false } = {},
  ) {
    const runMode = mode === 'ssh' ? 'ssh' : 'web';
    setActiveMode(runMode);

    let host = '';
    let port = runMode === 'ssh' ? 22 : 443;
    let display = '';

    if (runMode === 'ssh') {
      const parsed = cleanSSHTarget(rawInput);
      if (!parsed.ok) {
        if (activeController) {
          activeController.abort();
          activeController = null;
        }
        lastRequest = null;
        if (retryBtn) retryBtn.hidden = true;
        shakeForm(scanForm);
        showError(parsed.title, parsed.detail, MODE_META.ssh.idleTitle);
        scanInput?.focus();
        return;
      }
      host = parsed.host;
      port = parsed.port;
      display = parsed.display;
    } else {
      const cleanHost = cleanHostname(rawInput);
      if (!cleanHost) {
        if (activeController) {
          activeController.abort();
          activeController = null;
        }
        lastRequest = null;
        if (retryBtn) retryBtn.hidden = true;
        shakeForm(scanForm);
        showError(
          'Invalid public hostname',
          'Enter a public DNS domain such as cloudflare.com. For a raw IP or custom SSH port, switch to SSH host mode or use the local cryptodoom CLI with --allow-private.',
          MODE_META.web.idleTitle,
        );
        scanInput?.focus();
        return;
      }
      host = cleanHost;
      display = cleanHost;
    }

    const cacheSubKey = runMode === 'ssh' ? String(port) : legacyIncludeSSH ? '1' : '0';
    lastRequest = { mode: runMode, target: display, legacyIncludeSSH };
    if (retryBtn) retryBtn.hidden = false;
    if (scanInput) scanInput.value = display;

    if (pushUrl) {
      const nextParams =
        runMode === 'ssh'
          ? new URLSearchParams({ mode: 'ssh', target: display })
          : new URLSearchParams({ host });
      if (runMode === 'web' && legacyIncludeSSH) nextParams.set('ssh', 'true');
      if (profile.value) nextParams.set('nca', profile.value);
      window.history.replaceState(null, '', `/checker/?${nextParams.toString()}`);
    }

    document.body.dataset.checkedHost = host;
    document.body.dataset.checkedMode = runMode;
    document.body.dataset.checkedPort = String(port);
    document.body.dataset.checkedFixGoal = '';
    syncFixPrompt({ page: 'checker', host, mode: runMode, port, fixGoal: '', includeSSH: legacyIncludeSSH });

    presetBtns.forEach((b) => {
      const sameMode = (b.dataset.presetMode || 'web') === runMode;
      b.setAttribute('aria-current', sameMode && b.dataset.preset === display ? 'true' : 'false');
    });

    // Optimistic 0ms hit from client session cache when not explicitly refreshing
    if (!refresh) {
      const cached = readCachedReport(runMode, host, cacheSubKey);
      if (cached) {
        if (activeController) {
          activeController.abort();
          activeController = null;
        }
        renderResult(cached, 'HIT', { impact: true, inPlace: false });
        if (announceEl && !profile.value) {
          announceEl.textContent = `Loaded cached check for ${display}. Score ${cached.score} out of 100, grade ${cached.grade}.`;
        }
        return;
      }
    }

    if (activeController) {
      activeController.abort();
    }
    const controller = new AbortController();
    activeController = controller;
    profile.disabled = true;

    const keepInPlace =
      preserveView &&
      document.body.dataset.checkerState === 'result' &&
      lastRenderedReport &&
      (lastRenderedReport.mode === 'ssh' ? 'ssh' : 'web') === runMode &&
      lastRenderedReport.host === host &&
      (runMode !== 'ssh' || (lastRenderedReport.port || 22) === port);

    if (keepInPlace) {
      setRefreshing(true);
    } else {
      clearScanDelay();
      const enterScanning = () => {
        if (activeController !== controller || controller.signal.aborted) return;
        if (titleEl) titleEl.textContent = display;
        applyCheckerState('scanning');
        startTelemetry(runMode, legacyIncludeSSH);
      };
      if (pushUrl) {
        const submitBtn = scanForm?.querySelector('.scan-submit');
        if (submitBtn) submitBtn.setAttribute('data-busy', '');
        scanningDelayTimer = setTimeout(enterScanning, 110);
      } else {
        enterScanning();
      }
    }

    let endpoint = '';
    if (runMode === 'ssh') {
      const query = new URLSearchParams({ target: host });
      if (port !== 22) query.set('port', String(port));
      if (refresh) query.set('refresh', 'true');
      endpoint = `/api/v1/ssh?${query.toString()}`;
    } else {
      const query = new URLSearchParams({ host });
      if (legacyIncludeSSH) query.set('ssh', 'true');
      if (refresh) query.set('refresh', 'true');
      endpoint = `/api/v1/check?${query.toString()}`;
    }

    const signal =
      typeof AbortSignal.any === 'function' && typeof AbortSignal.timeout === 'function'
        ? AbortSignal.any([controller.signal, AbortSignal.timeout(25_000)])
        : controller.signal;

    try {
      const res = await fetch(endpoint, {
        headers: { Accept: 'application/json' },
        cache: 'no-store', // Shared coordinator and versioned session cache own freshness.
        signal,
      });
      if (activeController !== controller || controller.signal.aborted) return;

      const cacheHeader = res.headers.get('X-Cryptodoom-Cache') || 'MISS';
      const contentType = res.headers.get('Content-Type') || '';
      let payload = null;
      if (contentType.includes('json')) {
        try {
          payload = await res.json();
        } catch {
          payload = null;
        }
      }
      if (activeController !== controller || controller.signal.aborted) return;

      if (!res.ok) {
        showError(
          payload?.title || `Probe error (HTTP ${res.status})`,
          payload?.detail || 'The check could not be completed. Retry in a moment.',
          display,
        );
        return;
      }

      const validPayload =
        payload &&
        payload.breakdown &&
        (runMode === 'ssh' ? Boolean(payload.ssh) : Boolean(payload.tls));
      if (!validPayload) {
        showError(
          'Unexpected response',
          'The checker API returned an invalid response body. Retry in a moment.',
          display,
        );
        return;
      }

      writeCachedReport(runMode, host, cacheSubKey, payload);
      renderResult(payload, cacheHeader, { impact: true, inPlace: keepInPlace });
      if (announceEl && !profile.value) {
        announceEl.textContent = payload.grade
          ? `${payload.status_label} for ${display}. Score ${payload.score} out of 100, grade ${payload.grade}.`
          : `${display}. ${payload.verdict}`;
      }
    } catch (err) {
      if (activeController !== controller || controller.signal.aborted) {
        return;
      }
      const isTimeout = err instanceof DOMException && err.name === 'TimeoutError';
      showError(
        isTimeout ? 'Probe timed out' : 'Network error',
        isTimeout
          ? `The live check for ${display} exceeded 25 seconds. The target may be dropping connections or cold-starting.`
          : 'Could not reach the cryptodoom checker API. Check your connection and retry.',
        display,
      );
    }
  }

  modeBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const nextMode = btn.dataset.checkMode === 'ssh' ? 'ssh' : 'web';
      if (nextMode === activeMode) return;
      if (scanInput && lastRequest && scanInput.value === lastRequest.target) {
        scanInput.value = '';
      }
      setActiveMode(nextMode, { focusInput: true });
    });
  });

  if (scanForm) {
    scanForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const target = scanInput?.value || '';
      const display = activeMode === 'ssh' ? cleanSSHTarget(target).display : cleanHostname(target);
      const sameTarget = lastRequest?.mode === activeMode && lastRequest.target === display;
      runLiveProbe(target, {
        mode: activeMode, refresh: sameTarget, preserveView: sameTarget,
        legacyIncludeSSH: sameTarget && lastRequest.legacyIncludeSSH,
      });
    });
  }

  presetBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const presetMode = btn.dataset.presetMode === 'ssh' ? 'ssh' : 'web';
      runLiveProbe(btn.dataset.preset, { mode: presetMode, pushUrl: true, refresh: false });
    });
  });

  function repeatLast(preserveView) {
    if (lastRequest) runLiveProbe(lastRequest.target, { ...lastRequest, refresh: true, preserveView });
  }
  replayBtn?.addEventListener('click', () => repeatLast(true));
  retryBtn?.addEventListener('click', () => repeatLast(false));

  const params = new URLSearchParams(window.location.search);
  profile.value = params.get('nca') || '';
  if (profile.selectedIndex === -1) profile.value = 'both';
  syncFixPrompt();
  profile.addEventListener('change', () => {
    const url = new URL(window.location.href);
    if (profile.value) url.searchParams.set('nca', profile.value);
    else url.searchParams.delete('nca');
    window.history.replaceState(null, '', url);
    if (lastRenderedReport && document.body.dataset.checkerState === 'result') {
      renderResult(lastRenderedReport, lastCacheHeader, { impact: false });
    } else {
      syncFixPrompt();
    }
  });
  const queryMode = (params.get('mode') || '').toLowerCase();
  const rawSSHTarget = (params.get('target') || '').trim();
  const rawQueryHost = (params.get('host') || '').trim();
  const legacySSHParam = (params.get('ssh') || '').toLowerCase();
  const legacyIncludeSSH = legacySSHParam === '1' || legacySSHParam === 'true';

  if (queryMode === 'ssh' || rawSSHTarget) {
    setActiveMode('ssh');
    const portParam = (params.get('port') || '').trim();
    const initialTarget = rawSSHTarget || rawQueryHost;
    if (initialTarget) {
      const withPort =
        portParam && !initialTarget.includes(':') ? `${initialTarget}:${portParam}` : initialTarget;
      runLiveProbe(withPort, { mode: 'ssh', pushUrl: false, refresh: false });
    }
  } else {
    setActiveMode('web');
    if (rawQueryHost) {
      runLiveProbe(rawQueryHost, { mode: 'web', pushUrl: false, refresh: false, legacyIncludeSSH });
    }
  }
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
  initBackdropMotion();
  initScanAndChecker();
  initGuideFilters();
  initGuideReadingLiveness();
  initDisclosureFallback();
  initHeroScrollFallback();
  initTouchPressSupport();
}

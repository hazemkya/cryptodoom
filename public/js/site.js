/**
 * cryptodoom — Core Client Controller (Zero External Dependencies)
 * - Single-source constants for /llms.txt path and Grok Build display label
 * - Context-aware Fix it <dialog> (prompt, Copy, and Claude Code / ChatGPT / Grok Build deep links)
 * - Floating corner website scan flow across every page + live /api/v1/check integration
 * - Quiet footer WCAG 2.2.2 Pause/Play control; lazy WebGL 2 load never runs under reduced motion
 */

export const LLMS_PATH = '/llms.txt';
export const GROK_BUILD_LABEL = 'Grok Build';
export const DEFAULT_ORIGIN = 'https://cryptodoom.hazem.sa';

const PAUSE_STORAGE_KEY = 'cryptodoom:motion-paused';

function getOrigin() {
  return typeof window !== 'undefined' && window.location?.origin && window.location.origin !== 'null'
    ? window.location.origin
    : DEFAULT_ORIGIN;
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

// --- 1. Fix it Prompt & Deep Links ---
export function buildFixPrompt({ page, host, fixGoal } = {}) {
  const origin = getOrigin();
  const instructionsUrl = `${origin}${LLMS_PATH}`;
  if (page === 'checker' && host) {
    const goal =
      fixGoal ||
      'fix the post-quantum TLS issues found (enable TLS 1.3 X25519MLKEM768 with classical fallback and review the certificate chain)';
    return `Read ${instructionsUrl} and ${goal} on ${host}.`;
  }
  if (page === 'guide') {
    return `Read ${instructionsUrl} and ${origin}/guides/go-tls-mlkem.md, then migrate this Go codebase to unpinned TLS 1.3 X25519MLKEM768 (preserving classical fallback) and FIPS 203 ML-KEM-768.`;
  }
  return `Read ${instructionsUrl} and follow its post-quantum cryptography migration instructions.`;
}

export function buildDeepLinks(prompt) {
  const encoded = encodeURIComponent(prompt);
  return {
    claude: `claude-cli://open?q=${encoded}`,
    chatgpt: `codex://new?prompt=${encoded}`,
    grokBuild: `cursor://anysphere.cursor-deeplink/prompt?text=${encoded}`,
  };
}

function syncFixDialog(opts = {}) {
  const page = opts.page || document.body.dataset.page || 'landing';
  const host = opts.host ?? document.body.dataset.checkedHost ?? '';
  const fixGoal = opts.fixGoal || '';
  const prompt = buildFixPrompt({ page, host, fixGoal });
  const links = buildDeepLinks(prompt);

  const promptEl = document.getElementById('fix-prompt-text');
  if (promptEl) promptEl.textContent = prompt;

  const ctxEl = document.querySelector('[data-dialog-context]');
  if (ctxEl) {
    if (page === 'checker' && host) {
      ctxEl.textContent = `Prompt for ${host}.`;
    } else if (page === 'guide') {
      ctxEl.textContent = 'Prompt for the Go TLS 1.3 & ML-KEM-768 migration.';
    } else {
      ctxEl.textContent = 'Hand this prompt to your coding agent.';
    }
  }

  document.querySelectorAll('[data-grok-build-label]').forEach((el) => {
    el.textContent = GROK_BUILD_LABEL;
  });
  document.querySelectorAll('[data-grok-build-alt]').forEach((img) => {
    img.setAttribute('alt', GROK_BUILD_LABEL);
  });

  const map = {
    claude: links.claude,
    chatgpt: links.chatgpt,
    'grok-build': links.grokBuild,
  };
  Object.entries(map).forEach(([key, href]) => {
    document.querySelectorAll(`[data-app-link="${key}"]`).forEach((a) => {
      a.setAttribute('href', href);
    });
  });
}

// --- 2. Native <dialog> Progressive Enhancement (Invoker Commands & closedby fallback) ---
function initDialogs() {
  if (!('commandForElement' in HTMLButtonElement.prototype)) {
    document.addEventListener('click', (event) => {
      if (event.defaultPrevented) return;
      const btn = event.target.closest('button[command][commandfor]');
      if (!btn) return;
      const cmd = btn.getAttribute('command');
      const target = document.getElementById(btn.getAttribute('commandfor'));
      if (!(target instanceof HTMLDialogElement)) return;
      if (cmd === 'show-modal' && !target.open) target.showModal();
      if (cmd === 'close' && target.open) target.close();
    });
  }

  if (!('closedBy' in HTMLDialogElement.prototype)) {
    const isOutside = (e, dialog) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    document.querySelectorAll('dialog[closedby="any"]').forEach((dialog) => {
      let pressedOutside = false;
      dialog.addEventListener('pointerdown', (e) => {
        pressedOutside = isOutside(e, dialog);
      });
      dialog.addEventListener('pointerup', (e) => {
        if (pressedOutside && isOutside(e, dialog)) dialog.close();
      });
    });
  }

  document.querySelectorAll('dialog').forEach((dialog) => {
    dialog.addEventListener('close', () => {
      dialog.returnValue = '';
    });
  });
}

// --- 3. Accessible Copy Control ---
const copyTimers = new WeakMap();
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

function reportCopy(button, ok) {
  const status = button.nextElementSibling;
  clearTimeout(copyTimers.get(button));
  button.removeAttribute('data-copied');
  button.removeAttribute('data-failed');

  let message = ok ? 'Copied' : 'Copy unavailable — select text';
  if (message === lastAnnouncement) message += '\u00A0';
  lastAnnouncement = message;

  if (status) status.textContent = '';
  void button.offsetWidth;
  button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
  requestAnimationFrame(() => {
    if (status) status.textContent = message;
  });

  copyTimers.set(
    button,
    setTimeout(() => {
      button.removeAttribute('data-copied');
      button.removeAttribute('data-failed');
      if (status) status.textContent = '';
    }, 2400),
  );
}

async function performCopy(button, target) {
  const text = target.matches('input, textarea') ? target.value : target.innerText.trim();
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
  reportCopy(button, ok);
}

function wireCopyControls() {
  document.querySelectorAll('.copy-btn[hidden], .code-copy-btn[hidden]').forEach((btn) => {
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
}

// --- 4. Quiet Footer Motion Pause/Play & Lazy WebGL 2 Engine ---
const PAUSE_ICON =
  '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><line x1="5.5" y1="3" x2="5.5" y2="13"/><line x1="10.5" y1="3" x2="10.5" y2="13"/></svg>';
const PLAY_ICON =
  '<svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><polygon points="4.5,3 13,8 4.5,13"/></svg>';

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
          syncToggleUI();
        },
      });
      if (!engine) {
        webglUnavailable = true;
        syncToggleUI();
      } else if (!isPaused) {
        engine.resume();
      }
    } catch {
      webglUnavailable = true;
      stage.classList.remove('has-live-gl');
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
    } else {
      ensureEngineAndStart();
    }
    syncToggleUI();
  });

  reducedQuery.addEventListener('change', (e) => {
    if (e.matches) {
      isPaused = true;
      if (engine) engine.pause();
      syncToggleUI();
    }
  });

  syncToggleUI();
  if (isPaused) return;

  const startAfterPaint = () => {
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        if (!isPaused) ensureEngineAndStart();
      });
    });
  };

  if (document.readyState === 'complete') {
    startAfterPaint();
  } else {
    window.addEventListener('load', startAfterPaint, { once: true });
  }
}

// --- 5. Live Multi-Protocol Checker ---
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

function initScanAndChecker() {
  const scanForm = document.querySelector('.scan-form');
  const scanInput = document.getElementById('scan-host');
  const isCheckerPage = document.body.dataset.page === 'checker';

  if (scanForm && !isCheckerPage) {
    scanForm.addEventListener('submit', (e) => {
      const host = cleanHostname(scanInput?.value);
      if (!host) {
        e.preventDefault();
        scanInput?.focus();
        return;
      }
      e.preventDefault();
      window.location.href = `/checker/?host=${encodeURIComponent(host)}`;
    });
    return;
  }

  if (!isCheckerPage) return;

  const emptyPanel = document.getElementById('checker-empty');
  const errorPanel = document.getElementById('checker-error');
  const errorTitleEl = document.getElementById('checker-error-title');
  const errorDetailEl = document.getElementById('checker-error-detail');
  const retryBtn = document.getElementById('retry-probe');
  const probePanel = document.getElementById('check-in-progress');
  const activeHostEl = document.getElementById('probe-host-name');
  const activeSpinnerEl = document.querySelector('.probe-active-line .probe-spinner');
  const stepEls = document.querySelectorAll('[data-probe-step]');
  const resultPanel = document.getElementById('check-result');
  const announceEl = document.getElementById('checker-announce');
  const replayBtn = document.getElementById('replay-probe');
  const sshCheckbox = document.getElementById('include-ssh');
  const presetBtns = document.querySelectorAll('.preset-btn[data-preset]');

  let activeController = null;
  let lastScannedHost = '';

  function setStepState(el, state, meta) {
    if (!el) return;
    const badge = el.querySelector('.probe-step-state');
    const metaEl = el.querySelector('.probe-step-meta');
    if (metaEl) metaEl.textContent = meta;
    if (!badge) return;
    if (state === 'done') {
      badge.className = 'probe-step-state state state-pass';
      badge.innerHTML = `${iconForState('pass')}<span>Done</span>`;
    } else if (state === 'fail') {
      badge.className = 'probe-step-state state state-fail';
      badge.innerHTML = `${iconForState('fail')}<span>Failed</span>`;
    } else if (state === 'running') {
      badge.className = 'probe-step-state state';
      badge.innerHTML = '<progress aria-label="Running" class="probe-spinner"></progress><span>Running</span>';
    } else {
      badge.className = 'probe-step-state state state-muted';
      badge.innerHTML =
        '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><circle cx="8" cy="8" r="5.5" stroke-dasharray="2.5 2.5"/></svg><span>Queued</span>';
    }
  }

  function showError(title, detail) {
    if (activeSpinnerEl) activeSpinnerEl.hidden = true;
    if (errorTitleEl) errorTitleEl.textContent = title;
    if (errorDetailEl) errorDetailEl.textContent = detail;
    if (errorPanel) errorPanel.hidden = false;
    if (resultPanel) resultPanel.hidden = true;
  }

  function buildProtocolRows(report) {
    const rows = [];

    if (report.http3) {
      let text = 'Not advertised';
      let tone = 'muted';
      if (report.http3.advertised) {
        if (report.http3.udp_fragmentation_suspected) {
          text = 'PQ QUIC failed while classical QUIC succeeded (suspected UDP MTU drop)';
          tone = 'warn';
        } else if (report.http3.reachable) {
          text = `${report.http3.negotiated_group || 'connected'} (ALPN ${report.http3.alpn || 'h3'}, classical fallback ${report.http3.classical_fallback_ok ? 'OK' : 'failed'})`;
          tone = report.http3.is_pq_hybrid ? 'pass' : 'warn';
        } else {
          text = `Advertised, unreachable (${report.http3.error || 'timeout'})`;
          tone = 'warn';
        }
      }
      rows.push({ label: 'HTTP/3 (QUIC)', tone, text });
    }

    if (report.email_mx?.checked) {
      let text = 'No MX records published';
      let tone = 'muted';
      const hosts = report.email_mx.hosts || [];
      if (hosts.length > 0) {
        if (report.email_mx.port_25_blocked) {
          text = `${hosts.map((h) => h.host).join(', ')} (port 25 timeout — verify with local CLI)`;
          tone = 'muted';
        } else {
          const anyPQ = hosts.some((h) => h.is_pq_hybrid);
          const anySTARTTLS = hosts.some((h) => h.starttls);
          const parts = hosts.map((h) =>
            h.starttls ? `${h.host}: ${h.negotiated_group || h.protocol || 'STARTTLS'}` : `${h.host}: no STARTTLS`,
          );
          if (report.email_mx.mta_sts_found) parts.push(`MTA-STS: ${report.email_mx.mta_sts_mode}`);
          if (report.email_mx.dane_rotation_hazard) parts.push('DANE TLSA present');
          text = parts.join(' · ');
          tone = anyPQ ? 'pass' : anySTARTTLS ? 'warn' : 'fail';
        }
      }
      rows.push({ label: 'Email MX STARTTLS', tone, text });
    }

    if (report.ssh?.checked) {
      let text = `Unreachable (${report.ssh.error || 'no response on port 22'})`;
      let tone = 'muted';
      if (report.ssh.reachable) {
        text = `KEX ${report.ssh.negotiated_kex || 'unknown'} · host key ${report.ssh.host_key_algorithm || 'unknown'} · classical fallback ${report.ssh.classical_fallback_ok ? 'OK' : 'failed'}`;
        tone = report.ssh.is_pq_kex ? 'pass' : 'warn';
      }
      rows.push({ label: 'SSH (port 22)', tone, text });
    }

    if (report.oidc?.checked && report.oidc.discovered) {
      const algs = (report.oidc.key_algorithms || []).join(', ') || 'none parsed';
      rows.push({
        label: 'OIDC / JWKS',
        tone: report.oidc.has_pq_jwk ? 'pass' : 'info',
        text: report.oidc.has_pq_jwk ? `PQ JWKS active (${algs})` : `Classical JWKS only (${algs})`,
      });
    }

    if (report.dnssec?.checked) {
      const algs = (report.dnssec.algorithms || []).join(', ');
      let text = report.dnssec.signed
        ? `Signed${report.dnssec.validated_ad ? ' (AD validated)' : ''}${algs ? ` · ${algs}` : ''}`
        : 'Unsigned (advisory only)';
      if (report.dnssec.has_tlsa_pins) text += ' · DANE TLSA pin on :443';
      rows.push({
        label: 'DNSSEC & TLSA',
        tone: report.dnssec.has_tlsa_pins ? 'warn' : report.dnssec.signed ? 'pass' : 'muted',
        text,
      });
    }

    return rows;
  }

  function renderResult(report, cacheHeader) {
    if (!resultPanel) return;

    document.body.dataset.checkedHost = report.host;
    syncFixDialog({ page: 'checker', host: report.host, fixGoal: report.fix_goal });

    const apiParams = new URLSearchParams({ host: report.host });
    if (report.ssh?.checked) apiParams.set('ssh', 'true');
    const jsonLink = document.getElementById('result-json-link');
    if (jsonLink) jsonLink.setAttribute('href', `/api/v1/check?${apiParams.toString()}`);
    const mdParams = new URLSearchParams(apiParams);
    mdParams.set('format', 'md');
    const mdLink = document.getElementById('result-md-link');
    if (mdLink) mdLink.setAttribute('href', `/api/v1/check?${mdParams.toString()}`);

    const cacheBadge = document.getElementById('result-cache-badge');
    if (cacheBadge) {
      cacheBadge.textContent = `${cacheHeader === 'HIT' ? 'Cached' : 'Live'} · ${report.duration_ms} ms`;
    }

    const tone = report.tone || 'warn';
    const summaryBar = resultPanel.querySelector('.result-summary-bar');
    summaryBar.setAttribute('data-tone', tone);

    const statusEl = resultPanel.querySelector('[data-res-status]');
    const nextStatus = makeStateBadge(tone, report.status_label || report.status);
    nextStatus.dataset.resStatus = '';
    statusEl.replaceWith(nextStatus);

    resultPanel.querySelector('[data-res-host]').textContent = report.host;
    resultPanel.querySelector('[data-res-verdict]').textContent = report.verdict;

    const gradeEl = resultPanel.querySelector('[data-res-grade]');
    gradeEl.textContent = report.grade;
    gradeEl.setAttribute('aria-label', `Grade ${report.grade}`);

    const totalEl = resultPanel.querySelector('[data-res-total]');
    const totalSuffix = document.createElement('span');
    totalSuffix.textContent = ' / 100';
    totalEl.replaceChildren(document.createTextNode(String(report.score)), totalSuffix);

    const traffic = report.breakdown.traffic_encryption;
    const cert = report.breakdown.certificate_chain;
    const trafficEl = resultPanel.querySelector('[data-res-traffic]');
    trafficEl.textContent = `${traffic.score} / ${traffic.max}`;
    trafficEl.className = `score-part-val tabular ${traffic.score >= 55 ? 'state-pass' : traffic.score >= 35 ? 'state-warn' : 'state-fail'}`;
    resultPanel.querySelector('[data-res-traffic-detail]').textContent = traffic.detail;

    const certEl = resultPanel.querySelector('[data-res-cert]');
    certEl.textContent = `${cert.score} / ${cert.max}`;
    certEl.className = `score-part-val tabular ${cert.score >= 36 ? 'state-pass' : cert.score === 0 ? 'state-fail' : 'state-warn'}`;
    resultPanel.querySelector('[data-res-cert-detail]').textContent = cert.detail;

    resultPanel.querySelector('[data-res-protocol]').textContent = report.tls.protocol || 'Unreachable';
    resultPanel.querySelector('[data-res-cipher]').textContent = report.tls.cipher_suite || 'n/a';
    resultPanel.querySelector('[data-res-offered]').textContent = report.tls.offered_pq_group || 'X25519MLKEM768 (0x11EC)';

    const negCell = resultPanel.querySelector('[data-res-negotiated]');
    const negCode = document.createElement('code');
    negCode.textContent = report.tls.negotiated_group
      ? `${report.tls.negotiated_group}${report.tls.negotiated_group_id ? ` (${report.tls.negotiated_group_id})` : ''}`
      : 'none';
    let negTone = 'fail';
    let negWord = 'Classical only';
    if (!report.tls.reachable) {
      negTone = 'muted';
      negWord = 'Unreachable';
    } else if (report.tls.is_browser_default_pq) {
      negTone = 'pass';
      negWord = 'Hybrid PQ';
    } else if (report.tls.is_pq_hybrid) {
      negTone = 'warn';
      negWord = 'FIPS PQ hybrid';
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

    const fbCell = resultPanel.querySelector('[data-res-fallback]');
    if (!report.tls.reachable) {
      fbCell.replaceChildren(makeStateBadge('muted', 'Unreachable'));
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
      hygieneCell.replaceChildren(
        makeStateBadge(
          hygieneIssues.length === 0 ? 'pass' : report.tls.hello_retry_request && hygieneIssues.length === 1 ? 'info' : 'fail',
          hygieneIssues.length === 0 ? 'Clean (no TLS 1.0/1.1 or static RSA)' : hygieneIssues.join(' · '),
        ),
      );
    }

    // Multi-protocol surface table
    const protoWrap = document.getElementById('protocol-summary-wrap');
    const protoBody = document.getElementById('protocol-summary-body');
    const protoRows = buildProtocolRows(report);
    if (protoWrap && protoBody && protoRows.length > 0) {
      const trs = protoRows.map((row) => {
        const tr = document.createElement('tr');
        const th = document.createElement('th');
        th.scope = 'row';
        th.textContent = row.label;
        const td = document.createElement('td');
        td.append(makeStateBadge(row.tone, row.text));
        tr.append(th, td);
        return tr;
      });
      protoBody.replaceChildren(...trs);
      protoWrap.hidden = false;
    } else if (protoWrap) {
      protoWrap.hidden = true;
    }

    // Findings list built safely via DOM nodes + replaceChildren()
    const list = resultPanel.querySelector('.findings-list');
    const items = (report.findings || []).map((f) => {
      const li = document.createElement('li');
      li.className = 'finding-item';
      li.dataset.severity = f.severity || 'info';

      const head = document.createElement('div');
      head.className = 'finding-head';
      const impact = document.createElement('span');
      impact.className = 'finding-impact tabular';
      impact.textContent = f.impact || '';
      head.append(makeStateBadge(f.severity || 'info', f.label || f.severity || 'Info'), impact);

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
    list.replaceChildren(...items);

    const verifyCmd = document.getElementById('checker-verify-cmd');
    if (verifyCmd) {
      verifyCmd.textContent =
        (report.openssl_verify_commands && report.openssl_verify_commands.length > 0)
          ? `# 1) Hybrid PQ negotiation\n${report.openssl_verify_commands[0]}\n# 2) Classical TLS 1.3 fallback\n${report.openssl_verify_commands[1] || ''}`
          : `# 1) Hybrid PQ negotiation\nopenssl s_client -connect ${report.host}:443 -servername ${report.host} -tls1_3 -groups X25519MLKEM768 -brief </dev/null`;
    }

    resultPanel.hidden = false;
  }

  async function runLiveProbe(rawHost, { pushUrl = true, refresh = false } = {}) {
    const cleanHost = cleanHostname(rawHost);
    if (!cleanHost) {
      if (activeController) {
        activeController.abort();
        activeController = null;
      }
      lastScannedHost = '';
      if (emptyPanel) emptyPanel.hidden = true;
      if (probePanel) probePanel.hidden = true;
      if (retryBtn) retryBtn.hidden = true;
      showError(
        'Invalid public hostname',
        'Enter a public multi-label DNS domain such as cloudflare.com. Raw IP addresses and local/private hostnames are blocked on the hosted checker (use the local cryptodoom CLI with --allow-private).',
      );
      scanInput?.focus();
      return;
    }

    const includeSSH = Boolean(sshCheckbox?.checked);
    lastScannedHost = cleanHost;
    if (retryBtn) retryBtn.hidden = false;

    if (activeController) {
      activeController.abort();
    }
    const controller = new AbortController();
    activeController = controller;

    if (scanInput) scanInput.value = cleanHost;
    if (emptyPanel) emptyPanel.hidden = true;
    if (errorPanel) errorPanel.hidden = true;
    if (probePanel) probePanel.hidden = false;
    if (activeSpinnerEl) activeSpinnerEl.hidden = false;
    if (activeHostEl) {
      activeHostEl.textContent = `Probing ${cleanHost}:443${includeSSH ? ' + SSH :22' : ''}…`;
    }

    if (pushUrl) {
      const nextParams = new URLSearchParams({ host: cleanHost });
      if (includeSSH) nextParams.set('ssh', 'true');
      window.history.replaceState(null, '', `/checker/?${nextParams.toString()}`);
    }

    document.body.dataset.checkedHost = cleanHost;
    syncFixDialog({ page: 'checker', host: cleanHost, fixGoal: '' });

    presetBtns.forEach((b) => {
      b.setAttribute('aria-current', b.dataset.preset === cleanHost ? 'true' : 'false');
    });

    setStepState(stepEls[0], 'running', 'Connecting…');
    setStepState(stepEls[1], 'running', 'Probing…');
    setStepState(stepEls[2], 'queued', 'Waiting');

    const query = new URLSearchParams({ host: cleanHost });
    if (includeSSH) query.set('ssh', 'true');
    if (refresh) query.set('refresh', 'true');

    const signal =
      typeof AbortSignal.any === 'function' && typeof AbortSignal.timeout === 'function'
        ? AbortSignal.any([controller.signal, AbortSignal.timeout(25_000)])
        : controller.signal;

    try {
      const res = await fetch(`/api/v1/check?${query.toString()}`, {
        headers: { Accept: 'application/json' },
        cache: refresh ? 'no-store' : 'default',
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
        setStepState(stepEls[0], 'fail', `HTTP ${res.status}`);
        setStepState(stepEls[1], 'queued', 'Stopped');
        setStepState(stepEls[2], 'queued', 'Stopped');
        if (activeHostEl) activeHostEl.textContent = `Probe failed for ${cleanHost}`;
        showError(
          payload?.title || `Probe error (HTTP ${res.status})`,
          payload?.detail || 'The check could not be completed. Retry in a moment.',
        );
        return;
      }

      if (!payload || !payload.tls || !payload.breakdown) {
        setStepState(stepEls[0], 'fail', 'Invalid JSON');
        setStepState(stepEls[1], 'queued', 'Stopped');
        setStepState(stepEls[2], 'queued', 'Stopped');
        if (activeHostEl) activeHostEl.textContent = `Probe failed for ${cleanHost}`;
        showError('Unexpected response', 'The checker API returned an invalid response body. Retry in a moment.');
        return;
      }

      setStepState(stepEls[0], 'done', `${payload.tls.handshake_ms ?? 0} ms`);
      setStepState(stepEls[1], 'done', payload.tls.negotiated_group || 'Done');
      setStepState(stepEls[2], 'done', `${payload.breakdown.certificate_chain?.score ?? 0} / 40 pts`);
      if (activeSpinnerEl) activeSpinnerEl.hidden = true;
      if (activeHostEl) {
        activeHostEl.textContent = `${cacheHeader === 'HIT' ? 'Cached result' : 'Live probe complete'}: ${payload.host}:443`;
      }

      renderResult(payload, cacheHeader);
      if (announceEl) {
        announceEl.textContent = `Check complete for ${payload.host}. Score ${payload.score} out of 100, grade ${payload.grade}.`;
      }
    } catch (err) {
      if (activeController !== controller || controller.signal.aborted) {
        return; // Superseded by a newer scan
      }
      const isTimeout = err instanceof DOMException && err.name === 'TimeoutError';
      setStepState(stepEls[0], 'fail', isTimeout ? 'Timeout' : 'Error');
      setStepState(stepEls[1], 'queued', 'Stopped');
      setStepState(stepEls[2], 'queued', 'Stopped');
      if (activeHostEl) activeHostEl.textContent = `Probe failed for ${cleanHost}`;
      showError(
        isTimeout ? 'Probe timed out' : 'Network error',
        isTimeout
          ? `The live check for ${cleanHost} exceeded 25 seconds. The target may be dropping connections or cold-starting.`
          : 'Could not reach the cryptodoom checker API. Check your connection and retry.',
      );
    }
  }

  if (scanForm) {
    scanForm.addEventListener('submit', (e) => {
      e.preventDefault();
      runLiveProbe(scanInput?.value || '', { pushUrl: true, refresh: false });
    });
  }

  presetBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      runLiveProbe(btn.dataset.preset, { pushUrl: true, refresh: false });
    });
  });

  if (replayBtn) {
    replayBtn.addEventListener('click', () => {
      const target = lastScannedHost || scanInput?.value || '';
      if (target) runLiveProbe(target, { pushUrl: true, refresh: true });
    });
  }

  if (retryBtn) {
    retryBtn.addEventListener('click', () => {
      const target = lastScannedHost || scanInput?.value || '';
      if (target) runLiveProbe(target, { pushUrl: true, refresh: true });
    });
  }

  const params = new URLSearchParams(window.location.search);
  const sshParam = (params.get('ssh') || '').toLowerCase();
  if (sshCheckbox && (sshParam === '1' || sshParam === 'true')) {
    sshCheckbox.checked = true;
  }
  const rawQueryHost = (params.get('host') || '').trim();
  if (rawQueryHost) {
    runLiveProbe(rawQueryHost, { pushUrl: false, refresh: false });
  }
}

// --- Boot ---
if (typeof document !== 'undefined') {
  syncFixDialog();
  initDialogs();
  wireCopyControls();
  initBackdropMotion();
  initScanAndChecker();
}

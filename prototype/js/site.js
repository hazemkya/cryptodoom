/**
 * cryptodoom — Core Client Controller (Zero External Dependencies)
 * - Single-source constants for /llms.txt path and Grok Build display label
 * - Context-aware Fix it <dialog> (prompt, Copy, and Claude Code / ChatGPT / Grok Build deep links)
 * - Floating corner website scan flow across every page
 * - Quiet footer WCAG 2.2.2 Pause/Play control; lazy WebGL 2 load never runs under reduced motion
 */

export const LLMS_PATH = '/llms.txt';
export const GROK_BUILD_LABEL = 'Grok Build';

const PAUSE_STORAGE_KEY = 'cryptodoom:motion-paused';

function getOrigin() {
  return window.location.origin && window.location.origin !== 'null'
    ? window.location.origin
    : 'https://cryptodoom.org';
}

function cleanHostname(raw) {
  return String(raw || '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '')
    .toLowerCase();
}

// --- 1. Fix it Prompt & Deep Links ---
export function buildFixPrompt({ page, host } = {}) {
  const origin = getOrigin();
  const instructionsUrl = `${origin}${LLMS_PATH}`;
  if (page === 'checker' && host) {
    return `Read ${instructionsUrl} and fix the post-quantum TLS issues found on ${host} (enable TLS 1.3 X25519MLKEM768 and review its certificate chain).`;
  }
  if (page === 'guide') {
    return `Read ${instructionsUrl} and ${origin}/guides/go-tls-mlkem.md, then migrate this Go codebase to TLS 1.3 X25519MLKEM768 and FIPS 203 ML-KEM-768.`;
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
  const host = opts.host || document.body.dataset.checkedHost || '';
  const prompt = buildFixPrompt({ page, host });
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
  // Fallback for browsers without Invoker Commands (command="show-modal" / command="close")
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

  // Fallback for browsers without <dialog closedby="any"> (e.g. Safari — MWG dialog guide)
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

  // Clear stale returnValue on close (MWG dialog guide)
  document.querySelectorAll('dialog').forEach((dialog) => {
    dialog.addEventListener('close', () => {
      dialog.returnValue = '';
    });
  });
}

// --- 3. Accessible Copy Control (MWG copy-button guide) ---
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
    }, 2400)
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
      true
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

    if (isPaused) {
      toggleBtn.innerHTML = `${PLAY_ICON}<span>Play motion</span>`;
    } else {
      toggleBtn.innerHTML = `${PAUSE_ICON}<span>Pause motion</span>`;
    }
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

  // Never download ossuary-gl.js when reduced-motion or paused is active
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

// --- 5. Corner Scan Form & Checker Page Sample Probe ---
const SAMPLE_HOSTS = {
  'payments.northstar-example.test': {
    host: 'payments.northstar-example.test',
    grade: 'D',
    tone: 'fail',
    statusWord: 'Vulnerable',
    total: 34,
    traffic: 0,
    cert: 34,
    verdict: 'TLS 1.3 negotiates classical X25519 only. Recorded traffic can be decrypted later.',
    protocol: 'TLSv1.3',
    cipher: 'TLS_AES_256_GCM_SHA384',
    offered: 'X25519MLKEM768 (0x11EC)',
    negotiated: 'X25519 (0x001D)',
    negotiatedTone: 'fail',
    negotiatedWord: 'Classical only',
    trafficDetail: 'Declined X25519MLKEM768 (0x11EC); fell back to X25519.',
    certDetail: 'ECDSA P-256 leaf (89 days), RSA-2048 intermediate CA.',
    findings: [
      {
        severity: 'fail',
        stateWord: 'Fail',
        impact: '-60 pts',
        title: 'No post-quantum hybrid key exchange',
        detail: 'Server declined X25519MLKEM768 (RFC 10024, 0x11EC) and negotiated classical X25519.',
        fixHref: '/guide/go-tls-mlkem/',
        fixLabel: 'Go TLS & ML-KEM guide',
        rawHref: '/guides/openssl-tls-mlkem.md',
        rawLabel: 'OpenSSL 3.5 / nginx config',
      },
      {
        severity: 'warn',
        stateWord: 'Warning',
        impact: '-6 pts',
        title: 'RSA-2048 intermediate and 89-day leaf window',
        detail: 'NIST IR 8547 deprecates 112-bit public-key algorithms after 31 December 2030. Confirm automated ACME renewal.',
        fixHref: '/guides/inventory.md',
        fixLabel: 'Inventory procedure',
        rawHref: '/checker/sample-result.json',
        rawLabel: 'Raw JSON fixture',
      },
    ],
  },
  'edge.meridian-example.test': {
    host: 'edge.meridian-example.test',
    grade: 'B',
    tone: 'warn',
    statusWord: 'Partial',
    total: 78,
    traffic: 60,
    cert: 18,
    verdict: 'Key exchange uses X25519MLKEM768, but the certificate chain still needs automated shorter rotation.',
    protocol: 'TLSv1.3',
    cipher: 'TLS_AES_256_GCM_SHA384',
    offered: 'X25519MLKEM768 (0x11EC)',
    negotiated: 'X25519MLKEM768 (0x11EC)',
    negotiatedTone: 'pass',
    negotiatedWord: 'Hybrid PQ',
    trafficDetail: 'Negotiated RFC 10024 hybrid X25519MLKEM768 (0x11EC).',
    certDetail: '364-day RSA-2048 leaf; manual renewal detected.',
    findings: [
      {
        severity: 'warn',
        stateWord: 'Warning',
        impact: '-22 pts',
        title: '364-day RSA-2048 leaf with manual renewal',
        detail: 'Long-lived RSA-2048 leaves fall under NIST IR 8547 112-bit deprecation after 31 December 2030.',
        fixHref: '/guides/inventory.md',
        fixLabel: 'Audit certificate automation',
        rawHref: '/guides/go-tls-mlkem.md',
        rawLabel: 'Go migration guide',
      },
      {
        severity: 'pass',
        stateWord: 'Pass',
        impact: '+60 pts',
        title: 'Hybrid post-quantum key exchange active',
        detail: 'TLS 1.3 handshake negotiated X25519MLKEM768 (0x11EC).',
        fixHref: '/guide/go-tls-mlkem/',
        fixLabel: 'Check internal service TLS',
        rawHref: '/checker/sample-result.json',
        rawLabel: 'JSON schema',
      },
    ],
  },
  'pqc.lattice-example.test': {
    host: 'pqc.lattice-example.test',
    grade: 'A',
    tone: 'pass',
    statusWord: 'Ready',
    total: 98,
    traffic: 60,
    cert: 38,
    verdict: 'Negotiates TLS 1.3 X25519MLKEM768 with automated short-lived certificates.',
    protocol: 'TLSv1.3',
    cipher: 'TLS_AES_256_GCM_SHA384',
    offered: 'X25519MLKEM768 (0x11EC)',
    negotiated: 'X25519MLKEM768 (0x11EC)',
    negotiatedTone: 'pass',
    negotiatedWord: 'Hybrid PQ',
    trafficDetail: 'Negotiated RFC 10024 hybrid X25519MLKEM768 (0x11EC).',
    certDetail: 'Automated 45-day ECDSA leaf with modern intermediate.',
    findings: [
      {
        severity: 'pass',
        stateWord: 'Pass',
        impact: '+60 pts',
        title: 'Public TLS uses X25519MLKEM768',
        detail: 'Confirmed RFC 10024 hybrid key exchange combining X25519 and NIST FIPS 203 ML-KEM-768.',
        fixHref: '/guide/go-tls-mlkem/',
        fixLabel: 'Audit internal codebase next',
        rawHref: '/guides/inventory.md',
        rawLabel: 'Inventory procedure',
      },
    ],
  },
};

function iconForState(tone) {
  if (tone === 'fail') {
    return '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><circle cx="8" cy="8" r="6.2"/><line x1="5.5" y1="5.5" x2="10.5" y2="10.5"/><line x1="10.5" y1="5.5" x2="5.5" y2="10.5"/></svg>';
  }
  if (tone === 'warn') {
    return '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M8 2.2 14.2 13H1.8Z"/><line x1="8" y1="6.3" x2="8" y2="9.4"/><circle cx="8" cy="11.3" r="0.6" fill="currentColor" stroke="none"/></svg>';
  }
  return '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><circle cx="8" cy="8" r="6.2"/><polyline points="5.2,8.2 7.2,10.2 10.9,6"/></svg>';
}

function escapeHtml(str) {
  return String(str)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function initScanAndChecker() {
  const scanForm = document.querySelector('.scan-form');
  const scanInput = document.getElementById('scan-host');
  const isCheckerPage = document.body.dataset.page === 'checker';

  // On non-checker pages, clean hostname and navigate to /checker/?host=...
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

  const activeHostEl = document.getElementById('probe-host-name');
  const stepEls = document.querySelectorAll('[data-probe-step]');
  const resultPanel = document.getElementById('check-result');
  const announceEl = document.getElementById('checker-announce');
  const replayBtn = document.getElementById('replay-probe');
  const presetBtns = document.querySelectorAll('.preset-btn');
  let activeTimers = [];

  function clearProbeTimers() {
    activeTimers.forEach((id) => clearTimeout(id));
    activeTimers = [];
  }

  function setStepState(el, state, meta) {
    const badge = el.querySelector('.probe-step-state');
    const metaEl = el.querySelector('.probe-step-meta');
    if (metaEl) metaEl.textContent = meta;
    if (!badge) return;
    if (state === 'done') {
      badge.className = 'probe-step-state state state-pass';
      badge.innerHTML = `${iconForState('pass')}<span>Done</span>`;
    } else if (state === 'running') {
      badge.className = 'probe-step-state state';
      badge.innerHTML = '<progress aria-label="Running" class="probe-spinner"></progress><span>Running</span>';
    } else {
      badge.className = 'probe-step-state state state-muted';
      badge.innerHTML = '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><circle cx="8" cy="8" r="5.5" stroke-dasharray="2.5 2.5"/></svg><span>Queued</span>';
    }
  }

  function renderResult(data) {
    if (!resultPanel) return;
    document.body.dataset.checkedHost = data.host;
    syncFixDialog({ page: 'checker', host: data.host });

    const summaryBar = resultPanel.querySelector('.result-summary-bar');
    summaryBar.setAttribute('data-tone', data.tone);
    resultPanel.querySelector('[data-res-status]').className = `state state-${data.tone}`;
    resultPanel.querySelector('[data-res-status]').innerHTML = `${iconForState(data.tone)}<span>${escapeHtml(data.statusWord)}</span>`;
    resultPanel.querySelector('[data-res-host]').textContent = data.host;
    resultPanel.querySelector('[data-res-verdict]').textContent = data.verdict;
    resultPanel.querySelector('[data-res-grade]').textContent = data.grade;
    resultPanel.querySelector('[data-res-total]').innerHTML = `${data.total} <span>/ 100</span>`;
    resultPanel.querySelector('[data-res-traffic]').textContent = `${data.traffic} / 60`;
    resultPanel.querySelector('[data-res-traffic]').className = `score-part-val tabular ${data.traffic === 60 ? 'state-pass' : 'state-fail'}`;
    resultPanel.querySelector('[data-res-traffic-detail]').textContent = data.trafficDetail;
    resultPanel.querySelector('[data-res-cert]').textContent = `${data.cert} / 40`;
    resultPanel.querySelector('[data-res-cert]').className = `score-part-val tabular ${data.cert >= 36 ? 'state-pass' : 'state-warn'}`;
    resultPanel.querySelector('[data-res-cert-detail]').textContent = data.certDetail;

    resultPanel.querySelector('[data-res-protocol]').textContent = data.protocol;
    resultPanel.querySelector('[data-res-cipher]').textContent = data.cipher;
    resultPanel.querySelector('[data-res-offered]').textContent = data.offered;
    const negCell = resultPanel.querySelector('[data-res-negotiated]');
    negCell.innerHTML = `<code>${escapeHtml(data.negotiated)}</code> <span class="state state-${data.negotiatedTone}">${iconForState(data.negotiatedTone)}<span>${escapeHtml(data.negotiatedWord)}</span></span>`;

    const list = resultPanel.querySelector('.findings-list');
    list.innerHTML = data.findings
      .map(
        (f) => `
        <li class="finding-item" data-severity="${escapeHtml(f.severity)}">
          <div class="finding-head">
            <span class="state state-${escapeHtml(f.severity)}">${iconForState(f.severity)}<span>${escapeHtml(f.stateWord)}</span></span>
            <span class="finding-impact tabular">${escapeHtml(f.impact)}</span>
          </div>
          <h3 class="finding-title">${escapeHtml(f.title)}</h3>
          <p>${escapeHtml(f.detail)}</p>
          <div class="finding-actions">
            <a href="${escapeHtml(f.fixHref)}">${escapeHtml(f.fixLabel)}</a>
            <a href="${escapeHtml(f.rawHref)}">${escapeHtml(f.rawLabel)}</a>
          </div>
        </li>`
      )
      .join('');

    const verifyCmd = document.getElementById('checker-verify-cmd');
    if (verifyCmd) {
      verifyCmd.textContent = `openssl s_client -connect ${data.host}:443 \\\n  -servername ${data.host} \\\n  -tls1_3 -groups X25519MLKEM768:X25519 -brief </dev/null`;
    }
  }

  function runSampleProbe(rawHost, pushUrl = true) {
    const cleanHost = cleanHostname(rawHost);
    if (!cleanHost) return;

    clearProbeTimers();
    if (scanInput) scanInput.value = cleanHost;
    if (activeHostEl) activeHostEl.textContent = `Checking ${cleanHost}:443`;
    if (pushUrl) {
      const nextUrl = `/checker/?host=${encodeURIComponent(cleanHost)}`;
      window.history.replaceState(null, '', nextUrl);
    }

    const baseFixture = SAMPLE_HOSTS[cleanHost] || {
      ...SAMPLE_HOSTS['payments.northstar-example.test'],
      host: cleanHost,
    };

    // Update Fix it prompt immediately so opening Fix it mid-scan already names this host
    document.body.dataset.checkedHost = cleanHost;
    syncFixDialog({ page: 'checker', host: cleanHost });

    presetBtns.forEach((b) => {
      b.setAttribute('aria-current', b.dataset.preset === cleanHost ? 'true' : 'false');
    });

    if (stepEls.length >= 3) {
      setStepState(stepEls[0], 'running', 'Resolving…');
      setStepState(stepEls[1], 'queued', 'Waiting');
      setStepState(stepEls[2], 'queued', 'Waiting');

      activeTimers.push(
        setTimeout(() => {
          setStepState(stepEls[0], 'done', '19 ms');
          setStepState(stepEls[1], 'running', 'Offering 0x11EC…');
        }, 480)
      );

      activeTimers.push(
        setTimeout(() => {
          setStepState(stepEls[1], 'done', baseFixture.negotiated.split(' ')[0]);
          setStepState(stepEls[2], 'running', 'Auditing chain…');
        }, 1050)
      );

      activeTimers.push(
        setTimeout(() => {
          setStepState(stepEls[2], 'done', `${baseFixture.cert} / 40 pts`);
          if (activeHostEl) activeHostEl.textContent = `Sample probe complete: ${cleanHost}:443`;
          renderResult(baseFixture);
          if (announceEl) {
            announceEl.textContent = `Sample check complete for ${cleanHost}. Score ${baseFixture.total} out of 100, grade ${baseFixture.grade}.`;
          }
        }, 1600)
      );
    }
  }

  if (scanForm) {
    scanForm.addEventListener('submit', (e) => {
      e.preventDefault();
      runSampleProbe(scanInput?.value || 'payments.northstar-example.test', true);
    });
  }

  presetBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      runSampleProbe(btn.dataset.preset, true);
    });
  });

  if (replayBtn) {
    replayBtn.addEventListener('click', () => {
      runSampleProbe(scanInput?.value || 'api.vault-example.test', true);
    });
  }

  // If navigated here via corner scan box (?host=...), run the probe automatically
  const params = new URLSearchParams(window.location.search);
  const queryHost = cleanHostname(params.get('host'));
  if (queryHost) {
    runSampleProbe(queryHost, false);
  }
}

// --- Boot ---
syncFixDialog();
initDialogs();
wireCopyControls();
initBackdropMotion();
initScanAndChecker();

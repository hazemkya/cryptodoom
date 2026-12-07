/**
 * cryptodoom — Core Client Controller (Zero External Dependencies)
 * - Single-source constants for /llms.txt path and Grok Build display label
 * - Context-aware Fix it <dialog> with MWG top-layer exit fallback
 * - Optimistic SWR checker cache, live probe telemetry, in-place refresh, and impact lock-in
 * - Filterable guides ledger, scroll-spy TOC, and quiet WCAG 2.2.2 motion toggle
 */

export const LLMS_PATH = '/llms.txt';
export const GROK_BUILD_LABEL = 'Grok Build';
export const DEFAULT_ORIGIN = 'https://cryptodoom.hazem.sa';

const PAUSE_STORAGE_KEY = 'cryptodoom:motion-paused';
const CACHE_PREFIX = 'cryptodoom:report:v1:';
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

// --- 1. Fix it Prompt & Deep Links ---
export function buildFixPrompt({ page, host, fixGoal, guidePath } = {}) {
  const origin = getOrigin();
  const instructionsUrl = `${origin}${LLMS_PATH}`;
  if (guidePath && guidePath.startsWith('/guides/')) {
    return `Read ${instructionsUrl} and ${origin}${guidePath}, then apply its post-quantum migration steps to this codebase.`;
  }
  if (page === 'checker' && host) {
    const goal =
      fixGoal ||
      'fix the post-quantum TLS issues found by enabling TLS 1.3 X25519MLKEM768 with classical fallback and checking the certificate chain';
    return `Read ${instructionsUrl} and ${goal} on ${host}.`;
  }
  if (page === 'guide') {
    return `Read ${instructionsUrl} and ${origin}/guides/go-tls-mlkem.md, then migrate this Go codebase to unpinned TLS 1.3 X25519MLKEM768 with classical fallback and FIPS 203 ML-KEM-768.`;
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
  const guidePath = opts.guidePath || '';
  const guideTitle = opts.guideTitle || '';
  const prompt = buildFixPrompt({ page, host, fixGoal, guidePath });
  const links = buildDeepLinks(prompt);

  const promptEl = document.getElementById('fix-prompt-text');
  if (promptEl) promptEl.textContent = prompt;

  const ctxEl = document.querySelector('[data-dialog-context]');
  if (ctxEl) {
    if (guidePath && guideTitle) {
      ctxEl.textContent = `Prompt for ${guideTitle}.`;
    } else if (page === 'checker' && host) {
      ctxEl.textContent = `Prompt for ${host}.`;
    } else if (page === 'guide') {
      ctxEl.textContent = 'Prompt for the Go TLS 1.3 and ML-KEM-768 migration.';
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

// --- 2. Native <dialog> Progressive Enhancement + MWG Top-Layer Exit Fallback ---
let supportsDisplayTransition;
function canTransitionDisplay() {
  if (supportsDisplayTransition !== undefined) return supportsDisplayTransition;
  if (!window.CSS?.supports?.('transition-behavior', 'allow-discrete') || !document.body) {
    return false;
  }
  const probe = document.createElement('div');
  probe.style.cssText = 'transition: display 1s allow-discrete !important; display: block;';
  document.body.appendChild(probe);
  getComputedStyle(probe).display;
  probe.style.display = 'none';
  supportsDisplayTransition = getComputedStyle(probe).display === 'block';
  probe.remove();
  return supportsDisplayTransition;
}

function supportsTopLayerExit() {
  return Boolean(window.CSS?.supports?.('overlay', 'auto') && canTransitionDisplay());
}

async function closeTopLayer(dialog) {
  if (!(dialog instanceof HTMLDialogElement) || !dialog.open) return;
  if (!supportsTopLayerExit()) {
    if (dialog.hasAttribute('data-closing')) return;
    dialog.setAttribute('data-closing', '');
    const animations = dialog.getAnimations({ subtree: true });
    if (animations.length > 0) {
      await Promise.race([
        Promise.allSettled(animations.map((a) => a.finished)),
        new Promise((r) => setTimeout(r, 400)),
      ]);
    }
    if (!dialog.hasAttribute('data-closing')) return;
    dialog.removeAttribute('data-closing');
  }
  if (dialog.open) dialog.close();
}

function openFixDialog(opts) {
  const dialog = document.getElementById('fix-dialog');
  if (!(dialog instanceof HTMLDialogElement)) return;
  if (opts) syncFixDialog(opts);
  dialog.removeAttribute('data-closing');
  if (!dialog.open) dialog.showModal();
}

function initDialogs() {
  const supportsCommand = 'commandForElement' in HTMLButtonElement.prototype;

  document.addEventListener('click', (event) => {
    if (event.defaultPrevented) return;

    const scopedTrigger = event.target.closest('[data-fix-guide]');
    if (scopedTrigger) {
      event.preventDefault();
      openFixDialog({
        guidePath: scopedTrigger.getAttribute('data-fix-guide') || '',
        guideTitle: scopedTrigger.getAttribute('data-fix-title') || '',
      });
      return;
    }

    const fixTrigger = event.target.closest('#fix-it-trigger');
    if (fixTrigger) {
      syncFixDialog();
    }

    const btn = event.target.closest('button[command][commandfor]');
    if (!btn) return;
    const cmd = btn.getAttribute('command');
    const target = document.getElementById(btn.getAttribute('commandfor'));
    if (!(target instanceof HTMLDialogElement)) return;

    if (cmd === 'close') {
      if (!supportsTopLayerExit() || !supportsCommand) {
        event.preventDefault();
        closeTopLayer(target);
      }
      return;
    }

    if (cmd === 'show-modal' && !supportsCommand) {
      event.preventDefault();
      target.removeAttribute('data-closing');
      if (!target.open) target.showModal();
    }
  });

  const isOutside = (e, dialog) => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };

  document.querySelectorAll('dialog[closedby="any"]').forEach((dialog) => {
    dialog.addEventListener('cancel', (event) => {
      if (!supportsTopLayerExit()) {
        event.preventDefault();
        closeTopLayer(dialog);
      }
    });

    if (!('closedBy' in HTMLDialogElement.prototype) || !supportsTopLayerExit()) {
      let pressedOutside = false;
      dialog.addEventListener('pointerdown', (e) => {
        pressedOutside = isOutside(e, dialog);
      });
      dialog.addEventListener('pointerup', (e) => {
        if (pressedOutside && isOutside(e, dialog)) {
          e.preventDefault();
          closeTopLayer(dialog);
        }
      });
    }

    dialog.addEventListener('close', () => {
      dialog.removeAttribute('data-closing');
      dialog.returnValue = '';
    });
  });
}

// --- 3. Optimistic Accessible Copy Control ---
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

function setCopyVisual(button, state, message) {
  const status = button.nextElementSibling?.matches('[role="status"]') ? button.nextElementSibling : null;
  clearTimeout(copyTimers.get(button));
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
    if (!button.dataset.origLabel) button.dataset.origLabel = labelEl.textContent;
    labelEl.textContent = state === 'ok' ? 'Copied' : 'Copy failed';
  }

  requestAnimationFrame(() => {
    if (status) status.textContent = announced;
  });

  copyTimers.set(
    button,
    setTimeout(() => {
      button.removeAttribute('data-copied');
      button.removeAttribute('data-failed');
      if (status) status.textContent = '';
      if (labelEl && button.dataset.origLabel) {
        labelEl.textContent = button.dataset.origLabel;
      }
    }, 2200),
  );
}

async function performCopyText(button, text) {
  if (!text) return;
  // Optimistic confirmation on frame 1; reverts cleanly only if clipboard fails
  setCopyVisual(button, 'ok', 'Copied');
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
  if (!ok) {
    setCopyVisual(button, 'fail', 'Copy unavailable. Select text instead.');
  }
}

async function performCopy(button, target) {
  const text = target.matches('input, textarea') ? target.value : target.innerText.trim();
  await performCopyText(button, text);
}

function wireCopyControls() {
  document.querySelectorAll('.copy-btn[hidden], .code-copy-btn[hidden], [data-copy-path][hidden]').forEach((btn) => {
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
      } else {
        activeBackdropEngine = engine;
        if (!isPaused) engine.resume();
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

// --- 6. Optimistic SWR Client Cache for Checker Reports ---
function cacheKey(host, includeSSH) {
  return `${CACHE_PREFIX}${host}|${includeSSH ? '1' : '0'}`;
}

function readCachedReport(host, includeSSH) {
  try {
    const raw = sessionStorage.getItem(cacheKey(host, includeSSH));
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed.savedAt !== 'number' || !parsed.report) return null;
    if (Date.now() - parsed.savedAt > CACHE_TTL_MS) {
      sessionStorage.removeItem(cacheKey(host, includeSSH));
      return null;
    }
    return parsed.report;
  } catch {
    return null;
  }
}

function writeCachedReport(host, includeSSH, report) {
  if (!report?.tls?.reachable) return;
  try {
    sessionStorage.setItem(
      cacheKey(host, includeSSH),
      JSON.stringify({ savedAt: Date.now(), report }),
    );
  } catch {
    // ignore quota errors
  }
}

// --- 7. Live Multi-Protocol Checker ---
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
  const sshCheckbox = document.getElementById('include-ssh');
  const sshResultCheckbox = document.getElementById('include-ssh-result');
  const presetBtns = document.querySelectorAll('.preset-btn[data-preset]');

  let activeController = null;
  let lastScannedHost = '';
  let lastRenderedReport = null;
  let telemetryTimer = 0;
  let scanningDelayTimer = 0;
  let cancelAnims = [];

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

  function startTelemetry(includeSSH) {
    stopTelemetry();
    setBackdropScanning(true);
    const startTs = performance.now();
    const phases = [
      { at: 0, text: 'Handshaking TLS 1.3 with X25519MLKEM768' },
      { at: 450, text: 'Checking classical fallback and certificate chain' },
      { at: 1050, text: includeSSH ? 'Checking HTTP/3, MX, DNSSEC, and SSH :22' : 'Checking HTTP/3, MX, and DNSSEC' },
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
    if (titleEl) titleEl.textContent = hostLabel || 'Check a domain';
    if (errorTitleEl) errorTitleEl.textContent = title;
    if (errorDetailEl) errorDetailEl.textContent = detail;
    setCheckerState('error');
  }

  function syncSSHCheckboxes(checked) {
    if (sshCheckbox) sshCheckbox.checked = checked;
    if (sshResultCheckbox) sshResultCheckbox.checked = checked;
  }

  function buildProtocolRows(report) {
    const rows = [];

    if (report.http3) {
      let text = 'Not advertised';
      let tone = 'muted';
      if (report.http3.advertised) {
        if (report.http3.udp_fragmentation_suspected) {
          text = 'PQ QUIC failed while classical QUIC succeeded, likely UDP MTU drop';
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
          text = `${hosts.map((h) => h.host).join(', ')}, port 25 timed out; verify with local CLI`;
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
        label: 'OIDC and JWKS',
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
        label: 'DNSSEC and TLSA',
        tone: report.dnssec.has_tlsa_pins ? 'warn' : report.dnssec.signed ? 'pass' : 'muted',
        text,
      });
    }

    return rows;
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
      { key: 'us_cnsa2', name: 'US federal (CNSA 2.0)' },
    ];

    const entries = defs.filter((d) => profiles[d.key]);
    if (entries.length === 0) {
      details.hidden = true;
      return;
    }

    let aligned = 0;
    let interim = 0;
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
      if (action > 0) parts.push(`${action} action needed`);
      hint.textContent = parts.join(' · ') || '3 profiles';
    }
    details.hidden = false;
  }

  function renderResult(report, cacheHeader, { impact = true, inPlace = false } = {}) {
    if (!resultPanel || !scoreReadout) return;

    stopTelemetry();
    stopAnimations();
    setRefreshing(false);

    const prevScore = inPlace && lastRenderedReport ? lastRenderedReport.score : 0;
    lastRenderedReport = report;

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
      const isLive = cacheHeader !== 'HIT';
      cacheBadge.innerHTML = '';
      if (isLive) {
        const dot = document.createElement('span');
        dot.className = 'live-dot state-pass';
        dot.setAttribute('aria-hidden', 'true');
        cacheBadge.append(dot);
      }
      const txt = document.createElement('span');
      txt.textContent = `${isLive ? 'Live' : 'Cached'} · ${report.duration_ms} ms`;
      cacheBadge.append(txt);
    }

    const statusTone = report.tone || 'warn';
    const gradeTone = report.grade === 'F' ? 'fail' : statusTone;
    scoreReadout.setAttribute('data-tone', gradeTone);

    if (resultFixBtn) {
      const needsFix = gradeTone !== 'pass';
      resultFixBtn.className = needsFix ? 'primary-pill-btn' : 'quiet-btn';
      resultFixBtn.textContent = needsFix ? 'Fix with agent' : 'Audit codebase';
    }

    const statusEl = statusSlot?.querySelector('[data-res-status]');
    if (statusEl) {
      const nextStatus = makeStateBadge(gradeTone, report.status_label || report.status);
      nextStatus.dataset.resStatus = '';
      statusEl.replaceWith(nextStatus);
    }

    if (titleEl) titleEl.textContent = report.host;
    scoreReadout.querySelector('[data-res-verdict]').textContent = report.verdict;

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
    const trafficTone = traffic.score >= 55 ? 'pass' : traffic.score >= 35 ? 'warn' : 'fail';
    const certTone = cert.score >= 36 ? 'pass' : cert.score === 0 ? 'fail' : 'warn';

    const trafficEl = resultPanel.querySelector('[data-res-traffic]');
    trafficEl.textContent = `${traffic.score} / ${traffic.max}`;
    trafficEl.className = `score-pillar-val tabular state-${trafficTone}`;
    resultPanel.querySelector('[data-res-traffic-detail]').textContent = traffic.detail;
    const trafficMeter = document.getElementById('traffic-meter');

    const certEl = resultPanel.querySelector('[data-res-cert]');
    certEl.textContent = `${cert.score} / ${cert.max}`;
    certEl.className = `score-pillar-val tabular state-${certTone}`;
    resultPanel.querySelector('[data-res-cert-detail]').textContent = cert.detail;
    const certMeter = document.getElementById('cert-meter');

    const protoRows = buildProtocolRows(report);
    const techHint = document.getElementById('tech-summary-hint');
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

    // Other protocols table
    const protoWrap = document.getElementById('protocol-summary-wrap');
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
      p.textContent = 'No issues found across checked protocols.';
      li.append(head, p);
      items.push(li);
    }
    list.replaceChildren(...items);

    const verifyCmd = document.getElementById('checker-verify-cmd');
    if (verifyCmd) {
      verifyCmd.textContent =
        report.openssl_verify_commands && report.openssl_verify_commands.length > 0
          ? `# 1) Hybrid PQ negotiation\n${report.openssl_verify_commands[0]}\n# 2) Classical TLS 1.3 fallback\n${report.openssl_verify_commands[1] || ''}`
          : `# 1) Hybrid PQ negotiation\nopenssl s_client -connect ${report.host}:443 -servername ${report.host} -tls1_3 -groups X25519MLKEM768 -brief </dev/null`;
    }

    setCheckerState('result');

    // Focal impact-frame lock-in + synchronized CSS meter sweep and tabular roll-up
    const doImpact = impact && !prefersReducedMotion();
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

  async function runLiveProbe(rawHost, { pushUrl = true, refresh = false, preserveView = false } = {}) {
    const cleanHost = cleanHostname(rawHost);
    if (!cleanHost) {
      if (activeController) {
        activeController.abort();
        activeController = null;
      }
      lastScannedHost = '';
      if (retryBtn) retryBtn.hidden = true;
      shakeForm(scanForm);
      showError(
        'Invalid public hostname',
        'Enter a public DNS domain such as cloudflare.com. Raw IP addresses and local or private hostnames are blocked on the hosted checker. Use the local cryptodoom CLI with --allow-private for internal hosts.',
        'Check a domain',
      );
      scanInput?.focus();
      return;
    }

    const includeSSH = Boolean(sshCheckbox?.checked || sshResultCheckbox?.checked);
    syncSSHCheckboxes(includeSSH);
    lastScannedHost = cleanHost;
    if (retryBtn) retryBtn.hidden = false;
    if (scanInput) scanInput.value = cleanHost;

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

    // Optimistic 0ms hit from client session cache when not explicitly refreshing
    if (!refresh) {
      const cached = readCachedReport(cleanHost, includeSSH);
      if (cached) {
        if (activeController) {
          activeController.abort();
          activeController = null;
        }
        renderResult(cached, 'HIT', { impact: true, inPlace: false });
        if (announceEl) {
          announceEl.textContent = `Loaded cached check for ${cached.host}. Score ${cached.score} out of 100, grade ${cached.grade}.`;
        }
        return;
      }
    }

    if (activeController) {
      activeController.abort();
    }
    const controller = new AbortController();
    activeController = controller;

    const keepInPlace =
      preserveView &&
      document.body.dataset.checkerState === 'result' &&
      lastRenderedReport &&
      lastRenderedReport.host === cleanHost;

    if (keepInPlace) {
      setRefreshing(true);
    } else {
      clearScanDelay();
      const enterScanning = () => {
        if (activeController !== controller || controller.signal.aborted) return;
        if (titleEl) titleEl.textContent = cleanHost;
        setCheckerState('scanning');
        startTelemetry(includeSSH);
      };
      if (pushUrl) {
        const submitBtn = scanForm?.querySelector('.scan-submit');
        if (submitBtn) submitBtn.setAttribute('data-busy', '');
        scanningDelayTimer = setTimeout(enterScanning, 110);
      } else {
        enterScanning();
      }
    }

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
        showError(
          payload?.title || `Probe error (HTTP ${res.status})`,
          payload?.detail || 'The check could not be completed. Retry in a moment.',
          cleanHost,
        );
        return;
      }

      if (!payload || !payload.tls || !payload.breakdown) {
        showError(
          'Unexpected response',
          'The checker API returned an invalid response body. Retry in a moment.',
          cleanHost,
        );
        return;
      }

      writeCachedReport(cleanHost, includeSSH, payload);
      renderResult(payload, cacheHeader, { impact: true, inPlace: keepInPlace });
      if (announceEl) {
        announceEl.textContent = `Check complete for ${payload.host}. Score ${payload.score} out of 100, grade ${payload.grade}.`;
      }
    } catch (err) {
      if (activeController !== controller || controller.signal.aborted) {
        return;
      }
      const isTimeout = err instanceof DOMException && err.name === 'TimeoutError';
      showError(
        isTimeout ? 'Probe timed out' : 'Network error',
        isTimeout
          ? `The live check for ${cleanHost} exceeded 25 seconds. The target may be dropping connections or cold-starting.`
          : 'Could not reach the cryptodoom checker API. Check your connection and retry.',
        cleanHost,
      );
    }
  }

  if (scanForm) {
    scanForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const target = scanInput?.value || '';
      const sameHost = cleanHostname(target) === lastScannedHost;
      runLiveProbe(target, { pushUrl: true, refresh: sameHost, preserveView: sameHost });
    });
  }

  presetBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      runLiveProbe(btn.dataset.preset, { pushUrl: true, refresh: false });
    });
  });

  const onSSHChange = (source) => {
    syncSSHCheckboxes(source.checked);
    if (lastScannedHost) {
      runLiveProbe(lastScannedHost, { pushUrl: true, refresh: false, preserveView: true });
    }
  };
  sshCheckbox?.addEventListener('change', () => onSSHChange(sshCheckbox));
  sshResultCheckbox?.addEventListener('change', () => onSSHChange(sshResultCheckbox));

  replayBtn?.addEventListener('click', () => {
    const target = lastScannedHost || scanInput?.value || '';
    if (target) runLiveProbe(target, { pushUrl: true, refresh: true, preserveView: true });
  });

  retryBtn?.addEventListener('click', () => {
    const target = lastScannedHost || scanInput?.value || '';
    if (target) runLiveProbe(target, { pushUrl: true, refresh: true, preserveView: false });
  });

  resultFixBtn?.addEventListener('click', () => {
    openFixDialog({
      page: 'checker',
      host: lastRenderedReport?.host || lastScannedHost,
      fixGoal: lastRenderedReport?.fix_goal || '',
    });
  });

  const params = new URLSearchParams(window.location.search);
  const sshParam = (params.get('ssh') || '').toLowerCase();
  if (sshParam === '1' || sshParam === 'true') {
    syncSSHCheckboxes(true);
  }
  const rawQueryHost = (params.get('host') || '').trim();
  if (rawQueryHost) {
    runLiveProbe(rawQueryHost, { pushUrl: false, refresh: false });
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
  syncFixDialog();
  initDialogs();
  wireCopyControls();
  initBackdropMotion();
  initScanAndChecker();
  initGuideFilters();
  initGuideReadingLiveness();
  initDisclosureFallback();
  initHeroScrollFallback();
  initTouchPressSupport();
}

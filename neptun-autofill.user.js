// ==UserScript==
// @name         Neptun Uni-Pannon Auto-Fill & Auto-Login
// @namespace    https://neptun-ws01.uni-pannon.hu/
// @version      2.2.0
// @author       pergo
// @description  Removes readonly="true" on Neptun's username field so Firefox Password Manager autofills on page load, submits login, and automatically generates, fills, and submits the 6-digit TOTP code via WebCrypto.
// @homepageURL  https://github.com/Pergo911/neptun-autofill
// @supportURL   https://github.com/Pergo911/neptun-autofill/issues
// @downloadURL  https://raw.githubusercontent.com/Pergo911/neptun-autofill/main/neptun-autofill.user.js
// @updateURL    https://raw.githubusercontent.com/Pergo911/neptun-autofill/main/neptun-autofill.user.js
// @license      MIT
// @match        https://neptun-ws01.uni-pannon.hu/hallgato*
// @run-at       document-start
// @noframes
// @inject-into  content
// @grant        GM_getValue
// @grant        GM_setValue
// @grant        GM_deleteValue
// @grant        GM.getValue
// @grant        GM.setValue
// @grant        GM.deleteValue
// @grant        GM_registerMenuCommand
// ==/UserScript==

(() => {
  'use strict';

  const USER_SELECTOR = '#userName';
  const PASS_SELECTOR = '#password-form-password';
  const OTP_DIALOG_SELECTOR = 'neptun-two-factor-dialog-content';
  const OTP_INPUT_SELECTOR = '#two-factor-qr-code-input-form-input';

  const STORAGE_KEY = 'neptunTotpConfig';
  const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const HASH_MAP = {
    SHA1: 'SHA-1',
    SHA256: 'SHA-256',
    SHA512: 'SHA-512',
  };
  const MIN_VALIDITY_MS = 3000;
  const DIALOG_SETTLE_MS = 150;

  let loginSubmitted = false;
  let userTyped = false;
  let otpUserTyped = false;
  let autoOtpAttempted = false;
  let autoOtpInFlight = false;
  let loginTimer = null;
  let otpTimer = null;
  let pollTimer = null;
  let lastSubmittedOtp = null;
  let wasOnLoginRoute = false;

  function isLoginRoute() {
    return /^\/hallgato\/login(\/|$)/i.test(location.pathname);
  }

  function resetLoginState() {
    clearTimeout(loginTimer);
    clearTimeout(otpTimer);
    clearInterval(pollTimer);
    loginTimer = null;
    otpTimer = null;
    pollTimer = null;
    loginSubmitted = false;
    userTyped = false;
    otpUserTyped = false;
    autoOtpAttempted = false;
    autoOtpInFlight = false;
    lastSubmittedOtp = null;
  }

  function startLoginPoll() {
    clearInterval(pollTimer);
    const startTime = Date.now();
    pollTimer = setInterval(() => {
      if (!isLoginRoute()) {
        syncRouteAndAttach();
        return;
      }
      attachListeners();
      if (lastSubmittedOtp || Date.now() - startTime > 30000) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
    }, 250);
  }

  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  function decodeBase32(input) {
    const cleaned = String(input || '')
      .toUpperCase()
      .replace(/[\s-]+/g, '')
      .replace(/=+$/g, '');

    if (!cleaned || !/^[A-Z2-7]+$/.test(cleaned)) {
      throw new Error('Invalid Base32 secret (expected characters A-Z and 2-7).');
    }

    let bits = 0;
    let value = 0;
    const bytes = [];

    for (let i = 0; i < cleaned.length; i += 1) {
      value = (value << 5) | BASE32_ALPHABET.indexOf(cleaned[i]);
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        bytes.push((value >>> bits) & 0xff);
        value &= (1 << bits) - 1;
      }
    }

    if (bytes.length === 0) {
      throw new Error('Decoded TOTP secret is empty.');
    }
    return new Uint8Array(bytes);
  }

  function getParamCaseInsensitive(params, name) {
    const target = name.toLowerCase();
    for (const [key, value] of params.entries()) {
      if (key.toLowerCase() === target) {
        return value;
      }
    }
    return null;
  }

  function parseOtpAuthUri(uri) {
    let type = '';
    let params = null;

    try {
      const url = new URL(uri);
      type = (url.hostname || url.host || '').toLowerCase();
      if (!type && url.pathname) {
        type = url.pathname.replace(/^\/+/, '').split('/')[0].toLowerCase();
      }
      params = url.searchParams;
    } catch {
      const match = uri.match(/^otpauth:\/\/\/*([^/?#]+)(?:\/[^?#]*)?(?:\?([^#]*))?(?:#.*)?$/i);
      if (!match) {
        throw new Error('Invalid otpauth:// URI.');
      }
      type = match[1].toLowerCase();
      params = new URLSearchParams(match[2] || '');
    }

    if (type !== 'totp') {
      throw new Error(`Unsupported OTP type "${type}" (expected totp).`);
    }

    const secret = (getParamCaseInsensitive(params, 'secret') || '').trim();
    const rawAlgVal = (getParamCaseInsensitive(params, 'algorithm') || '').trim();
    const rawAlg = (rawAlgVal || 'SHA1').toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (!HASH_MAP[rawAlg]) {
      throw new Error(`Unsupported TOTP algorithm "${rawAlg}" (expected SHA1, SHA256, or SHA512).`);
    }

    let digits = 6;
    const rawDigits = getParamCaseInsensitive(params, 'digits');
    if (rawDigits !== null && rawDigits.trim() !== '') {
      digits = Number.parseInt(rawDigits.trim(), 10);
      if (digits !== 6) {
        throw new Error('Neptun requires 6-digit TOTP codes.');
      }
    }

    let period = 30;
    const rawPeriod = getParamCaseInsensitive(params, 'period');
    if (rawPeriod !== null && rawPeriod.trim() !== '') {
      period = Number.parseInt(rawPeriod.trim(), 10);
      if (!Number.isInteger(period) || period <= 0 || period > 300) {
        throw new Error('Unsupported TOTP period (expected 1-300 seconds).');
      }
    }

    return { secret, algorithm: rawAlg, digits, period };
  }

  function parseTotpInput(raw) {
    const trimmed = String(raw || '').trim();
    if (!trimmed) {
      throw new Error('No TOTP secret provided.');
    }

    const lower = trimmed.toLowerCase();
    if (lower.startsWith('otpauth-migration://')) {
      throw new Error(
        'Google Authenticator export links (otpauth-migration://) are not supported directly. '
        + 'Paste the individual otpauth://totp/... URI or Base32 secret instead.',
      );
    }

    let secret = trimmed;
    let algorithm = 'SHA1';
    let digits = 6;
    let period = 30;

    if (lower.startsWith('otpauth://')) {
      ({ secret, algorithm, digits, period } = parseOtpAuthUri(trimmed));
    }

    // Validate secret decodes cleanly and normalize storage format
    decodeBase32(secret);
    const normalizedSecret = secret.toUpperCase().replace(/[\s-]+/g, '').replace(/=+$/g, '');

    return {
      secret: normalizedSecret,
      algorithm,
      digits,
      period,
    };
  }

  async function generateTotp(config, nowMs = Date.now()) {
    if (!globalThis.crypto?.subtle) {
      throw new Error('WebCrypto (crypto.subtle) is unavailable in this context.');
    }

    const hashName = HASH_MAP[config.algorithm] || 'SHA-1';
    const digits = config.digits || 6;
    const period = config.period || 30;
    const keyBytes = decodeBase32(config.secret);

    const counter = Math.floor(nowMs / 1000 / period);
    const counterBuf = new ArrayBuffer(8);
    const view = new DataView(counterBuf);
    view.setUint32(0, Math.floor(counter / 0x100000000), false);
    view.setUint32(4, counter >>> 0, false);

    const key = await globalThis.crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'HMAC', hash: { name: hashName } },
      false,
      ['sign'],
    );
    const signature = await globalThis.crypto.subtle.sign('HMAC', key, counterBuf);
    const hmac = new Uint8Array(signature);

    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary =
      ((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff);

    return String(binary % (10 ** digits)).padStart(digits, '0');
  }

  async function storageGet(key, defaultValue = null) {
    if (typeof GM !== 'undefined' && typeof GM.getValue === 'function') {
      return GM.getValue(key, defaultValue);
    }
    return GM_getValue(key, defaultValue);
  }

  async function storageSet(key, value) {
    if (typeof GM !== 'undefined' && typeof GM.setValue === 'function') {
      await GM.setValue(key, value);
      return;
    }
    GM_setValue(key, value);
  }

  async function storageDelete(key) {
    if (typeof GM !== 'undefined' && typeof GM.deleteValue === 'function') {
      await GM.deleteValue(key);
      return;
    }
    GM_deleteValue(key);
  }

  async function loadTotpConfig() {
    const stored = await storageGet(STORAGE_KEY, null);
    if (!stored || typeof stored !== 'object' || typeof stored.secret !== 'string') {
      return null;
    }

    const algorithm = String(stored.algorithm || 'SHA1').toUpperCase().replace(/[^A-Z0-9]/g, '');
    const digits = Number(stored.digits ?? 6);
    const period = Number(stored.period ?? 30);

    if (!HASH_MAP[algorithm] || digits !== 6 || !Number.isInteger(period) || period <= 0 || period > 300) {
      return null;
    }

    try {
      decodeBase32(stored.secret);
      const normalizedSecret = stored.secret.toUpperCase().replace(/[\s-]+/g, '').replace(/=+$/g, '');
      return { secret: normalizedSecret, algorithm, digits, period };
    } catch {
      return null;
    }
  }

  let activeModalCleanup = null;

  function closeActiveModal() {
    if (typeof activeModalCleanup === 'function') {
      const cleanup = activeModalCleanup;
      activeModalCleanup = null;
      cleanup();
    }
  }

  function formatTotpCode(code) {
    return code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
  }

  function getRemainingSeconds(period, nowMs = Date.now()) {
    const periodMs = period * 1000;
    return Math.ceil((periodMs - (nowMs % periodMs)) / 1000);
  }

  function createIsolatedModal(titleText) {
    closeActiveModal();

    const host = document.createElement('div');
    host.style.cssText = 'all:initial;position:fixed;inset:0;z-index:2147483647;display:block;';
    const shadow = host.attachShadow({ mode: 'closed' });

    const style = document.createElement('style');
    style.textContent = `
      :host {
        color-scheme: light dark;
      }
      * {
        box-sizing: border-box;
        font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      }
      .backdrop {
        position: fixed;
        inset: 0;
        background: rgba(0, 0, 0, 0.62);
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 12px;
      }
      .card {
        width: min(420px, 100%);
        max-height: calc(100dvh - 24px);
        overflow-y: auto;
        background: #ffffff;
        color: #16181d;
        border-radius: 12px;
        padding: 18px;
        box-shadow: 0 18px 48px rgba(0, 0, 0, 0.35);
        border: 1px solid rgba(0, 0, 0, 0.12);
      }
      h2 {
        margin: 0 0 8px;
        font-size: 18px;
        line-height: 1.3;
      }
      p {
        margin: 0 0 12px;
        font-size: 13.5px;
        line-height: 1.45;
        color: #4b5563;
      }
      .field-row {
        display: flex;
        gap: 8px;
        margin-bottom: 10px;
      }
      input[type="text"],
      input[type="password"] {
        flex: 1;
        min-width: 0;
        padding: 10px 12px;
        font-size: 15px;
        border: 1px solid #cbd5e1;
        border-radius: 8px;
        background: #f8fafc;
        color: #111827;
        outline: none;
      }
      input[type="text"]:focus,
      input[type="password"]:focus {
        border-color: #2563eb;
        box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.2);
      }
      .preview {
        margin: 12px 0;
        padding: 12px;
        border-radius: 10px;
        background: #f1f5f9;
        border: 1px solid #e2e8f0;
        text-align: center;
      }
      .preview[hidden] {
        display: none;
      }
      .code {
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 28px;
        font-weight: 700;
        letter-spacing: 2px;
        color: #0f172a;
        margin-bottom: 4px;
      }
      .meta {
        font-size: 12.5px;
        color: #475569;
      }
      .status {
        margin: 8px 0 0;
        font-size: 13px;
        line-height: 1.4;
        min-height: 18px;
      }
      .status.error {
        color: #dc2626;
      }
      .status.ok {
        color: #15803d;
        font-weight: 600;
      }
      .status.note {
        color: #b45309;
      }
      .actions {
        display: flex;
        flex-wrap: wrap;
        justify-content: flex-end;
        gap: 8px;
        margin-top: 16px;
      }
      button {
        appearance: none;
        border: 1px solid transparent;
        border-radius: 8px;
        padding: 9px 14px;
        font-size: 14px;
        font-weight: 600;
        cursor: pointer;
        min-height: 40px;
      }
      button:disabled {
        opacity: 0.5;
        cursor: not-allowed;
      }
      .btn-secondary {
        background: #e2e8f0;
        color: #1e293b;
      }
      .btn-primary {
        background: #2563eb;
        color: #ffffff;
      }
      .btn-danger {
        background: #fee2e2;
        color: #b91c1c;
        margin-right: auto;
      }
      @media (prefers-color-scheme: dark) {
        .card {
          background: #1c1f26;
          color: #f1f5f9;
          border-color: rgba(255, 255, 255, 0.14);
        }
        p {
          color: #9ca3af;
        }
        input[type="text"],
        input[type="password"] {
          background: #111318;
          color: #f8fafc;
          border-color: #374151;
        }
        .preview {
          background: #111318;
          border-color: #2d3340;
        }
        .code {
          color: #f8fafc;
        }
        .meta {
          color: #9ca3af;
        }
        .status.error {
          color: #f87171;
        }
        .status.ok {
          color: #4ade80;
        }
        .status.note {
          color: #fbbf24;
        }
        .btn-secondary {
          background: #2d3340;
          color: #e5e7eb;
        }
        .btn-danger {
          background: rgba(239, 68, 68, 0.18);
          color: #fca5a5;
        }
      }
    `;

    const backdrop = document.createElement('div');
    backdrop.className = 'backdrop';

    const card = document.createElement('div');
    card.className = 'card';
    card.setAttribute('role', 'dialog');
    card.setAttribute('aria-modal', 'true');

    const title = document.createElement('h2');
    title.textContent = titleText;
    card.appendChild(title);

    backdrop.appendChild(card);
    shadow.appendChild(style);
    shadow.appendChild(backdrop);

    // Prevent page scripts from intercepting input or shortcuts inside the modal
    const blockedEvents = [
      'keydown',
      'keyup',
      'keypress',
      'input',
      'beforeinput',
      'paste',
      'change',
      'click',
      'mousedown',
      'pointerdown',
      'touchstart',
      'focusin',
    ];
    for (const evtName of blockedEvents) {
      backdrop.addEventListener(evtName, (e) => {
        e.stopPropagation();
      });
    }

    const extraCleanups = [];
    const onEscape = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        closeActiveModal();
      }
    };
    window.addEventListener('keydown', onEscape, true);

    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) {
        closeActiveModal();
      }
    });

    activeModalCleanup = () => {
      window.removeEventListener('keydown', onEscape, true);
      for (const fn of extraCleanups) {
        try {
          fn();
        } catch {
          // ignore cleanup errors
        }
      }
      host.remove();
    };

    (document.body || document.documentElement).appendChild(host);

    return {
      card,
      onCleanup(fn) {
        extraCleanups.push(fn);
      },
      close: closeActiveModal,
    };
  }

  function createLivePreviewBox(parent, onCleanup) {
    const box = document.createElement('div');
    box.className = 'preview';
    box.hidden = true;

    const codeEl = document.createElement('div');
    codeEl.className = 'code';

    const metaEl = document.createElement('div');
    metaEl.className = 'meta';

    box.appendChild(codeEl);
    box.appendChild(metaEl);
    parent.appendChild(box);

    let activeConfig = null;
    let tickTimer = null;
    let renderToken = 0;

    function stop() {
      clearInterval(tickTimer);
      tickTimer = null;
      activeConfig = null;
      renderToken += 1;
      box.hidden = true;
    }

    async function render(config, token) {
      const now = Date.now();
      const code = await generateTotp(config, now);
      if (token !== renderToken) return;
      const remainingSec = getRemainingSeconds(config.period, now);
      codeEl.textContent = formatTotpCode(code);
      metaEl.textContent = `Valid ~${remainingSec}s · ${config.algorithm} · ${config.digits} digits · ${config.period}s`;
      box.hidden = false;
    }

    async function start(config, onError) {
      stop();
      activeConfig = config;
      const token = renderToken;
      try {
        await render(config, token);
      } catch (err) {
        stop();
        if (onError) onError(err);
        return false;
      }

      if (token !== renderToken) return false;
      tickTimer = setInterval(() => {
        if (!activeConfig || token !== renderToken) return;
        render(activeConfig, token).catch((err) => {
          stop();
          if (onError) onError(err);
        });
      }, 1000);
      return true;
    }

    onCleanup(stop);
    return { start, stop };
  }

  async function openTotpSetupModal() {
    let existing = await loadTotpConfig();
    const modal = createIsolatedModal('Set Neptun TOTP Secret');

    const desc = document.createElement('p');
    desc.textContent = 'Paste your Base32 secret or full otpauth://totp/... URI. Stored locally in Violentmonkey only.';
    modal.card.appendChild(desc);

    const fieldRow = document.createElement('div');
    fieldRow.className = 'field-row';

    const input = document.createElement('input');
    input.type = 'password';
    input.placeholder = 'Base32 secret or otpauth://totp/...';
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.setAttribute('autocorrect', 'off');
    input.setAttribute('autocapitalize', 'off');

    const toggleBtn = document.createElement('button');
    toggleBtn.type = 'button';
    toggleBtn.className = 'btn-secondary';
    toggleBtn.textContent = 'Show';
    toggleBtn.addEventListener('click', () => {
      const hidden = input.type === 'password';
      input.type = hidden ? 'text' : 'password';
      toggleBtn.textContent = hidden ? 'Hide' : 'Show';
    });

    fieldRow.appendChild(input);
    fieldRow.appendChild(toggleBtn);
    modal.card.appendChild(fieldRow);

    const preview = createLivePreviewBox(modal.card, modal.onCleanup);

    const status = document.createElement('div');
    status.className = existing ? 'status note' : 'status';
    status.textContent = existing
      ? 'A TOTP secret is currently saved. Saving replaces it.'
      : '';
    modal.card.appendChild(status);

    const actions = document.createElement('div');
    actions.className = 'actions';

    if (existing) {
      const clearBtn = document.createElement('button');
      clearBtn.type = 'button';
      clearBtn.className = 'btn-danger';
      clearBtn.textContent = 'Clear saved';
      clearBtn.addEventListener('click', async () => {
        clearBtn.disabled = true;
        try {
          await storageDelete(STORAGE_KEY);
          existing = null;
          autoOtpAttempted = false;
          status.className = 'status ok';
          status.textContent = 'Stored Neptun TOTP secret cleared.';
          clearBtn.remove();
        } catch (err) {
          clearBtn.disabled = false;
          status.className = 'status error';
          status.textContent = `Could not clear secret: ${err?.message || err}`;
        }
      });
      actions.appendChild(clearBtn);
    }

    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'btn-secondary';
    cancelBtn.textContent = 'Cancel';
    cancelBtn.addEventListener('click', () => modal.close());

    const saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.className = 'btn-primary';
    saveBtn.textContent = 'Save';
    saveBtn.disabled = true;

    actions.appendChild(cancelBtn);
    actions.appendChild(saveBtn);
    modal.card.appendChild(actions);

    modal.onCleanup(() => {
      input.value = '';
    });

    let validConfig = null;
    let validateSeq = 0;
    let lastValidatedRaw = null;

    async function validateInput(force = false) {
      const raw = input.value;
      if (!force && raw === lastValidatedRaw) return;
      lastValidatedRaw = raw;

      const seq = ++validateSeq;
      validConfig = null;
      saveBtn.disabled = true;

      if (!raw.trim()) {
        preview.stop();
        status.className = existing ? 'status note' : 'status';
        status.textContent = existing
          ? 'A TOTP secret is currently saved. Saving replaces it.'
          : '';
        return;
      }

      let config;
      try {
        config = parseTotpInput(raw);
      } catch (err) {
        preview.stop();
        status.className = 'status error';
        status.textContent = err?.message || 'Invalid TOTP input.';
        return;
      }

      const ok = await preview.start(config, (err) => {
        if (seq !== validateSeq) return;
        validConfig = null;
        saveBtn.disabled = true;
        status.className = 'status error';
        status.textContent = `Could not generate TOTP code: ${err?.message || err}`;
      });
      if (!ok || seq !== validateSeq) return;

      validConfig = config;
      saveBtn.disabled = false;
      status.className = 'status';
      status.textContent = 'Compare the code above with your Authenticator app, then tap Save.';
    }

    input.addEventListener('input', () => {
      validateInput();
    });
    input.addEventListener('change', () => {
      validateInput();
    });
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !saveBtn.disabled) {
        e.preventDefault();
        saveBtn.click();
      }
    });

    saveBtn.addEventListener('click', async () => {
      if (!validConfig) {
        await validateInput(true);
        if (!validConfig) return;
      }

      saveBtn.disabled = true;
      cancelBtn.disabled = true;
      status.className = 'status';
      status.textContent = 'Saving...';

      try {
        await storageSet(STORAGE_KEY, validConfig);
        const verified = await loadTotpConfig();
        if (!verified || verified.secret !== validConfig.secret) {
          throw new Error('Storage write did not persist. Check if Private Browsing is blocking extension storage.');
        }

        autoOtpAttempted = false;
        otpUserTyped = false;
        status.className = 'status ok';
        status.textContent = 'Saved locally in Violentmonkey.';
        setTimeout(() => {
          modal.close();
          tryAutoFillOtp();
        }, 800);
      } catch (err) {
        saveBtn.disabled = false;
        cancelBtn.disabled = false;
        status.className = 'status error';
        status.textContent = `Could not save TOTP secret: ${err?.message || err}`;
      }
    });

    setTimeout(() => input.focus(), 0);
  }

  async function openTotpVerifyModal() {
    const config = await loadTotpConfig();
    const modal = createIsolatedModal('Current Neptun TOTP Code');

    const status = document.createElement('div');
    status.className = 'status';

    if (!config) {
      const desc = document.createElement('p');
      desc.textContent = 'No Neptun TOTP secret is saved yet.';
      modal.card.appendChild(desc);

      const actions = document.createElement('div');
      actions.className = 'actions';

      const closeBtn = document.createElement('button');
      closeBtn.type = 'button';
      closeBtn.className = 'btn-secondary';
      closeBtn.textContent = 'Close';
      closeBtn.addEventListener('click', () => modal.close());

      const setupBtn = document.createElement('button');
      setupBtn.type = 'button';
      setupBtn.className = 'btn-primary';
      setupBtn.textContent = 'Set secret';
      setupBtn.addEventListener('click', () => openTotpSetupModal());

      actions.appendChild(closeBtn);
      actions.appendChild(setupBtn);
      modal.card.appendChild(actions);
      return;
    }

    const desc = document.createElement('p');
    desc.textContent = 'Compare this live code with your Authenticator app.';
    modal.card.appendChild(desc);

    const preview = createLivePreviewBox(modal.card, modal.onCleanup);
    modal.card.appendChild(status);

    await preview.start(config, (err) => {
      status.className = 'status error';
      status.textContent = `Could not generate TOTP code: ${err?.message || err}`;
    });

    const actions = document.createElement('div');
    actions.className = 'actions';

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'btn-primary';
    closeBtn.textContent = 'Close';
    closeBtn.addEventListener('click', () => modal.close());

    actions.appendChild(closeBtn);
    modal.card.appendChild(actions);
  }

  async function openTotpClearModal() {
    const existing = await loadTotpConfig();
    const modal = createIsolatedModal('Clear Neptun TOTP Secret');

    const desc = document.createElement('p');
    desc.textContent = existing
      ? 'Remove the saved Neptun TOTP secret from Violentmonkey local storage?'
      : 'No Neptun TOTP secret is currently saved.';
    modal.card.appendChild(desc);

    const status = document.createElement('div');
    status.className = 'status';
    modal.card.appendChild(status);

    const actions = document.createElement('div');
    actions.className = 'actions';

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = existing ? 'btn-secondary' : 'btn-primary';
    closeBtn.textContent = existing ? 'Cancel' : 'Close';
    closeBtn.addEventListener('click', () => modal.close());
    actions.appendChild(closeBtn);

    if (existing) {
      const clearBtn = document.createElement('button');
      clearBtn.type = 'button';
      clearBtn.className = 'btn-danger';
      clearBtn.style.marginRight = '0';
      clearBtn.textContent = 'Clear';
      clearBtn.addEventListener('click', async () => {
        clearBtn.disabled = true;
        closeBtn.disabled = true;
        try {
          await storageDelete(STORAGE_KEY);
          autoOtpAttempted = false;
          status.className = 'status ok';
          status.textContent = 'Stored Neptun TOTP secret cleared.';
          setTimeout(() => modal.close(), 700);
        } catch (err) {
          clearBtn.disabled = false;
          closeBtn.disabled = false;
          status.className = 'status error';
          status.textContent = `Could not clear secret: ${err?.message || err}`;
        }
      });
      actions.appendChild(clearBtn);
    }

    modal.card.appendChild(actions);
  }

  function registerMenuCommands() {
    GM_registerMenuCommand('Set Neptun TOTP secret', () => {
      openTotpSetupModal();
    });

    GM_registerMenuCommand('Verify current Neptun TOTP code', () => {
      openTotpVerifyModal();
    });

    GM_registerMenuCommand('Clear Neptun TOTP secret', () => {
      openTotpClearModal();
    });
  }

  function unlockUsernameField() {
    const userInput = document.querySelector(USER_SELECTOR);
    if (userInput && (userInput.readOnly || userInput.hasAttribute('readonly'))) {
      userInput.removeAttribute('readonly');
      userInput.readOnly = false;
    }
    return userInput;
  }

  function getLoginSubmitButton(userInput) {
    const form = userInput?.closest('form');
    return form?.querySelector('#login-button') || document.querySelector('#login-button');
  }

  function setAngularInputValue(input, value) {
    input.focus();
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
    if (setter) {
      setter.call(input, value);
    } else {
      input.value = value;
    }

    try {
      input.dispatchEvent(new InputEvent('input', {
        bubbles: true,
        cancelable: true,
        inputType: 'insertText',
        data: value,
      }));
    } catch {
      input.dispatchEvent(new Event('input', { bubbles: true }));
    }
    input.dispatchEvent(new Event('change', { bubbles: true }));
  }

  function tryAutoSubmitLogin() {
    if (loginSubmitted || userTyped) return;

    const userInput = document.querySelector(USER_SELECTOR);
    const passInput = document.querySelector(PASS_SELECTOR);
    const submitBtn = getLoginSubmitButton(userInput);

    if (!userInput || !passInput || !submitBtn) return;
    if (!userInput.value.trim() || !passInput.value) return;
    if (submitBtn.disabled) return;

    clearTimeout(loginTimer);
    loginTimer = setTimeout(() => {
      if (loginSubmitted || userTyped) return;
      if (!userInput.value.trim() || !passInput.value || submitBtn.disabled) return;

      if (userInput.classList.contains('ng-invalid')) {
        userInput.dispatchEvent(new Event('input', { bubbles: true }));
      }
      if (passInput.classList.contains('ng-invalid')) {
        passInput.dispatchEvent(new Event('input', { bubbles: true }));
      }

      loginSubmitted = true;
      submitBtn.click();
    }, 200);
  }

  async function tryAutoFillOtp() {
    if (autoOtpAttempted || autoOtpInFlight || otpUserTyped) return;

    const dialog = document.querySelector(OTP_DIALOG_SELECTOR);
    const otpInput = dialog?.querySelector(OTP_INPUT_SELECTOR);
    if (!otpInput || otpInput.value.trim()) return;

    autoOtpInFlight = true;
    try {
      const config = await loadTotpConfig();
      if (!config) return;

      // Allow Angular Material dialog and ngx-mask to finish binding
      await sleep(DIALOG_SETTLE_MS);

      if (autoOtpAttempted || otpUserTyped || !otpInput.isConnected || otpInput.value.trim()) {
        return;
      }

      // Avoid submitting a code right before the TOTP window rotates
      const periodMs = config.period * 1000;
      const remainingMs = periodMs - (Date.now() % periodMs);
      if (remainingMs < MIN_VALIDITY_MS) {
        await sleep(remainingMs + 250);
      }

      if (autoOtpAttempted || otpUserTyped || !otpInput.isConnected || otpInput.value.trim()) {
        return;
      }

      const code = await generateTotp(config);

      if (autoOtpAttempted || otpUserTyped || !otpInput.isConnected || otpInput.value.trim()) {
        return;
      }

      autoOtpAttempted = true;
      setAngularInputValue(otpInput, code);
      tryAutoSubmitOtp();
    } catch {
      // Fail closed without logging secret material; user can still enter the code manually
    } finally {
      autoOtpInFlight = false;
    }
  }

  function tryAutoSubmitOtp() {
    const dialog = document.querySelector(OTP_DIALOG_SELECTOR);
    const otpInput = dialog?.querySelector(OTP_INPUT_SELECTOR);
    const otpSubmit = dialog?.querySelector('#login-button');
    if (!otpInput || !otpSubmit) return;

    const code = otpInput.value.replace(/\s+/g, '');
    if (!/^\d{6}$/.test(code) || code === lastSubmittedOtp) return;

    clearTimeout(otpTimer);
    otpTimer = setTimeout(() => {
      const latestCode = otpInput.value.replace(/\s+/g, '');
      if (!/^\d{6}$/.test(latestCode) || latestCode === lastSubmittedOtp) return;

      // Ensure Angular updates control validity if an extension set .value directly
      if (otpSubmit.disabled) {
        otpInput.dispatchEvent(new Event('input', { bubbles: true }));
        otpInput.dispatchEvent(new Event('change', { bubbles: true }));
      }

      setTimeout(() => {
        if (!otpSubmit.disabled && otpInput.value.replace(/\s+/g, '') === latestCode) {
          lastSubmittedOtp = latestCode;
          otpSubmit.click();
        }
      }, 80);
    }, 150);
  }

  function attachListeners() {
    const userInput = unlockUsernameField();
    if (!isLoginRoute()) return;

    const passInput = document.querySelector(PASS_SELECTOR);

    for (const el of [userInput, passInput]) {
      if (!el || el.dataset.vmNeptunBound) continue;
      el.dataset.vmNeptunBound = '1';
      el.addEventListener('keydown', () => { userTyped = true; }, { passive: true });
      el.addEventListener('input', tryAutoSubmitLogin, { passive: true });
      el.addEventListener('change', tryAutoSubmitLogin, { passive: true });
    }

    const otpInput = document.querySelector(OTP_INPUT_SELECTOR);
    if (otpInput && !otpInput.dataset.vmNeptunOtpBound) {
      otpInput.dataset.vmNeptunOtpBound = '1';
      otpInput.addEventListener('keydown', () => { otpUserTyped = true; }, { passive: true });
      otpInput.addEventListener('input', tryAutoSubmitOtp, { passive: true });
      otpInput.addEventListener('change', tryAutoSubmitOtp, { passive: true });
      setTimeout(() => otpInput.focus(), 50);
    }

    tryAutoSubmitLogin();
    tryAutoFillOtp();
    tryAutoSubmitOtp();
  }

  function syncRouteAndAttach() {
    if (isLoginRoute()) {
      if (!wasOnLoginRoute) {
        wasOnLoginRoute = true;
        resetLoginState();
        startLoginPoll();
      }
      attachListeners();
      return;
    }

    if (wasOnLoginRoute) {
      wasOnLoginRoute = false;
      resetLoginState();
    }

    // Angular's deferred URL update may render the login form right before updating pathname to /hallgato/login
    if (document.getElementById('password-form-password')) {
      unlockUsernameField();
    }
  }

  registerMenuCommands();

  const observer = new MutationObserver(() => {
    syncRouteAndAttach();
  });

  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ['readonly', 'disabled'],
  });

  syncRouteAndAttach();
  document.addEventListener('DOMContentLoaded', syncRouteAndAttach, { once: true });
  window.addEventListener('load', syncRouteAndAttach, { once: true });
  window.addEventListener('popstate', syncRouteAndAttach);
})();

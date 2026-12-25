// ==UserScript==
// @name         Neptun Uni-Pannon Auto-Fill & Auto-Login
// @namespace    https://neptun-ws01.uni-pannon.hu/
// @version      2.1.1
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

  function parseTotpInput(raw) {
    const trimmed = String(raw || '').trim();
    if (!trimmed) {
      throw new Error('No TOTP secret provided.');
    }

    let secret = trimmed;
    let algorithm = 'SHA1';
    let digits = 6;
    let period = 30;

    if (trimmed.toLowerCase().startsWith('otpauth://')) {
      let url;
      try {
        url = new URL(trimmed);
      } catch {
        throw new Error('Invalid otpauth:// URI.');
      }

      const type = (url.hostname || url.host || '').toLowerCase();
      if (type !== 'totp') {
        throw new Error(`Unsupported OTP type "${type}" (expected totp).`);
      }

      secret = url.searchParams.get('secret') || '';
      const rawAlg = (url.searchParams.get('algorithm') || 'SHA1')
        .toUpperCase()
        .replace(/[^A-Z0-9]/g, '');
      if (!HASH_MAP[rawAlg]) {
        throw new Error(`Unsupported TOTP algorithm "${rawAlg}" (expected SHA1, SHA256, or SHA512).`);
      }
      algorithm = rawAlg;

      const rawDigits = url.searchParams.get('digits');
      if (rawDigits !== null) {
        digits = Number.parseInt(rawDigits, 10);
        if (digits !== 6) {
          throw new Error('Neptun requires 6-digit TOTP codes.');
        }
      }

      const rawPeriod = url.searchParams.get('period');
      if (rawPeriod !== null) {
        period = Number.parseInt(rawPeriod, 10);
        if (!Number.isInteger(period) || period <= 0 || period > 300) {
          throw new Error('Unsupported TOTP period (expected 1-300 seconds).');
        }
      }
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

  function loadTotpConfig() {
    const stored = GM_getValue(STORAGE_KEY, null);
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

  function registerMenuCommands() {
    GM_registerMenuCommand('Set Neptun TOTP secret', async () => {
      const existing = loadTotpConfig();
      const input = window.prompt(
        'Enter your Neptun TOTP Base32 secret or full otpauth://totp/... URI.\n'
        + 'Stored locally in Violentmonkey only (never uploaded or committed).\n'
        + (existing ? '\nA TOTP secret is currently saved; confirming replaces it.' : ''),
      );
      if (input === null) return;

      try {
        const config = parseTotpInput(input);
        const now = Date.now();
        const testCode = await generateTotp(config, now);
        const remainingSec = Math.ceil((config.period * 1000 - (now % (config.period * 1000))) / 1000);
        const confirmed = window.confirm(
          `Generated TOTP code: ${testCode} (valid ~${remainingSec}s)\n`
          + `Parameters: ${config.algorithm}, ${config.digits} digits, ${config.period}s\n\n`
          + 'Compare this with your Authenticator app.\n'
          + 'Click OK to save this secret locally in Violentmonkey, or Cancel to discard.',
        );
        if (!confirmed) return;

        GM_setValue(STORAGE_KEY, config);
        autoOtpAttempted = false;
        otpUserTyped = false;
        tryAutoFillOtp();
      } catch (err) {
        window.alert(`Could not save TOTP secret: ${err.message}`);
      }
    });

    GM_registerMenuCommand('Verify current Neptun TOTP code', async () => {
      const config = loadTotpConfig();
      if (!config) {
        window.alert('No Neptun TOTP secret is saved yet. Use "Set Neptun TOTP secret" first.');
        return;
      }

      try {
        const now = Date.now();
        const code = await generateTotp(config, now);
        const remainingSec = Math.ceil((config.period * 1000 - (now % (config.period * 1000))) / 1000);
        window.alert(`Current Neptun TOTP code: ${code} (valid ~${remainingSec}s)`);
      } catch (err) {
        window.alert(`Could not generate TOTP code: ${err.message}`);
      }
    });

    GM_registerMenuCommand('Clear Neptun TOTP secret', () => {
      GM_deleteValue(STORAGE_KEY);
      autoOtpAttempted = false;
      window.alert('Stored Neptun TOTP secret cleared.');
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

    const config = loadTotpConfig();
    if (!config) return;

    autoOtpInFlight = true;
    try {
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

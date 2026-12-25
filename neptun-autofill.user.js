// ==UserScript==
// @name         Neptun Uni-Pannon Auto-Fill & Auto-Login
// @namespace    https://neptun-ws01.uni-pannon.hu/
// @version      1.1.0
// @description  Removes readonly="true" on Neptun's username field so Firefox Password Manager autofills on page load, submits login, focuses the 2FA code input, and auto-submits once a 6-digit TOTP code is entered.
// @match        https://neptun-ws01.uni-pannon.hu/hallgato/login*
// @run-at       document-start
// @grant        none
// ==/UserScript==

(() => {
  'use strict';

  const USER_SELECTOR = '#userName';
  const PASS_SELECTOR = '#password-form-password';
  const OTP_DIALOG_SELECTOR = 'neptun-two-factor-dialog-content';
  const OTP_INPUT_SELECTOR = '#two-factor-qr-code-input-form-input';

  let loginSubmitted = false;
  let userTyped = false;
  let loginTimer = null;
  let otpTimer = null;
  let lastSubmittedOtp = null;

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
      otpInput.addEventListener('input', tryAutoSubmitOtp, { passive: true });
      otpInput.addEventListener('change', tryAutoSubmitOtp, { passive: true });
      setTimeout(() => otpInput.focus(), 50);
    }

    tryAutoSubmitLogin();
    tryAutoSubmitOtp();
  }

  const observer = new MutationObserver(() => {
    attachListeners();
  });

  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ['readonly', 'disabled'],
  });

  // Fallback poll in case autofill populates values without firing input events immediately
  const startTime = Date.now();
  const poll = setInterval(() => {
    attachListeners();
    if (lastSubmittedOtp || Date.now() - startTime > 30000) {
      clearInterval(poll);
    }
  }, 250);

  document.addEventListener('DOMContentLoaded', attachListeners, { once: true });
  window.addEventListener('load', attachListeners, { once: true });
})();

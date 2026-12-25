# Neptun Uni-Pannon Auto-Fill & Auto-Login

A Violentmonkey userscript for `https://neptun-ws01.uni-pannon.hu/hallgato/login` that fixes Firefox Password Manager autofill and streamlines login + 2FA submission, alongside research notes on open-source Firefox auto-login extensions.

## Files

- [`neptun-autofill.user.js`](./neptun-autofill.user.js) — Violentmonkey userscript (v1.1.0) that:
  - Removes `readonly="true"` from `#userName` as soon as Angular renders it so Firefox's built-in Password Manager can autofill on page load.
  - Auto-submits the login form once both username and password are populated (unless you start typing manually).
  - Focuses the 2FA code input (`#two-factor-qr-code-input-form-input`) when the modal opens and auto-submits as soon as a 6-digit TOTP code is entered.
- [`firefox-open-source-login-autofill-extensions.md`](./firefox-open-source-login-autofill-extensions.md) — Research comparison of open-source Firefox extensions for automatic login form filling.

## Installation

1. Install [Violentmonkey](https://addons.mozilla.org/firefox/addon/violentmonkey/) in Firefox.
2. Open the raw script URL to install it in Violentmonkey:
   `https://raw.githubusercontent.com/Pergo911/neptun-autofill/main/neptun-autofill.user.js`
3. Make sure your Neptun credentials are saved in Firefox's built-in Password Manager with autofill enabled.

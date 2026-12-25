# Neptun Uni-Pannon Auto-Fill & Auto-Login

Violentmonkey userscript for `https://neptun-ws01.uni-pannon.hu/hallgato/login` that fixes Firefox Password Manager autofill and automates login + optional 2FA TOTP.

## Files

- [`neptun-autofill.user.js`](./neptun-autofill.user.js) — Unblocks username autofill, auto-submits autofilled credentials, focuses the 2FA prompt, and optionally generates & submits TOTP codes locally via WebCrypto.
- [`firefox-open-source-login-autofill-extensions.md`](./firefox-open-source-login-autofill-extensions.md) — Research notes on open-source Firefox autofill/TOTP extensions.

## Setup

1. Install [Violentmonkey](https://addons.mozilla.org/firefox/addon/violentmonkey/) in Firefox.
2. Install the script: `https://raw.githubusercontent.com/Pergo911/neptun-autofill/main/neptun-autofill.user.js`
3. Save your Neptun credentials in Firefox Password Manager (with default autofill enabled).
4. *(Optional)* For automatic 2FA, open the login page, click the Violentmonkey icon → **Set Neptun TOTP secret**, paste your Base32 secret or `otpauth://totp/...` URI, and confirm the previewed code. Use **Verify** or **Clear** in the same menu anytime.

## Security Note

The script runs in Violentmonkey's content-script sandbox (`@inject-into content`) so page scripts cannot access your TOTP secret, and no secret is stored in this repo. However, Violentmonkey saves `GM_setValue` data unencrypted in your local Firefox profile alongside saved passwords, collapsing 2FA into 1FA on that machine. Leave the secret unset (or use an encrypted vault like KeePassXC) if you prefer to keep 2FA separate.

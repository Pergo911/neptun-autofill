# Neptun Uni-Pannon Auto-Fill & Auto-Login

A Violentmonkey userscript for `https://neptun-ws01.uni-pannon.hu/hallgato/login` that fixes Firefox Password Manager autofill and automates the full login + 2FA TOTP flow, alongside open-source Firefox autofill research notes.

## Files

- [`neptun-autofill.user.js`](./neptun-autofill.user.js) — Violentmonkey userscript (`v2.1.0`, `@inject-into content`) that:
  - Matches `/hallgato*` (including `/hallgato` SPA redirects and session-expiry redirects back to `/hallgato/login`), gating login automation strictly to `/hallgato/login`.
  - Removes `readonly="true"` from `#userName` at `document-start` so Firefox's built-in Password Manager can autofill on page load or SPA navigation.
  - Auto-submits the login form once both username and password are populated (guarded against manual typing via `keydown`).
  - Focuses the 2FA code input (`#two-factor-qr-code-input-form-input`) when the Angular Material dialog (`neptun-two-factor-dialog-content`) opens.
  - Optionally generates a 6-digit RFC 6238 TOTP code locally using the browser's built-in WebCrypto API (`crypto.subtle`) from a secret you store privately in Violentmonkey (`GM_setValue`), waits past the last 3 seconds of an expiring 30-second window, populates the Angular `mask="000000"` field, and submits once (never retries in a loop on rejected codes).
  - Still works manually or with the Authenticator extension if no TOTP secret is saved.
- [`firefox-open-source-login-autofill-extensions.md`](./firefox-open-source-login-autofill-extensions.md) — Primary-source research comparing open-source Firefox extensions for automatic login and TOTP autofill.

## Installation & Setup

1. Install [Violentmonkey](https://addons.mozilla.org/firefox/addon/violentmonkey/) in Firefox.
2. Open the raw script URL to install (or update) it in Violentmonkey:
   `https://raw.githubusercontent.com/Pergo911/neptun-autofill/main/neptun-autofill.user.js`
3. Make sure your Neptun credentials are saved in Firefox's built-in Password Manager with autofill enabled (`signon.autofillForms` and `signon.autofillForms.autocompleteOff` at their default `true` in `about:config`).
4. **(Optional) Configure automatic TOTP autofill:**
   - Open `https://neptun-ws01.uni-pannon.hu/hallgato/login`.
   - Click the **Violentmonkey** toolbar icon → **Set Neptun TOTP secret**.
   - Paste either your Base32 TOTP secret (spaces/hyphens ignored) or a full `otpauth://totp/...` URI (for example, exported from your Authenticator app).
   - Compare the previewed 6-digit code against your Authenticator app and click **OK** to save it locally in Violentmonkey storage.
   - You can check or remove the stored secret at any time via **Verify current Neptun TOTP code** or **Clear Neptun TOTP secret** in the Violentmonkey menu.

## Security Trade-Off

Running with `@inject-into content` isolates the TOTP seed and `crypto.subtle` calls inside Firefox's extension content-script sandbox (so Neptun page scripts cannot read your seed from memory or storage), and the secret is never written into the script source or this repository.

However, Violentmonkey stores `GM_setValue` data **unencrypted in your local Firefox profile**—the same browser profile that stores your saved password. Anyone with access to your unlocked OS session or Firefox profile directory can log into Neptun without a second device, effectively collapsing 2FA into 1FA on that machine. If you want an encrypted external vault instead, use **KeePassXC + KeePassXC-Browser** (`autoFillSingleTotp`) or leave the TOTP secret unset and trigger **Authenticator** with a single hotkey.

# Open-Source Firefox Extensions for Automatic Login Form Filling

Research into open-source Firefox extensions that automatically fill (and optionally auto-submit) login forms on sites that repeatedly log users out.

## Summary Comparison

| Solution | License | Source Repository | Auto-Fill on Page Load | Auto-Submit | Storage / Backend |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **KeePassXC-Browser** | GPL-3.0 | [keepassxreboot/keepassxc-browser](https://github.com/keepassxreboot/keepassxc-browser) | Yes (single-credential entries) | Yes (global toggle + Site Preferences exceptions) | Local KeePassXC database (`.kdbx`) |
| **Kee** *(formerly KeeFox)* | GPL-2.0-only | [kee-org/browser-addon](https://github.com/kee-org/browser-addon) | Yes (global + per-entry) | Yes (global + per-entry override in KeePass) | Local KeePass (via KeePassRPC) or Kee Vault |
| **Bitwarden** | GPL-3.0 source *(AMO build under Bitwarden License)* | [bitwarden/clients](https://github.com/bitwarden/clients) | Yes (global default + per-item override) | No (intentionally omitted for security) | Bitwarden Cloud or self-hosted (e.g., Vaultwarden) |
| **Firefox Built-in Password Manager** | MPL-2.0 | Built into Firefox (`about:logins`) | Yes (default on via `signon.autofillForms`) | No | Local Firefox profile / Firefox Sync |
| **Browserpass** | ISC | [browserpass/browserpass-extension](https://github.com/browserpass/browserpass-extension) | No (hotkey/click: `Ctrl+Shift+F` / `Ctrl+Shift+L`) | Yes (on manual entry selection via `Enter`) | Unix `pass` / `gopass` (GPG-encrypted) |
| **Proton Pass** | GPL-3.0 | [ProtonMail/WebClients](https://github.com/ProtonMail/WebClients) (`applications/pass-extension`) | No (inline autosuggest / click-to-fill) | No | Proton Pass cloud |
| **Passbolt** | AGPL-3.0 | [passbolt/passbolt_browser_extension](https://github.com/passbolt/passbolt_browser_extension) | No (inline menu fill) | No (tracked as feature request) | Self-hosted / Cloud Passbolt |
| **AutoAuth** | GPL-3.0 | [cssnr/auto-auth](https://github.com/cssnr/auto-auth) | N/A — HTTP Basic/Digest auth dialogs only | Yes (for HTTP auth popups, not HTML forms) | Browser extension storage |
| **Violentmonkey** *(userscripts)* | MIT | [violentmonkey/violentmonkey](https://github.com/violentmonkey/violentmonkey) | Custom per-site JS | Custom per-site JS | Userscript code / `GM_setValue` *(not a password vault)* |
| **AutoFill Forms (WebExtension)** | MPL-2.0 | [sarahavilov/autofillforms-e10s](https://github.com/sarahavilov/autofillforms-e10s) | No (one-click profile fill) | No | Unencrypted form profiles *(not for sensitive passwords)* |

---

## Detailed Findings

### 1. Password Managers with Full Auto-Fill on Page Load & Auto-Submit

#### KeePassXC-Browser
- **Repository:** [github.com/keepassxreboot/keepassxc-browser](https://github.com/keepassxreboot/keepassxc-browser)
- **Firefox Add-on:** [addons.mozilla.org/firefox/addon/keepassxc-browser](https://addons.mozilla.org/firefox/addon/keepassxc-browser/)
- **License:** GNU General Public License v3.0 (GPL-3.0).
- **Capabilities:** Connects Firefox to the local, open-source KeePassXC desktop application. Under **Settings → General → Filling Credentials**, it exposes:
  - **Automatically fill-in single credentials entry** — automatically populates username and password fields when a single matching entry exists for the site.
  - **Auto-submit login forms** — automatically triggers form submission right after credentials are filled.
- **Per-site controls:** Uses **Site Preferences** (supporting wildcards) to exclude or override behavior on domains where auto-submit loops or interferes with CAPTCHAs/2FA.
- **Caveat:** KeePassXC explicitly displays a warning next to auto-fill (*"Warning! Using auto-fill is not safe. Use at your own risk."*) and requires the local KeePassXC database to be open and unlocked.

#### Kee (formerly KeeFox)
- **Repository:** [github.com/kee-org/browser-addon](https://github.com/kee-org/browser-addon)
- **Firefox Add-on:** [addons.mozilla.org/firefox/addon/keefox](https://addons.mozilla.org/firefox/addon/keefox/)
- **License:** GNU General Public License v2.0 only (GPL-2.0-only).
- **Capabilities:** Bridges Firefox to KeePass 2 (via the KeePassRPC plugin) or Kee Vault. Supports both automatic form filling on page load and automatic form submission, handling complex cases like multi-step logins and custom form elements.
- **Per-site controls:** Supports granular **per-entry Auto-Fill and Auto-Submit overrides** inside each KeePass entry's **Kee → General** tab. This allows keeping auto-login off globally while turning it on strictly for specific low-risk sites that constantly log you out.

---

### 2. Password Managers with Auto-Fill on Page Load (No Auto-Submit)

#### Bitwarden
- **Repository:** [github.com/bitwarden/clients](https://github.com/bitwarden/clients)
- **Firefox Add-on:** [addons.mozilla.org/firefox/addon/bitwarden-password-manager](https://addons.mozilla.org/firefox/addon/bitwarden-password-manager/)
- **License:** Source code in `bitwarden/clients` is GPL-3.0 (with some components under the Bitwarden License). Note that Bitwarden dual-licenses official store builds—including the AMO build—under the **Bitwarden License Agreement**; strict GPL-3.0 requires building from source.
- **Capabilities:** Under **Settings → Autofill**, Bitwarden provides **Autofill on page load** with a global default (*On by default* or *Off by default*) plus **per-item overrides** in each login's Edit screen ([Bitwarden Autofill Docs](https://bitwarden.com/help/auto-fill-browser/)).
- **Auto-submit:** Intentionally **not supported**. Bitwarden requires a manual click or `Enter` press so the user can visually verify the domain and avoid credential theft via hidden or spoofed forms.

#### Firefox Built-in Password Manager
- **License:** Mozilla Public License 2.0 (MPL-2.0) — built into Firefox, no add-on required.
- **Capabilities:** Automatically fills saved usernames and passwords on page load by default (`about:config` preference `signon.autofillForms = true`, also controlled via **Settings → Privacy & Security → Passwords → Autofill logins and passwords**).
- **Relevant `about:config` flag:** `signon.autofillForms.autocompleteOff` defaults to `true`, which tells Firefox to autofill even when a site sets `autocomplete="off"` on its login form (setting it to `false` *disables* autofill on `autocomplete="off"` fields).
- **Auto-submit:** Not supported.

---

### 3. Open-Source Password Managers Requiring User Action (No Silent Page-Load Fill)

- **Browserpass** ([browserpass/browserpass-extension](https://github.com/browserpass/browserpass-extension), **ISC**): Designed for Unix `pass`/`gopass`. Avoids silent page-load injection, but `Ctrl+Shift+F` fills the best match immediately and `Ctrl+Shift+L` followed by `Enter` fills and submits the form.
- **Proton Pass** ([ProtonMail/WebClients](https://github.com/ProtonMail/WebClients), **GPL-3.0**): Uses inline autosuggest / click-to-fill rather than automatic page-load filling for security.
- **Passbolt** ([passbolt/passbolt_browser_extension](https://github.com/passbolt/passbolt_browser_extension), **AGPL-3.0**): Uses an inline form menu; automatic submission is not a default feature.

---

### 4. Specialized & Custom Automation Alternatives

- **AutoAuth** ([cssnr/auto-auth](https://github.com/cssnr/auto-auth), **GPL-3.0**; [AMO](https://addons.mozilla.org/firefox/addon/auto-auth/)): Automatically logs into **HTTP Basic / Digest Authentication** browser dialogs (e.g., router admin panels, internal tools). It does **not** fill standard HTML `<form>` login pages.
- **Violentmonkey** ([violentmonkey/violentmonkey](https://github.com/violentmonkey/violentmonkey), **MIT**; [AMO](https://addons.mozilla.org/firefox/addon/violentmonkey/)): An open-source userscript manager. While storing credentials directly in userscripts is insecure (plaintext), a cleaner pattern is letting **Bitwarden** or **Firefox** safely auto-fill the credentials on page load and writing a tiny site-scoped Violentmonkey script that only waits for both fields to be populated and clicks the submit button—keeping passwords exclusively inside your encrypted vault.
- **AutoFill Forms (WebExtension)** ([sarahavilov/autofillforms-e10s](https://github.com/sarahavilov/autofillforms-e10s), **MPL-2.0**): General one-click profile form filler, not designed as an encrypted credential manager.
- **Note on Lightning Autofill:** Frequently mentioned for rule-based auto-filling on Firefox, and has a GitHub repository (`tohodo/autofill`), but its official extension releases are **proprietary ("All Rights Reserved")**, not open source.

---

## Security Trade-Offs to Keep in Mind

Most modern password managers disable auto-fill on page load by default—and refuse to implement auto-submit—for two main reasons:
1. **Hidden/compromised form harvesting:** If a page or third-party script on a matching origin/subdomain renders an invisible login form, page-load autofill can leak credentials without any click.
2. **Broken login flows:** Auto-submit frequently causes infinite redirect loops or failed attempts on sites with CAPTCHAs, SSO redirects, or multi-step MFA prompts.

**Practical recommendation:** If you enable auto-fill on page load (or auto-submit), enable it **only per-site** for specific low-risk sites that annoyingly expire sessions (using **Bitwarden's** per-item override or **Kee's** per-entry override) rather than globally across banking or primary email accounts.

---

## Automatic (Zero-Click) TOTP Autofill Findings

Primary-source verification of open-source Firefox options for automating the 2FA / TOTP step without manual clicks:

| Solution | License | Zero-Click TOTP Autofill | Primary-Source Notes |
| :--- | :--- | :--- | :--- |
| **KeePassXC-Browser** | GPL-3.0-only | **Yes** | `content/totp-field.js` implements `TOTPFieldIcon.prototype.autoFillSingleTotp` (enabled via the `autoFillSingleTotp` setting), matching single-credential entries on fields detected via `acceptedOTPFields` (including `two-factor` and `code`) and `MutationObserver`. Requires installing and running the KeePassXC desktop app with an unlocked `.kdbx` vault. |
| **Authenticator** (`authenticator@mymindstorm`) | MIT | **No** (1-hotkey / click) | `manifests/manifest-firefox.json` requests only `activeTab` (no persistent host permissions or static content scripts). Its `pastecode` handler fills matched OTP fields only after a user-triggered toolbar click or `commands.autofill` keyboard shortcut. |
| **Bitwarden** / **Proton Pass** | GPL-3.0 | **No** | Intentionally disables zero-click TOTP injection on page load to protect against hidden/phishing fields; requires a shortcut or inline click (`Ctrl+Shift+L` with auto-copy TOTP in Bitwarden, or inline "Copy & fill" in Proton Pass). |
| **Kee** | GPL-2.0-only | **Manual config** | Requires KeePass 2 + KeePassRPC + per-entry `{TIMEOTP}` custom field mapping and text-field ID include-list entries ([`kee-org/browser-addon#335`](https://github.com/kee-org/browser-addon/issues/335)). |
| **Violentmonkey + WebCrypto TOTP** | MIT | **Yes** (site-scoped) | Uses `@inject-into content` (isolated Firefox content-script sandbox) + `GM_getValue`/`GM_setValue` + native `crypto.subtle` HMAC-SHA1/256/512 (RFC 6238). Zero extra apps or extensions, but stores the TOTP seed unencrypted in Violentmonkey's local profile storage (collapsing 2FA to 1FA on that machine). |

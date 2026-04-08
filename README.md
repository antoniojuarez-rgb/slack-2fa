# Slack TOTP (Local)

Chrome extension (**Manifest V3**) that generates **RFC 6238** time-based one-time passwords (TOTP) for **a single Slack workspace**. Everything runs **on your computer**: no accounts, servers, sync, or analytics.

---

## What it does

- Shows a **6-digit code** every **30 seconds**, matching what authenticator apps use for Slack 2FA.
- Stores your Slack TOTP secret **encrypted** under an **extension password** you choose (the password you enter when opening the popup).
- Lets you import the secret **once** by either:
  - uploading a **screenshot** that includes Slack’s QR (decoded locally with [jsQR](https://github.com/cozmo/jsQR)), **or**
  - pasting the **text secret** or `otpauth://` link from Slack’s **“Can’t scan this barcode?”** flow (wording may vary).
- **Copy to clipboard** from the popup (requires the `clipboardWrite` permission).
- **Locks** after **5 minutes** of no interaction with the extension (checked when the service worker handles messages), and when you tap **Lock** or Chrome restarts the worker.

---

## What it does *not* do

- No **multi-account** or multi-workspace switching.
- No **network** requests for crypto or codes.
- No **tab capture** or broad site access — only `storage` and `clipboardWrite` are requested.

---

## Install (Chrome, unpacked)

1. Clone or download this repository.
2. Open Chrome → **`chrome://extensions`**.
3. Turn **Developer mode** on (top right).
4. Click **Load unpacked**.
5. Select the folder that contains **`manifest.json`** (repository root).
6. Pin **Slack TOTP** from the extensions menu if you want one-click access.

Updates after you pull or change files: on `chrome://extensions`, click **Reload** on the extension card.

---

## First-time setup

1. Open the extension popup.
2. **Step 1 — Extension password**  
   Choose a password you will use **each time** you open the extension. It encrypts your Slack secret in `chrome.storage.local` on this device only.
3. Tap **Continue**.
4. **Step 2 — Slack secret (pick one)**  
   In Slack’s 2FA setup screen, use **either**:
   - **Option A:** Capture a screenshot that clearly shows the QR, then **Choose image…** (PNG / JPEG / WebP, max **2 MB**), **or**
   - **Option B:** Open **Can’t scan this barcode?** (or similar), copy the secret or setup link, paste it, then **Save secret**.
5. You do **not** need both methods — only one.

After setup, unlock with the same extension password whenever you need a code. Use **Lock** when you are done.

**Remove all local data:** use **Clear all data** in the footer and confirm (this wipes vault, salt, and logs on this device).

---

## Security & privacy

### Network and data flow

- The extension does **not** send your password, TOTP secret, or codes over the network.
- QR images are read **only in the popup** for decoding; they are **not** written to disk by the extension for later use.

### Where secrets live

| Location | What |
|----------|------|
| **`chrome.storage.local`** | PBKDF2 salt; AES-GCM–encrypted Slack seed + IV; vault integrity digest; unlock rate-limit fields; small audit log (whitelisted events only). |
| **`chrome.storage.session`** | Last activity timestamp (idle auto-lock). |
| **Service worker memory (while unlocked)** | Derived AES key (`CryptoKey`); cleared on lock, idle timeout, or worker restart. |

The popup does **not** keep the long-term TOTP secret or the AES key after operations complete; it may briefly hold your extension password in an input when you unlock or set up.

### Cryptography (summary)

- **PBKDF2** (SHA-256), **150,000** iterations, random **16-byte** salt per vault.
- **AES-GCM 256**, random **12-byte** IV per encrypt (no IV reuse with the same key).
- **TOTP:** HMAC-SHA1, **30 s** step, **6** digits (standard for Slack-style authenticators).
- Plaintext seed bytes are **zero-filled** after use where the code does so (best-effort in JavaScript).
- A **SHA-256 digest** of ciphertext + IV helps detect **accidental** corruption; it is **not** a replacement for a keyed MAC against a full storage attacker.

### Unlock hardening

- Repeated failed unlocks trigger a short **lockout** (e.g. **30 seconds** after **5** failures), to slow guessing.
- **`SET_SECRET`** is blocked while lockout is active.

### Content security

- Extension pages use a strict **CSP**: scripts only from `'self'`, no `object-src`.

### Slack-specific validation

- **Uploaded QR images** are checked with **stricter** Slack `otpauth` rules (`src/qr/qr.js`).
- **Pasted** secrets go through **slightly looser** parsing (`src/utils/encoding.js`) but still require a plausible Slack TOTP URI or Base32 secret.

### Honest limitations (threat model)

**This extension is useful for:** keeping your Slack TOTP seed **encrypted at rest** on your machine, requiring your extension password to unlock, and reducing casual guessing via lockout.

**It does not protect against:** malware or a fully compromised browser profile, other malicious extensions, physical keyloggers, or an attacker who can **rewrite all stored vault fields coherently** (the digest does not stop a coordinated replace of ciphertext + IV + digest).

Use a **strong, unique** extension password and keep your OS and browser updated.

---

## Permissions

| Permission | Why |
|------------|-----|
| **`storage`** | Encrypted vault, audit log, lockout state, and session activity for idle lock. |
| **`clipboardWrite`** | Copy the current TOTP from the popup. |

---

## For developers

Architecture, messaging API, and file map: see **[CONTEXT.md](./CONTEXT.md)**.

---

## Repository

Upstream: [github.com/antoniojuarez-rgb/slack-2fa](https://github.com/antoniojuarez-rgb/slack-2fa)

# Slack TOTP Extension — Project Context

This document is the **handoff and orientation** for engineers and AI assistants working on the Chrome extension in this folder. It describes purpose, architecture, security boundaries, data flows, and where to change what.

---

## 1. Product purpose

- **What:** Manifest V3 extension that generates **RFC 6238 TOTP** codes for **one Slack workspace** only.
- **How secrets live:** **Password-protected** (UI: “extension password”; message field `passphrase`) **AES-GCM** vault in `chrome.storage.local`; derived key held **only in the service worker** while “unlocked.”
- **What it is not:** No backend, no sync, no analytics, no multi-account.

---

## 2. Repository layout

```
Chrome 2FA/
├── manifest.json
├── CONTEXT.md                 ← this file
└── src/
    ├── background/
    │   └── background.js      # Service worker: messages, crypto session, TOTP orchestration
    ├── crypto/
    │   └── crypto.js          # PBKDF2, AES-GCM, SHA-256 vault digest helpers, zeroFill
    ├── totp/
    │   └── totp.js            # HMAC-SHA1, 30s step, 6 digits, dynamic truncation
    ├── storage/
    │   └── storage.js         # chrome.storage.local/session wrappers, audit log whitelist
    ├── security/
    │   └── auth.js            # Unlock rate limit, lockout, serialized auth storage updates
    ├── utils/
    │   └── encoding.js        # Base64/Base32, parseSlackOtpauthUri (manual / SET_SECRET path)
    ├── qr/
    │   ├── qr.js              # QR decode pipeline, **stricter** Slack otpauth rules for uploaded images
    │   └── vendor/
    │       └── jsQR.js        # Vendored jsQR (MIT); exposes global `jsQR`
    └── ui/
        ├── popup.html         # Loads vendor jsQR before `popup.js` (module)
        ├── popup.css          # Light “fintech” UI
        └── popup.js           # UX, QR image upload + secret paste, chrome.runtime.sendMessage
```

---

## 3. Permissions (`manifest.json`)

| Permission   | Why |
|-------------|-----|
| `storage`   | `chrome.storage.local` (vault, audit log, lockout) and `chrome.storage.session` (last activity) |
| `clipboardWrite` | Copy TOTP to clipboard from the popup |

**CSP (extension pages):** `script-src 'self'; object-src 'none'; style-src 'self'`.

---

## 4. High-level runtime architecture

```mermaid
flowchart TB
  subgraph popup [Popup]
    UI[popup.html/js/css]
    QR[qr.js + jsQR]
  end
  subgraph sw [Service worker]
    BG[background.js]
    Crypto[crypto.js]
    TOTP[totp.js]
    Auth[auth.js]
    Store[storage.js]
    Enc[encoding.js]
  end
  UI -->|sendMessage| BG
  QR -->|SET_SECRET payload string only| UI
  BG --> Crypto
  BG --> TOTP
  BG --> Auth
  BG --> Store
  BG --> Enc
  Store --> Local[(chrome.storage.local)]
  Store --> Sess[(chrome.storage.session)]
```

- **Popup** never holds the long-term TOTP secret or the AES key; it may briefly hold the user’s **extension password** in an input and sends it as `passphrase` over `chrome.runtime.sendMessage`.
- **Service worker** is the only place that **derives keys**, **decrypts** the vault, and computes TOTP from plaintext bytes (then zero-fills).

---

## 5. Messaging API (popup → background)

All use `chrome.runtime.sendMessage({ type, ... }, callback)` with async `sendResponse` (`return true` in listener).

| `type`       | Payload | Purpose |
|-------------|---------|---------|
| `GET_STATUS` | — | Setup vs locked vs unlocked, lockout seconds |
| `UNLOCK`     | `passphrase` | Derive key, verify decrypt, set session key |
| `LOCK`       | — | Clear session key + session activity |
| `GET_TOTP`   | — | If unlocked + fresh activity: decrypt → TOTP → return `totp`, `secondsRemaining` |
| `SET_SECRET` | `passphrase`, `secretRaw` | Parse secret (otpauth or Base32), encrypt, store, unlock session |
| `CLEAR_ALL`  | — | Wipe vault; leaves minimal audit entry |

**Sender check:** `sender.id === chrome.runtime.id` (ignore foreign extensions).

---

## 6. Storage schema

### `chrome.storage.local`

- `salt` — Base64, 16 random bytes (PBKDF2 salt).
- `slack` — `{ encryptedSecret, iv, vaultDigest }` (Base64).  
  - `vaultDigest` = SHA-256(`ciphertext_bytes` ‖ `iv_bytes`), Base64. Migrates on first read if missing.
- `failedAttempts`, `lockUntil` — unlock rate limiting.
- `logs` — capped array of `{ ts, event }` where `event` is whitelisted: `unlock_success`, `unlock_failed`, `secret_added`, `secret_deleted`.

### `chrome.storage.session`

- `lastActivityAt` — ms epoch; used with **5 minute** idle auto-lock (no `alarms` permission; enforced on next message).

### In-memory (service worker only)

- `sessionAesKey` — `CryptoKey` for AES-GCM while unlocked; cleared on lock, idle timeout, or worker restart.

---

## 7. Cryptography (see `src/crypto/crypto.js`)

- **PBKDF2** (SHA-256), **150,000** iterations, per-vault salt.
- **AES-GCM 256**, random **12-byte IV** per encrypt; never reuse IV with same key.
- **Plaintext TOTP seed:** decrypted only for each `GET_TOTP` (or verification on unlock), then `zeroFill` on the `Uint8Array` (best-effort in JS).
- **Vault digest:** detects accidental tamper/corruption; does **not** stop an attacker who can rewrite all stored fields together (not a keyed MAC).

---

## 8. TOTP (`src/totp/totp.js`)

- RFC 6238-style: **HMAC-SHA1**, **30 s** step, **6** digits, RFC 4226 dynamic truncation.
- Secret is **raw bytes** (from Base32 decode of otpauth `secret` or manual Base32).

---

## 9. Two validation paths for Slack otpauth

| Path | Where | Slack check |
|------|--------|-------------|
| **QR image / strict** | `src/qr/qr.js` → `validateSlackQrOtpauth` | If `issuer` query present: must be exactly `slack` (case-insensitive). If absent: path label must start with `Slack:`. Max **300** chars for whole URI. |
| **Secret paste / SET_SECRET** | `src/utils/encoding.js` → `parseSlackOtpauthUri` | Looser: `\bSlack\b` in issuer or label, or `Slack:` prefix; longer max URI length. |

Both reject URI **userinfo** (`user@host` style) and require `otpauth` + host `totp`.

---

## 10. QR onboarding (`src/qr/qr.js` + popup)

Setup offers **one** method: either **upload a screenshot** of Slack’s QR **or** paste the secret from Slack’s “Can’t scan this barcode?” (wording may vary) flow — not both.

- **Upload:** File input, max **2 MB**, PNG/JPEG/WebP via `createImageBitmap` → **jsQR** at multiple scales (1200 / 2000 / 3200 / native max edge) → strict validation → **SET_SECRET** (same as paste path).
- **Paste:** `secret-input` → **SET_SECRET** via `parseSlackOtpauthUri` / Base32 in the service worker (looser rules than QR decode).
- **No persistence** of images; no network; revoke object URLs if any are introduced later.
- **Errors:** Structured codes (`QR_NOT_FOUND`, `NOT_SLACK`, `INVALID_QR`, `INVALID_FORMAT`, `IMAGE_TOO_LARGE`) mapped to friendly strings in `messageForQrError`.

---

## 11. Authentication and rate limiting (`src/security/auth.js`)

- Failed **unlock** attempts increment `failedAttempts`; at **5**, set **30 s** `lockUntil` (counter reset after lockout trigger).
- **`runAuthSerialized`** serializes auth-related storage updates to avoid races on parallel `UNLOCK` messages.
- `SET_SECRET` is blocked while lockout active.

---

## 12. Threat model (short)

**In scope / mitigated (pragmatic):** Encrypted seed at rest; extension password required; casual unlock guessing; accidental vault corruption (digest); session cleared on lock / idle / SW restart.

**Out of scope:** Malware, full browser compromise, malicious extensions in profile, physical keyloggers, attacker with arbitrary storage write who updates ciphertext + IV + digest together.

---

## 13. UI conventions

- Light-only, calm **Apple/fintech** styling in `popup.css`.
- Setup: wizard — step 1 extension password → step 2 pick **one** of screenshot upload **or** secret key paste (Slack’s “can’t scan” flow).

---

## 14. Developer setup

1. Chrome → **Extensions** → **Developer mode** → **Load unpacked** → select folder containing `manifest.json`.
2. Pin the extension; during Slack 2FA setup, either upload a screenshot that includes the QR or paste the secret key from Slack’s “can’t scan” link.

---

## 15. Safe change guide

| Goal | Likely files |
|------|----------------|
| Tweak crypto params | `crypto.js`, possibly migration notes in `CONTEXT.md` |
| New audit event | `storage.js` whitelist + callers |
| Stricter QR rules | `qr.js` only (keep `encoding.js` for advanced unless intentionally unified) |
| New popup action | `popup.js` + maybe new `type` in `background.js` + security review |
| Theming | `popup.css`, `popup.html` |

---

## 16. Version pin

- **jsQR:** vendored as `src/qr/vendor/jsQR.js` — version noted in file header (currently **1.4.0**).

When updating jsQR, replace the vendor file, update the header comment, and smoke-test QR image upload.

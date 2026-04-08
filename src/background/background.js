/**
 * Service worker: sole place where derived keys and decryption run.
 *
 * Threat model (what is / is not protected):
 * - Protected (pragmatic): TOTP seed at rest under passphrase (PBKDF2 + AES-GCM); casual unlock
 *   guessing (rate limit); accidental vault blob corruption (SHA-256 over ciphertext||iv); session
 *   key dropped on lock / idle / worker restart.
 * - NOT protected: malware or hostile extensions in the same profile, full browser compromise,
 *   physical keyloggers, or an attacker who can arbitrarily edit extension storage (they can replace
 *   ciphertext, IV, and digest together — integrity digest is not a keyed MAC).
 * - No backend: avoids network trust boundaries and supply-chain for sync servers; tradeoff is no
 *   centralized revocation or backup (document for SOC 2 scoping).
 *
 * Auto-lock: elapsed time since last activity (chrome.storage.session). Without the "alarms"
 * permission, enforcement happens on the next message — see plan / product docs.
 */

import * as storage from '../storage/storage.js';
import * as auth from '../security/auth.js';
import * as crypto from '../crypto/crypto.js';
import * as totp from '../totp/totp.js';
import {
  bytesToBase64,
  base64ToBytes,
  parseSlackOtpauthUri,
  secretStringToBytes
} from '../utils/encoding.js';

const AUTO_LOCK_MS = 5 * 60 * 1000;

/** Structured error codes for UI / auditing (never include secrets). */
const Err = /** @type {const} */ ({
  LOCKED: 'LOCKED',
  LOCKOUT: 'LOCKOUT',
  SESSION_EXPIRED: 'SESSION_EXPIRED',
  INVALID_INPUT: 'INVALID_INPUT',
  INTEGRITY: 'INTEGRITY',
  NO_SECRET: 'NO_SECRET',
  FORBIDDEN: 'FORBIDDEN',
  UNKNOWN_MESSAGE: 'UNKNOWN_MESSAGE',
  INTERNAL: 'INTERNAL'
});

/** Derived AES-GCM key for the current unlocked session; never persisted. */
let sessionAesKey = null;

async function touchActivity() {
  await storage.sessionSet({ lastActivityAt: Date.now() });
}

async function isActivityFresh() {
  const s = await storage.sessionGet('lastActivityAt');
  const t = s.lastActivityAt;
  if (typeof t !== 'number') return false;
  return Date.now() - t <= AUTO_LOCK_MS;
}

async function lockInternal() {
  sessionAesKey = null;
  await storage.sessionRemove(['lastActivityAt']);
}

async function enforceIdleLock() {
  if (sessionAesKey && !(await isActivityFresh())) {
    await lockInternal();
  }
}

/**
 * Verify SHA-256(ciphertext||iv) matches stored digest; one-time migration if digest missing.
 * @param {Record<string, unknown>} slack
 * @returns {Promise<{ ciphertext: Uint8Array, iv: Uint8Array }>}
 */
async function verifyVaultDigestOrMigrate(slack) {
  if (!slack || typeof slack !== 'object') {
    throw new Error(Err.INTEGRITY);
  }
  const enc = slack.encryptedSecret;
  const ivs = slack.iv;
  if (typeof enc !== 'string' || typeof ivs !== 'string') {
    throw new Error(Err.INTEGRITY);
  }

  const ciphertext = base64ToBytes(enc);
  const iv = base64ToBytes(ivs);
  if (iv.length !== 12) {
    throw new Error(Err.INTEGRITY);
  }

  const digest = await crypto.sha256Concat(ciphertext, iv);
  const digestB64 = bytesToBase64(digest);

  const stored = slack.vaultDigest;
  if (typeof stored !== 'string' || stored.length === 0) {
    await storage.localSet({
      slack: {
        encryptedSecret: enc,
        iv: ivs,
        vaultDigest: digestB64
      }
    });
  } else {
    let expected;
    try {
      expected = base64ToBytes(stored);
    } catch {
      throw new Error(Err.INTEGRITY);
    }
    if (expected.length !== 32 || !crypto.constantTimeEqual(expected, digest)) {
      throw new Error(Err.INTEGRITY);
    }
  }

  return { ciphertext, iv };
}

/**
 * @param {string} raw
 * @returns {Uint8Array}
 */
function parseSecretInput(raw) {
  const t = raw.trim();
  if (t.toLowerCase().startsWith('otpauth:')) {
    return parseSlackOtpauthUri(t).secretBytes;
  }
  return secretStringToBytes(t);
}

async function handleGetStatus() {
  await enforceIdleLock();
  const data = await storage.localGet(['slack', 'lockUntil']);
  const s = data.slack;
  const hasSecret = !!(
    s &&
    typeof s === 'object' &&
    typeof s.encryptedSecret === 'string' &&
    typeof s.iv === 'string'
  );
  const lockedOutUntil = auth.isLockoutActive(data.lockUntil) ? data.lockUntil : null;
  const unlocked = sessionAesKey !== null && (await isActivityFresh());
  return {
    ok: true,
    hasSecret,
    needsSetup: !hasSecret,
    lockedOutUntil,
    unlocked,
    lockoutSeconds: auth.lockoutSecondsRemaining(lockedOutUntil)
  };
}

async function handleUnlock(passphrase) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    return { ok: false, code: Err.INVALID_INPUT, error: 'Password required.' };
  }

  return auth.runAuthSerialized(async () => {
    const data = await storage.localGet(['slack', 'salt', 'lockUntil']);
    if (auth.isLockoutActive(data.lockUntil)) {
      return {
        ok: false,
        code: Err.LOCKOUT,
        error: 'Temporarily locked. Try again later.',
        lockoutSeconds: auth.lockoutSecondsRemaining(data.lockUntil)
      };
    }

    const slack = data.slack;
    const saltB64 = data.salt;
    if (!slack || typeof slack !== 'object' || typeof saltB64 !== 'string') {
      return { ok: false, code: Err.NO_SECRET, error: 'No secret configured.' };
    }

    let aesKey;
    let ciphertext;
    let iv;
    try {
      ({ ciphertext, iv } = await verifyVaultDigestOrMigrate(
        /** @type {Record<string, unknown>} */ (slack)
      ));
    } catch {
      return {
        ok: false,
        code: Err.INTEGRITY,
        error: 'Vault data appears corrupted or tampered.'
      };
    }

    try {
      const salt = base64ToBytes(saltB64);
      aesKey = await crypto.deriveAesGcmKey(passphrase, salt);
      await crypto.decrypt(aesKey, iv, ciphertext);
    } catch {
      const { lockUntil } = await auth.recordUnlockFailure();
      return {
        ok: false,
        code: Err.INVALID_INPUT,
        error: 'Could not unlock. Check your password.',
        lockoutSeconds: auth.lockoutSecondsRemaining(lockUntil)
      };
    }

    sessionAesKey = aesKey;
    await touchActivity();
    await auth.recordUnlockSuccess();
    return { ok: true };
  });
}

async function handleLock() {
  await lockInternal();
  return { ok: true };
}

async function handleGetTotp() {
  await enforceIdleLock();
  if (!sessionAesKey) {
    return { ok: false, code: Err.LOCKED, error: 'Locked.', locked: true };
  }
  if (!(await isActivityFresh())) {
    await lockInternal();
    return { ok: false, code: Err.SESSION_EXPIRED, error: 'Session expired.', locked: true };
  }

  const data = await storage.localGet(['slack']);
  const slack = data.slack;
  if (!slack || typeof slack !== 'object') {
    await lockInternal();
    return { ok: false, code: Err.NO_SECRET, error: 'No secret configured.', locked: true };
  }

  let ciphertext;
  let iv;
  try {
    ({ ciphertext, iv } = await verifyVaultDigestOrMigrate(
      /** @type {Record<string, unknown>} */ (slack)
    ));
  } catch {
    await lockInternal();
    return {
      ok: false,
      code: Err.INTEGRITY,
      error: 'Vault verification failed.',
      locked: true
    };
  }

  let secretBytes;
  try {
    secretBytes = await crypto.decrypt(sessionAesKey, iv, ciphertext);
  } catch {
    await lockInternal();
    return {
      ok: false,
      code: Err.INTEGRITY,
      error: 'Decrypt failed.',
      locked: true
    };
  }

  let result;
  try {
    result = await totp.generateTotp(secretBytes);
  } catch {
    await lockInternal();
    return {
      ok: false,
      code: Err.INTEGRITY,
      error: 'Invalid secret material.',
      locked: true
    };
  } finally {
    crypto.zeroFill(secretBytes);
  }

  await touchActivity();
  return {
    ok: true,
    totp: result.code,
    secondsRemaining: result.secondsRemaining
  };
}

async function handleSetSecret(passphrase, secretRaw) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    return { ok: false, code: Err.INVALID_INPUT, error: 'Password required.' };
  }
  if (typeof secretRaw !== 'string' || secretRaw.trim().length === 0) {
    return { ok: false, code: Err.INVALID_INPUT, error: 'Secret or URI required.' };
  }

  const lockCheck = await storage.localGet(['lockUntil']);
  if (auth.isLockoutActive(lockCheck.lockUntil)) {
    return {
      ok: false,
      code: Err.LOCKOUT,
      error: 'Temporarily locked. Try again later.',
      lockoutSeconds: auth.lockoutSecondsRemaining(lockCheck.lockUntil)
    };
  }

  const existing = await storage.localGet(['slack', 'salt']);
  const hadSecret = !!(
    existing.slack &&
    typeof existing.slack === 'object' &&
    typeof existing.slack.encryptedSecret === 'string'
  );

  let secretBytes;
  try {
    secretBytes = parseSecretInput(secretRaw);
  } catch (e) {
    const m = e instanceof Error ? e.message : 'Invalid secret.';
    return { ok: false, code: Err.INVALID_INPUT, error: m };
  }

  const salt = existing.salt ? base64ToBytes(existing.salt) : crypto.generateSalt();
  let aesKey;
  let iv;
  let ciphertext;
  try {
    aesKey = await crypto.deriveAesGcmKey(passphrase, salt);
    const enc = await crypto.encrypt(aesKey, secretBytes);
    iv = enc.iv;
    ciphertext = enc.ciphertext;
  } finally {
    crypto.zeroFill(secretBytes);
  }

  const vaultDigest = bytesToBase64(await crypto.sha256Concat(ciphertext, iv));

  if (hadSecret) {
    await storage.appendLog('secret_deleted');
  }
  await storage.localSet({
    salt: bytesToBase64(salt),
    slack: {
      encryptedSecret: bytesToBase64(ciphertext),
      iv: bytesToBase64(iv),
      vaultDigest
    }
  });
  await storage.appendLog('secret_added');

  sessionAesKey = aesKey;
  await touchActivity();
  return { ok: true };
}

async function handleClearAll() {
  await lockInternal();
  await storage.localClear();
  await storage.localSet({
    failedAttempts: 0,
    lockUntil: null,
    logs: [{ ts: Date.now(), event: 'secret_deleted' }]
  });
  return { ok: true };
}

const ALLOWED_TYPES = new Set([
  'GET_STATUS',
  'UNLOCK',
  'LOCK',
  'GET_TOTP',
  'SET_SECRET',
  'CLEAR_ALL'
]);

/**
 * @param {unknown} msg
 * @param {chrome.runtime.MessageSender} sender
 * @returns {Promise<Record<string, unknown>>}
 */
async function handleMessage(msg, sender) {
  if (!isInternalSender(sender)) {
    return { ok: false, code: Err.FORBIDDEN, error: 'Forbidden.' };
  }

  if (!msg || typeof msg !== 'object') {
    return { ok: false, code: Err.INVALID_INPUT, error: 'Invalid message.' };
  }

  const m = /** @type {{ type?: unknown; passphrase?: string; secretRaw?: string }} */ (msg);
  const type = m.type;
  if (typeof type !== 'string' || !ALLOWED_TYPES.has(type)) {
    return { ok: false, code: Err.UNKNOWN_MESSAGE, error: 'Unknown action.' };
  }

  switch (type) {
    case 'GET_STATUS':
      return handleGetStatus();
    case 'UNLOCK':
      return handleUnlock(typeof m.passphrase === 'string' ? m.passphrase : '');
    case 'LOCK':
      return handleLock();
    case 'GET_TOTP':
      return handleGetTotp();
    case 'SET_SECRET':
      return handleSetSecret(
        typeof m.passphrase === 'string' ? m.passphrase : '',
        typeof m.secretRaw === 'string' ? m.secretRaw : ''
      );
    case 'CLEAR_ALL':
      return handleClearAll();
    default:
      return { ok: false, code: Err.UNKNOWN_MESSAGE, error: 'Unknown action.' };
  }
}

/**
 * @param {chrome.runtime.MessageSender} sender
 * @returns {boolean}
 */
function isInternalSender(sender) {
  return sender.id === chrome.runtime.id;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender)
    .then(sendResponse)
    .catch(() => {
      sendResponse({ ok: false, code: Err.INTERNAL, error: 'Unexpected error.' });
    });
  return true;
});

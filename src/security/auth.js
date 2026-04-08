/**
 * Passphrase unlock rate limiting and lockout.
 *
 * Threat model (pragmatic, small org):
 * - Mitigates casual guessing and shoulder-surfing retries on a stolen unlocked session.
 * - Does NOT protect against malware, a rooted OS, or a compromised browser — those can read
 *   process memory or intercept keystrokes regardless of this extension.
 * - Encrypted local storage mitigates offline disk reads without the passphrase; it does not
 *   stop an attacker who can run code as the user inside Chrome.
 * - Concurrent UNLOCK messages are serialized so failedAttempts / lockUntil updates are not lost
 *   (service worker has no implicit request queue for overlapping calls).
 */

import * as storage from '../storage/storage.js';

export const MAX_FAILED_ATTEMPTS = 5;
export const LOCKOUT_MS = 30_000;

/** Serializes auth-sensitive storage updates (failed attempts, lockout) across parallel messages. */
let authChain = Promise.resolve();

/**
 * @template T
 * @param {() => Promise<T>} fn
 * @returns {Promise<T>}
 */
export function runAuthSerialized(fn) {
  const run = authChain.then(fn, fn);
  authChain = run.then(
    () => undefined,
    () => undefined
  );
  return run;
}

/**
 * @param {unknown} lockUntil
 * @returns {boolean}
 */
export function isLockoutActive(lockUntil) {
  if (lockUntil == null || typeof lockUntil !== 'number') return false;
  return Date.now() < lockUntil;
}

/**
 * Remaining lockout seconds (ceil), or 0 if none.
 * @param {unknown} lockUntil
 * @returns {number}
 */
export function lockoutSecondsRemaining(lockUntil) {
  if (!isLockoutActive(lockUntil)) return 0;
  return Math.ceil((lockUntil - Date.now()) / 1000);
}

/**
 * Record a failed unlock. Persists failedAttempts/lockUntil before any follow-up logging.
 * After MAX_FAILED_ATTEMPTS, starts a timed lockout and resets the counter.
 * @returns {Promise<{ failedAttempts: number, lockUntil: number | null }>}
 */
export async function recordUnlockFailure() {
  const data = await storage.localGet(['failedAttempts', 'lockUntil']);
  const currentLock = data.lockUntil;
  if (isLockoutActive(currentLock)) {
    return {
      failedAttempts: typeof data.failedAttempts === 'number' ? data.failedAttempts : 0,
      lockUntil: currentLock
    };
  }

  let failed = typeof data.failedAttempts === 'number' ? data.failedAttempts : 0;
  failed += 1;
  /** @type {number | null} */
  let lockUntil =
    typeof data.lockUntil === 'number' && isLockoutActive(data.lockUntil)
      ? data.lockUntil
      : null;

  if (failed >= MAX_FAILED_ATTEMPTS) {
    lockUntil = Date.now() + LOCKOUT_MS;
    failed = 0;
  }

  await storage.localSet({ failedAttempts: failed, lockUntil });
  await storage.appendLog('unlock_failed');
  return { failedAttempts: failed, lockUntil };
}

/**
 * Reset failures after successful unlock and append audit entry.
 * @returns {Promise<void>}
 */
export async function recordUnlockSuccess() {
  await storage.localSet({ failedAttempts: 0, lockUntil: null });
  await storage.appendLog('unlock_success');
}

/**
 * Thin wrappers around chrome.storage.local / session.
 * Centralizes keys so the vault shape stays consistent for review.
 *
 * No backend: all persistence is local to the browser profile (Chrome sync not used here).
 */

export const LOG_CAP = 100;

/** Strict audit whitelist — reject anything else to prevent log injection / storage abuse. */
export const AUDIT_EVENTS = /** @type {const} */ ([
  'unlock_success',
  'unlock_failed',
  'secret_added',
  'secret_deleted'
]);

/** @type {Set<string>} */
const AUDIT_SET = new Set(AUDIT_EVENTS);

/** @typedef {(typeof AUDIT_EVENTS)[number]} AuditEvent */

/**
 * @param {string | string[] | Record<string, unknown> | null} [keys]
 * @returns {Promise<Record<string, unknown>>}
 */
export function localGet(keys) {
  return chrome.storage.local.get(keys);
}

/**
 * @param {Record<string, unknown>} items
 * @returns {Promise<void>}
 */
export function localSet(items) {
  return chrome.storage.local.set(items);
}

/**
 * @returns {Promise<void>}
 */
export function localClear() {
  return chrome.storage.local.clear();
}

/**
 * @param {string | string[] | null} [keys]
 * @returns {Promise<Record<string, unknown>>}
 */
export function sessionGet(keys) {
  return chrome.storage.session.get(keys);
}

/**
 * @param {Record<string, unknown>} items
 * @returns {Promise<void>}
 */
export function sessionSet(items) {
  return chrome.storage.session.set(items);
}

/**
 * @param {string | string[]} keys
 * @returns {Promise<void>}
 */
export function sessionRemove(keys) {
  return chrome.storage.session.remove(keys);
}

/**
 * Append SOC2-friendly audit entry (no secrets, tokens, or passwords).
 * Unknown events are dropped (fail closed for logging).
 * Caps total length to mitigate log flooding overwriting older entries (FIFO via slice).
 * @param {string} event
 * @returns {Promise<void>}
 */
export async function appendLog(event) {
  if (!AUDIT_SET.has(event)) return;
  const { logs = [] } = await localGet('logs');
  const arr = Array.isArray(logs) ? logs : [];
  const entry = { ts: Date.now(), event };
  const next = [...arr, entry].slice(-LOG_CAP);
  await localSet({ logs: next });
}

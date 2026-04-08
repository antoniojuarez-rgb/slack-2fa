/**
 * Base64 and Base32 helpers for storage and TOTP secrets.
 * No external deps — auditable and minimal.
 *
 * Input validation: reject oversized or malformed strings early (DoS / memory / confusing state).
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** @type {number} */
export const MAX_OTPAUTH_URI_LENGTH = 4096;
/** @type {number} */
export const MAX_BASE32_INPUT_LENGTH = 128;
/** @type {number} */
export const MAX_BASE64_STORAGE_LENGTH = 65536;

const BASE32_CLEAN_RE = /^[A-Z2-7]+=*$/;
const BASE64_RE = /^[A-Za-z0-9+/]+=*$/;

/**
 * Encode raw bytes as standard Base64 (no URL variant).
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

/**
 * Decode standard Base64 to Uint8Array (strict charset; bounded length).
 * @param {string} b64
 * @returns {Uint8Array}
 */
export function base64ToBytes(b64) {
  if (typeof b64 !== 'string' || b64.length > MAX_BASE64_STORAGE_LENGTH) {
    throw new Error('Invalid stored encoding.');
  }
  const trimmed = b64.trim();
  if (!BASE64_RE.test(trimmed.replace(/\s/g, ''))) {
    throw new Error('Invalid Base64.');
  }
  try {
    const binary = atob(trimmed.replace(/\s/g, ''));
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch {
    throw new Error('Invalid Base64.');
  }
}

/**
 * @param {string} s
 * @returns {boolean}
 */
function mentionsSlack(s) {
  return /\bslack\b/i.test(s);
}

/**
 * RFC 4648 Base32 decode: strict alphabet, bounded size, reject dangling bits.
 * @param {string} encoded
 * @returns {Uint8Array}
 */
export function base32Decode(encoded) {
  if (typeof encoded !== 'string' || encoded.length > MAX_BASE32_INPUT_LENGTH) {
    throw new Error('Invalid Base32 input length.');
  }
  const cleaned = encoded.replace(/\s+/g, '').replace(/=+$/g, '').toUpperCase();
  if (cleaned.length === 0) throw new Error('Empty secret.');
  if (!BASE32_CLEAN_RE.test(cleaned)) throw new Error('Invalid Base32 characters.');

  const bits = [];
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error('Invalid Base32 character');
    for (let b = 4; b >= 0; b--) bits.push((idx >> b) & 1);
  }
  if (bits.length % 8 !== 0) {
    throw new Error('Malformed Base32 length.');
  }

  const out = new Uint8Array(bits.length / 8);
  let o = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
    out[o++] = byte;
  }
  return out;
}

/**
 * Parse otpauth:// URI for TOTP. Slack-only: issuer or label must contain "slack" as a word token.
 * @param {string} uriString
 * @returns {{ label: string, secretBytes: Uint8Array }}
 */
export function parseSlackOtpauthUri(uriString) {
  const trimmed = uriString.trim();
  if (trimmed.length > MAX_OTPAUTH_URI_LENGTH) {
    throw new Error('URI too long.');
  }
  let url;
  try {
    url = new URL(trimmed);
  } catch {
    throw new Error('Invalid URI');
  }
  if (url.protocol !== 'otpauth:') throw new Error('Not an otpauth URI');
  if (url.username || url.password) throw new Error('Unexpected URI credentials.');
  if (url.hostname.toLowerCase() !== 'totp') throw new Error('Only TOTP URIs are supported');

  let pathLabel = '';
  try {
    pathLabel = decodeURIComponent(url.pathname.replace(/^\//, '') || '');
  } catch {
    throw new Error('Malformed URI path encoding.');
  }
  if (pathLabel.length > 512) throw new Error('Label too long.');

  const issuer = (url.searchParams.get('issuer') || '').trim();
  const issuerOk = mentionsSlack(issuer);
  const labelOk = mentionsSlack(pathLabel) || /^slack:/i.test(pathLabel);
  if (!issuerOk && !labelOk) {
    throw new Error('Slack-only: issuer or label must reference Slack.');
  }

  const secretParamRaw = url.searchParams.get('secret');
  if (!secretParamRaw || secretParamRaw.length > MAX_BASE32_INPUT_LENGTH) {
    throw new Error('Missing or invalid secret parameter.');
  }
  let secretParam;
  try {
    secretParam = decodeURIComponent(secretParamRaw.trim());
  } catch {
    throw new Error('Malformed secret encoding.');
  }
  if (!/^[A-Za-z2-7\s=]+$/i.test(secretParam)) {
    throw new Error('Secret parameter has invalid characters.');
  }

  const secretBytes = base32Decode(secretParam);
  if (secretBytes.length < 10) throw new Error('Secret too short');
  if (secretBytes.length > 64) throw new Error('Secret too long');

  return { label: pathLabel || issuer || 'Slack', secretBytes };
}

/**
 * Normalize manual Base32 secret string to bytes (Slack-only by UI contract).
 * @param {string} base32
 * @returns {Uint8Array}
 */
export function secretStringToBytes(base32) {
  const secretBytes = base32Decode(base32.trim());
  if (secretBytes.length < 10) throw new Error('Secret too short');
  if (secretBytes.length > 64) throw new Error('Secret too long');
  return secretBytes;
}

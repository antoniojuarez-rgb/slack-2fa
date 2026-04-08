/**
 * RFC 6238 TOTP using HMAC-SHA-1, 30-second time step, 6-digit decimal output.
 * Dynamic truncation per RFC 4226 section 5.4.
 * Secret is raw key bytes (decoded Base32); never logged here.
 * Length bounds align with encoding.js (defense in depth if callers change).
 */

const STEP_SECONDS = 30;
const DIGITS = 6;
const MOD = 10 ** DIGITS;
const SECRET_MIN = 10;
const SECRET_MAX = 64;

/**
 * Build 8-byte big-endian counter for HOTP/TOTP.
 * @param {number} counter Non-negative integer (Unix time step).
 * @returns {ArrayBuffer}
 */
function counterToBuffer(counter) {
  const buf = new ArrayBuffer(8);
  const view = new DataView(buf);
  const hi = Math.floor(counter / 0x100000000);
  const lo = counter - hi * 0x100000000;
  view.setUint32(0, hi, false);
  view.setUint32(4, lo, false);
  return buf;
}

/**
 * RFC 4226 dynamic truncation → integer, then mod 10^6.
 * @param {Uint8Array} hmac20
 * @returns {number}
 */
function dynamicTruncate(hmac20) {
  const offset = hmac20[hmac20.length - 1] & 0x0f;
  const bin =
    ((hmac20[offset] & 0x7f) << 24) |
    ((hmac20[offset + 1] & 0xff) << 16) |
    ((hmac20[offset + 2] & 0xff) << 8) |
    (hmac20[offset + 3] & 0xff);
  return bin % MOD;
}

/**
 * Compute current TOTP code for secret bytes.
 * @param {Uint8Array} secretBytes
 * @param {number} [timestampMs=Date.now()]
 * @returns {Promise<{ code: string, secondsRemaining: number, step: number }>}
 */
export async function generateTotp(secretBytes, timestampMs = Date.now()) {
  if (!(secretBytes instanceof Uint8Array) || secretBytes.length < SECRET_MIN || secretBytes.length > SECRET_MAX) {
    throw new RangeError('Invalid TOTP secret length.');
  }
  const unixSec = Math.floor(timestampMs / 1000);
  const step = Math.floor(unixSec / STEP_SECONDS);
  const key = await crypto.subtle.importKey(
    'raw',
    secretBytes,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );
  const mac = new Uint8Array(
    await crypto.subtle.sign('HMAC', key, counterToBuffer(step))
  );
  const value = dynamicTruncate(mac);
  const code = String(value).padStart(DIGITS, '0');
  const secIntoStep = unixSec % STEP_SECONDS;
  const secondsRemaining = secIntoStep === 0 ? STEP_SECONDS : STEP_SECONDS - secIntoStep;
  return { code, secondsRemaining, step };
}

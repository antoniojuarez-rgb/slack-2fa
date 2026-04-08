/**
 * Web Crypto only: PBKDF2 (SHA-256, high iteration count) + AES-GCM-256.
 *
 * Cryptographic decisions:
 * - No backend: secrets never leave the device; reduces attack surface vs hosted vaults (SOC 2 scope:
 *   you still control endpoint policy and browser trust).
 * - AES-GCM provides confidentiality + auth tag on decrypt; a separate SHA-256 over (ciphertext||iv)
 *   catches accidental storage corruption or partial writes. Anyone who can edit storage can replace
 *   all fields together — that case is out of scope for this digest (see threat model in background.js).
 * - Unique random salt per vault; fresh 96-bit IV per encrypt (never reuse with same key).
 * - Derived AES keys are never persisted; only held in the service worker while "unlocked".
 *
 * Memory / browser limitations:
 * - TypedArray.fill(0) does not guarantee wiping copies from JS engine internals or swap — it only
 *   reduces the lifetime of that buffer's contents. Treat as defense-in-depth, not a guarantee.
 */

/** @type {number} SOC 2–friendly minimum; adjust upward only with UX testing. */
export const PBKDF2_ITERATIONS = 150000;

const textEncoder = new TextEncoder();

/**
 * @returns {Uint8Array} 16 random bytes
 */
export function generateSalt() {
  return crypto.getRandomValues(new Uint8Array(16));
}

/**
 * Derive AES-GCM-256 key from passphrase + salt.
 * @param {string} passphrase
 * @param {Uint8Array} salt
 * @returns {Promise<CryptoKey>}
 */
export async function deriveAesGcmKey(passphrase, salt) {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256'
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt plaintext with AES-GCM; returns new random IV each call.
 * @param {CryptoKey} aesKey
 * @param {BufferSource} plaintext
 * @returns {Promise<{ iv: Uint8Array, ciphertext: Uint8Array }>}
 */
export async function encrypt(aesKey, plaintext) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const buf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plaintext);
  return { iv, ciphertext: new Uint8Array(buf) };
}

/**
 * Decrypt AES-GCM ciphertext.
 * @param {CryptoKey} aesKey
 * @param {Uint8Array} iv
 * @param {Uint8Array} ciphertext
 * @returns {Promise<Uint8Array>}
 */
export async function decrypt(aesKey, iv, ciphertext) {
  const buf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    aesKey,
    ciphertext
  );
  return new Uint8Array(buf);
}

/**
 * SHA-256 over concatenated bytes (used for vault blob integrity marker in storage).
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 * @returns {Promise<Uint8Array>} 32-byte digest
 */
export async function sha256Concat(a, b) {
  const combined = new Uint8Array(a.length + b.length);
  combined.set(a, 0);
  combined.set(b, a.length);
  const hash = await crypto.subtle.digest('SHA-256', combined);
  return new Uint8Array(hash);
}

/**
 * Constant-time comparison of equal-length byte arrays (best-effort in JS).
 * @param {Uint8Array} x
 * @param {Uint8Array} y
 * @returns {boolean}
 */
export function constantTimeEqual(x, y) {
  if (x.length !== y.length) return false;
  let d = 0;
  for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
}

/**
 * Best-effort zeroization of sensitive byte buffers (see memory limitations in file header).
 * @param {Uint8Array | undefined} bytes
 */
export function zeroFill(bytes) {
  if (bytes && bytes.length) bytes.fill(0);
}

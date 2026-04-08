/**
 * Local QR → otpauth string pipeline for Slack setup (uploaded images only).
 *
 * Security:
 * - Image pixels and decoded strings stay in the popup only; nothing is written to storage or network.
 * - Strict Slack checks reduce mistaken imports; they do not stop a malicious page from showing a crafted QR.
 */

/** @type {number} Max decoded QR text length (otpauth URI). */
export const MAX_QR_URI_LENGTH = 300;

/** @type {number} Max uploaded image size (bytes). */
export const MAX_IMAGE_BYTES = 2 * 1024 * 1024;

/** @type {number} Longest edge cap before jsQR (performance / memory). */
export const MAX_DECODE_SIDE = 1200;

/** Structured QR / image errors (never include secrets in messages). */
export const QrErr = /** @type {const} */ ({
  INVALID_QR: 'INVALID_QR',
  NOT_SLACK: 'NOT_SLACK',
  QR_NOT_FOUND: 'QR_NOT_FOUND',
  IMAGE_TOO_LARGE: 'IMAGE_TOO_LARGE',
  INVALID_FORMAT: 'INVALID_FORMAT'
});

/**
 * User-facing copy (no technical jargon).
 * @param {string} code
 * @returns {string}
 */
export function messageForQrError(code) {
  switch (code) {
    case QrErr.QR_NOT_FOUND:
      return 'No QR code found. Move closer or try uploading a screenshot.';
    case QrErr.NOT_SLACK:
      return 'This QR code is not from Slack.';
    case QrErr.INVALID_QR:
    case QrErr.INVALID_FORMAT:
      return 'This QR code is not valid for setup.';
    case QrErr.IMAGE_TOO_LARGE:
      return 'Image is too large (max 2 MB).';
    default:
      return 'Something went wrong. Please try again.';
  }
}

/**
 * @returns {(data: Uint8ClampedArray, width: number, height: number, options?: object) => { data: string } | null}
 */
function getJsQR() {
  const j = /** @type {unknown} */ (globalThis).jsQR;
  if (typeof j !== 'function') {
    throw new Error('jsQR is not loaded. Ensure vendor/jsQR.js runs before popup.js.');
  }
  return /** @type {ReturnType<typeof getJsQR>} */ (j);
}

/**
 * Rasterize `source` to RGBA for jsQR. Downscales if longest edge exceeds `maxSideLimit` (px).
 * @param {CanvasImageSource} source
 * @param {number} [maxSideLimit=MAX_DECODE_SIDE] Use ≥ max(w,h) for full resolution (capped by caller).
 * @returns {ImageData}
 */
export function imageDataFromSource(source, maxSideLimit = MAX_DECODE_SIDE) {
  const w =
    /** @type {{ width?: number; naturalWidth?: number }} */ (source).naturalWidth ??
    /** @type {{ width?: number }} */ (source).width ??
    0;
  const h =
    /** @type {{ height?: number; naturalHeight?: number }} */ (source).naturalHeight ??
    /** @type {{ height?: number }} */ (source).height ??
    0;
  if (w <= 0 || h <= 0) {
    throw new Error('Invalid image dimensions.');
  }

  let dw = w;
  let dh = h;
  const maxDim = Math.max(w, h);
  if (maxSideLimit > 0 && maxDim > maxSideLimit) {
    const scale = maxSideLimit / maxDim;
    dw = Math.max(1, Math.round(w * scale));
    dh = Math.max(1, Math.round(h * scale));
  }

  const canvas = document.createElement('canvas');
  canvas.width = dw;
  canvas.height = dh;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) throw new Error('Canvas not available.');
  ctx.drawImage(source, 0, 0, dw, dh);
  const data = ctx.getImageData(0, 0, dw, dh);
  canvas.width = 0;
  canvas.height = 0;
  return data;
}

/**
 * Try several scales (screenshots are often high-DPI; a single downscale can miss small QRs).
 * @param {CanvasImageSource} source
 * @returns {{ ok: true, uri: string } | { ok: false, code: string }}
 */
function decodeSourceMultiscale(source) {
  const w =
    /** @type {{ width?: number; naturalWidth?: number }} */ (source).naturalWidth ??
    /** @type {{ width?: number }} */ (source).width ??
    0;
  const h =
    /** @type {{ height?: number; naturalHeight?: number }} */ (source).naturalHeight ??
    /** @type {{ height?: number }} */ (source).height ??
    0;
  const native = Math.max(w, h);
  const candidates = [
    Math.min(MAX_DECODE_SIDE, native),
    Math.min(2000, native),
    Math.min(3200, native),
    native
  ];
  const seen = new Set();
  for (const limit of candidates) {
    const key = Math.round(limit);
    if (key < 32 || seen.has(key)) continue;
    seen.add(key);
    let imageData;
    try {
      imageData = imageDataFromSource(source, limit);
    } catch {
      return { ok: false, code: QrErr.INVALID_FORMAT };
    }
    const r = decodeAndValidateSlackQr(imageData);
    if (r.ok) return r;
    if (r.code !== QrErr.QR_NOT_FOUND) return r;
  }
  return { ok: false, code: QrErr.QR_NOT_FOUND };
}

/**
 * @param {ImageData} imageData
 * @returns {{ ok: true, uri: string } | { ok: false, code: string }}
 */
export function decodeAndValidateSlackQr(imageData) {
  let jsQR;
  try {
    jsQR = getJsQR();
  } catch {
    return { ok: false, code: QrErr.INVALID_FORMAT };
  }

  const result = jsQR(imageData.data, imageData.width, imageData.height, {
    inversionAttempts: 'attemptBoth'
  });

  if (!result || typeof result.data !== 'string') {
    return { ok: false, code: QrErr.QR_NOT_FOUND };
  }

  return validateSlackQrOtpauth(result.data);
}

/**
 * Strict Slack otpauth rules for QR-derived strings only.
 * @param {string} raw
 * @returns {{ ok: true, uri: string } | { ok: false, code: string }}
 */
export function validateSlackQrOtpauth(raw) {
  const s = typeof raw === 'string' ? raw.trim() : '';
  if (!s) return { ok: false, code: QrErr.INVALID_QR };
  if (s.length > MAX_QR_URI_LENGTH) return { ok: false, code: QrErr.INVALID_FORMAT };

  let url;
  try {
    url = new URL(s);
  } catch {
    return { ok: false, code: QrErr.INVALID_QR };
  }

  if (url.protocol !== 'otpauth:') return { ok: false, code: QrErr.INVALID_QR };
  if (url.username || url.password) return { ok: false, code: QrErr.INVALID_FORMAT };
  if (url.hostname.toLowerCase() !== 'totp') return { ok: false, code: QrErr.INVALID_QR };

  let pathLabel = '';
  try {
    pathLabel = decodeURIComponent(url.pathname.replace(/^\//, '') || '');
  } catch {
    return { ok: false, code: QrErr.INVALID_QR };
  }
  if (pathLabel.length > 512) return { ok: false, code: QrErr.INVALID_FORMAT };

  const issuer = (url.searchParams.get('issuer') || '').trim();
  if (issuer) {
    if (issuer.toLowerCase() !== 'slack') {
      return { ok: false, code: QrErr.NOT_SLACK };
    }
  } else if (!/^slack:/i.test(pathLabel)) {
    return { ok: false, code: QrErr.NOT_SLACK };
  }

  const secretParamRaw = url.searchParams.get('secret');
  if (!secretParamRaw || secretParamRaw.length > 128) {
    return { ok: false, code: QrErr.INVALID_FORMAT };
  }
  let secretParam;
  try {
    secretParam = decodeURIComponent(secretParamRaw.trim());
  } catch {
    return { ok: false, code: QrErr.INVALID_FORMAT };
  }
  if (!/^[A-Za-z2-7\s=]+$/i.test(secretParam)) {
    return { ok: false, code: QrErr.INVALID_FORMAT };
  }

  return { ok: true, uri: s };
}

/**
 * @param {File} file
 * @returns {Promise<{ ok: true, uri: string } | { ok: false, code: string }>}
 */
export async function scanImageFile(file) {
  if (!(file instanceof File)) {
    return { ok: false, code: QrErr.INVALID_FORMAT };
  }
  if (file.size > MAX_IMAGE_BYTES) {
    return { ok: false, code: QrErr.IMAGE_TOO_LARGE };
  }
  let bmp;
  try {
    bmp = await createImageBitmap(file);
  } catch {
    return { ok: false, code: QrErr.INVALID_FORMAT };
  }
  try {
    return decodeSourceMultiscale(bmp);
  } finally {
    bmp.close();
  }
}

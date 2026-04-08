/**
 * Popup UI: passwords and TOTP display go through the service worker only (payload field `passphrase`).
 * QR decoding from chosen image files runs in this document; images are not stored.
 */

import { scanImageFile, messageForQrError } from '../qr/qr.js';

const $ = (id) => {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing #${id}`);
  return el;
};

function send(type, payload = {}) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage({ type, ...payload }, resolve);
  });
}

function show(el, visible) {
  el.classList.toggle('hidden', !visible);
}

function setText(el, text) {
  el.textContent = text;
}

let pollTimer = null;
let lockoutTimer = null;
/** @type {ReturnType<typeof setTimeout> | null} */
let copyFeedbackTimer = null;

/** @type {boolean} */
let lockoutActive = false;

function stopPoll() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function stopLockoutTick() {
  if (lockoutTimer) {
    clearInterval(lockoutTimer);
    lockoutTimer = null;
  }
}

function showSetupError(msg) {
  const err = $('setup-error');
  setText(err, msg);
  show(err, true);
}

function hideSetupError() {
  show($('setup-error'), false);
}

function getSetupPassword() {
  return /** @type {HTMLInputElement} */ ($('setup-password')).value;
}

function showSetupWizardStep(step) {
  const one = $('setup-step-1');
  const two = $('setup-step-2');
  if (step === 1) {
    show(one, true);
    show(two, false);
  } else {
    show(one, false);
    show(two, true);
  }
}

function setSetupBusy(busy) {
  const pick = /** @type {HTMLButtonElement} */ ($('btn-pick-file'));
  const manual = /** @type {HTMLButtonElement} */ ($('btn-save-secret'));
  const cont = /** @type {HTMLButtonElement} */ ($('btn-setup-continue'));
  const back = /** @type {HTMLButtonElement} */ ($('btn-setup-back'));
  pick.disabled = busy || lockoutActive;
  manual.disabled = busy || lockoutActive;
  cont.disabled = busy || lockoutActive;
  back.disabled = busy || lockoutActive;
}

/**
 * @param {string} uri
 */
async function submitSecretFromQr(uri) {
  const pass = getSetupPassword();
  if (!pass) {
    showSetupError('Go back to step 1 and enter your extension password first.');
    return;
  }
  hideSetupError();
  const res = await send('SET_SECRET', { passphrase: pass, secretRaw: uri });
  if (!res?.ok) {
    setText($('setup-error'), res?.error || 'Could not save.');
    show($('setup-error'), true);
    return;
  }
  /** @type {HTMLInputElement} */ ($('setup-password')).value = '';
  await applyStatus();
}

async function onQrFileSelected(file) {
  if (!file) return;
  if (lockoutActive) {
    showSetupError('Please wait until the lockout ends.');
    return;
  }
  const pass = getSetupPassword();
  if (!pass) {
    showSetupError('Go back to step 1 and enter your extension password first.');
    return;
  }
  hideSetupError();
  setSetupBusy(true);
  try {
    const result = await scanImageFile(file);
    if (!result.ok) {
      showSetupError(messageForQrError(result.code));
      return;
    }
    await submitSecretFromQr(result.uri);
  } finally {
    setSetupBusy(false);
  }
}

/**
 * @param {number} secondsRemaining
 */
function updateTotpRing(secondsRemaining) {
  const ring = /** @type {SVGCircleElement} */ (document.getElementById('totp-ring-progress'));
  if (!ring) return;
  const sec =
    typeof secondsRemaining === 'number' && Number.isFinite(secondsRemaining)
      ? secondsRemaining
      : 0;
  const p = Math.min(1, Math.max(0, sec / 30));
  ring.style.strokeDashoffset = String(100 * (1 - p));
  const hue = Math.round(p * 118);
  ring.style.stroke = `hsl(${hue}, 65%, 42%)`;
}

function hideCopyFeedback() {
  const el = $('copy-feedback');
  show(el, false);
  if (copyFeedbackTimer) {
    clearTimeout(copyFeedbackTimer);
    copyFeedbackTimer = null;
  }
}

async function copyTotpToClipboard() {
  const codeEl = $('totp-code');
  const raw = codeEl.textContent?.replace(/\s/g, '') ?? '';
  if (!raw || raw.includes('-') || raw.length < 6) return;
  try {
    await navigator.clipboard.writeText(raw);
    const fb = $('copy-feedback');
    setText(fb, 'Copied');
    show(fb, true);
    if (copyFeedbackTimer) clearTimeout(copyFeedbackTimer);
    copyFeedbackTimer = window.setTimeout(() => {
      show(fb, false);
      copyFeedbackTimer = null;
    }, 1600);
  } catch {
    setText($('copy-feedback'), 'Could not copy');
    show($('copy-feedback'), true);
  }
}

async function refreshTotp() {
  const res = await send('GET_TOTP');
  if (!res?.ok) {
    if (res?.locked) {
      stopPoll();
      await applyStatus();
    }
    return;
  }
  const digits = typeof res.totp === 'string' ? res.totp : '';
  setText($('totp-code'), digits || '------');
  const sec = typeof res.secondsRemaining === 'number' ? res.secondsRemaining : 0;
  setText($('countdown'), String(sec));
  updateTotpRing(sec);
}

async function applyStatus() {
  const status = await send('GET_STATUS');
  if (!status?.ok) return;

  lockoutActive =
    typeof status.lockedOutUntil === 'number' && status.lockoutSeconds > 0;

  show($('panel-lockout'), lockoutActive);
  if (lockoutActive) {
    setText($('lockout-remaining'), String(status.lockoutSeconds));
    startLockoutTicker(status.lockedOutUntil);
  } else {
    stopLockoutTick();
  }

  if (status.needsSetup) {
    show($('panel-setup'), true);
    show($('panel-locked'), false);
    show($('panel-unlocked'), false);
    hideSetupError();
    hideCopyFeedback();
    setSetupBusy(false);
    showSetupWizardStep(1);
    stopPoll();
    return;
  }

  show($('panel-setup'), false);

  if (lockoutActive) {
    show($('panel-locked'), true);
    show($('panel-unlocked'), false);
    hideCopyFeedback();
    stopPoll();
    return;
  }

  if (status.unlocked) {
    show($('panel-locked'), false);
    show($('panel-unlocked'), true);
    stopPoll();
    pollTimer = window.setInterval(refreshTotp, 1000);
    await refreshTotp();
  } else {
    show($('panel-locked'), true);
    show($('panel-unlocked'), false);
    hideCopyFeedback();
    stopPoll();
  }
}

function startLockoutTicker(lockUntil) {
  stopLockoutTick();
  lockoutTimer = window.setInterval(async () => {
    const sec = Math.max(0, Math.ceil((lockUntil - Date.now()) / 1000));
    setText($('lockout-remaining'), String(sec));
    if (sec <= 0) {
      stopLockoutTick();
      await applyStatus();
    }
  }, 500);
}

async function onUnlock() {
  const pass = /** @type {HTMLInputElement} */ ($('unlock-password')).value;
  const err = $('unlock-error');
  show(err, false);
  const res = await send('UNLOCK', { passphrase: pass });
  /** @type {HTMLInputElement} */ ($('unlock-password')).value = '';
  if (!res?.ok) {
    setText(err, res?.error || 'Unlock failed.');
    show(err, true);
    if (typeof res?.lockoutSeconds === 'number' && res.lockoutSeconds > 0) {
      await applyStatus();
    }
    return;
  }
  await applyStatus();
}

async function onLock() {
  await send('LOCK');
  await applyStatus();
}

function onSetupContinue() {
  hideSetupError();
  const pass = getSetupPassword().trim();
  if (!pass) {
    showSetupError('Enter a password to continue.');
    return;
  }
  showSetupWizardStep(2);
}

function onSetupBack() {
  hideSetupError();
  showSetupWizardStep(1);
}

async function onSaveSecret() {
  const pass = /** @type {HTMLInputElement} */ ($('setup-password')).value;
  const raw = /** @type {HTMLTextAreaElement} */ ($('secret-input')).value;
  if (!pass) {
    showSetupError('Go back to step 1 and enter your extension password first.');
    return;
  }
  hideSetupError();
  const res = await send('SET_SECRET', { passphrase: pass, secretRaw: raw });
  if (!res?.ok) {
    setText($('setup-error'), res?.error || 'Could not save.');
    show($('setup-error'), true);
    return;
  }
  /** @type {HTMLInputElement} */ ($('setup-password')).value = '';
  /** @type {HTMLTextAreaElement} */ ($('secret-input')).value = '';
  await applyStatus();
}

async function onClearAll() {
  if (
    !window.confirm(
      'First confirmation: Permanently delete your saved Slack 2FA secret, salt, and logs from this device?'
    )
  ) {
    return;
  }
  const typed = window.prompt(
    'Second confirmation: Type DELETE in capitals to erase everything. Cancel to abort.'
  );
  if (typed !== 'DELETE') {
    if (typed !== null && typed !== '') {
      window.alert('Text did not match. Nothing was deleted.');
    }
    return;
  }
  await send('CLEAR_ALL');
  await applyStatus();
}

document.addEventListener('DOMContentLoaded', () => {
  $('btn-unlock').addEventListener('click', () => {
    void onUnlock();
  });
  $('unlock-password').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') void onUnlock();
  });

  $('btn-setup-continue').addEventListener('click', () => {
    onSetupContinue();
  });

  $('btn-setup-back').addEventListener('click', () => {
    onSetupBack();
  });

  $('setup-password').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      onSetupContinue();
    }
  });

  $('btn-pick-file').addEventListener('click', () => {
    /** @type {HTMLInputElement} */ ($('input-qr-file')).click();
  });

  $('input-qr-file').addEventListener('change', (e) => {
    const input = /** @type {HTMLInputElement} */ (e.target);
    const file = input.files?.[0] ?? null;
    input.value = '';
    void onQrFileSelected(file);
  });

  $('btn-save-secret').addEventListener('click', () => {
    void onSaveSecret();
  });

  $('btn-lock').addEventListener('click', () => {
    void onLock();
  });

  $('btn-copy-totp').addEventListener('click', () => {
    void copyTotpToClipboard();
  });

  $('btn-clear').addEventListener('click', () => {
    void onClearAll();
  });

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') {
      void refreshTotp();
    }
  });

  void applyStatus();
});

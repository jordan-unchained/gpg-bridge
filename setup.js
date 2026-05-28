/**
 * setup.js  — Renderer for setup.html
 *
 * Implements the step-machine that drives the setup wizard.
 * Communicates with the main process exclusively through window.setupAPI
 * (exposed by preload.js).
 */

'use strict';

// ─── Helpers ──────────────────────────────────────────────────────────────────

// PIN constraints — kept in sync with USER_PIN_MIN_LEN / ADMIN_PIN_MIN_LEN /
// PIN_MAX_LEN in setup-handler.js.  Duplicated here because the renderer
// can't import from the main process; if you change one, change the other.
const USER_PIN_MIN_LEN  = 6;
const ADMIN_PIN_MIN_LEN = 8;
const PIN_MAX_LEN       = 127;

/**
 * Unwrap a { ok, value, error } envelope returned by safeHandle() in main.js.
 *
 * Every IPC handler registered via safeHandle resolves to one of:
 *   { ok: true,  value: <handler's return value> }
 *   { ok: false, error: <string> }
 *
 * Wrap any window.setupAPI.* invoke call site with `await invokeAPI(...)`
 * to get the value (or have a clean Error thrown on failure).  This keeps
 * every error path uniform and removes the need for fragile string parsing
 * of Electron's internal wrapper messages.
 */
async function invokeAPI(promise) {
  let result;
  try {
    result = await promise;
  } catch (err) {
    // Should not happen — safeHandle never throws across IPC — but if the
    // channel name was misspelled (no handler registered) Electron rejects
    // the invoke with its own error.  Surface it untouched.
    throw err instanceof Error ? err : new Error(String(err));
  }
  if (!result || typeof result !== 'object' || !('ok' in result)) {
    // A handler that wasn't wrapped (or a future schema change) returned a
    // raw value.  Pass it through so existing call sites keep working.
    return result;
  }
  if (result.ok) return result.value;
  throw new Error(result.error || 'IPC handler returned an error without a message.');
}

// ─── Pathway definitions ─────────────────────────────────────────────────────
//
// Each pathway is an ordered array of step IDs.  The 'welcome' screen is
// handled separately (pathway selection) and sits before any pathway steps.

const PATHWAYS = {
  // New YubiKey setup — covers both first-time setup and replacing a lost/damaged key.
  // The private key is generated directly on the card and never exists anywhere else.
  new: [
    'deps',
    'gpg-agent',
    'detect-key',
    'reset-key',
    'user-info',
    'set-attrs',
    'gen-key',
    'touch-policy',
    'change-pins',
    'test-sign',
    'success-new',
  ],

  // New computer with an existing working YubiKey.
  // No key file transfer needed — the YubiKey IS the private key.
  // GPG just needs to learn about it via `gpg --card-status`.
  migrate: [
    'deps',
    'gpg-agent',
    'detect-key',
    'import-stub',
    'test-sign',
    'success-migrate',
  ],

  // Standalone PIN change for users who know their current PINs.
  'change-pin': [
    'detect-key',
    'change-pin-form',
    'change-pin-run',
    'success-change-pin',
  ],

  // Unblock a blocked User PIN using the Admin PIN.
  'unblock-pin': [
    'detect-key',
    'unblock-pin-form',
    'unblock-pin-run',
    'success-unblock-pin',
  ],
};

// Human-readable titles that mirror SETUP_WINDOW_TITLES in main.js.
// Kept here so setup.js can update document.title as the user navigates,
// ensuring the native title bar always reflects the current operation.
const PATHWAY_TITLES = {
  new:           'New YubiKey Setup',
  migrate:       'New Computer Setup',
  'change-pin':  'Change PINs',
  'unblock-pin': 'Unblock User PIN',
};
const AUTO_STEPS = new Set([
  'deps', 'gpg-agent', 'set-attrs', 'gen-key', 'touch-policy',
  'change-pins', 'change-pin-run', 'unblock-pin-run', 'import-stub', 'test-sign',
]);

// ─── Wizard state ────────────────────────────────────────────────────────────

let currentPathway = null;   // 'new' | 'migrate' | 'change-pin' | 'unblock-pin'
let steps          = [];     // resolved step array for the chosen pathway
let currentIdx     = 0;      // index into `steps`

// Single source of truth for the formData shape — used at module init and
// on every pathway boundary (welcome → pathway, pathway → welcome, direct
// pathway start).  Adding a new field?  Add it here and only here.
function freshFormData() {
  return {
    // New-key pathway
    name: '', email: '',
    userPin: '', adminPin: '',
    // Change-PIN pathway
    currentUserPin: '', currentAdminPin: '',
    newUserPin: '', newAdminPin: '',
    // Unblock-PIN pathway
    unblockAdminPin: '', unblockNewUserPin: '',
  };
}

let formData     = freshFormData();
let yubiKeyFound = false;  // set to true once detectYubiKey succeeds

// The currently active output panel div (progress lines are appended here)
let activeOutput = null;

// ─── DOM helpers ─────────────────────────────────────────────────────────────

const $ = (id) => document.getElementById(id);

function showStep(stepId) {
  document.querySelectorAll('.step').forEach(el => el.classList.remove('active'));
  const el = document.querySelector(`[data-step="${stepId}"]`);
  if (el) el.classList.add('active');
}

/** Append a coloured line to the currently-active output panel. */
function appendOutput(message, type = 'output') {
  if (!activeOutput || !message.trim()) return;
  const line = document.createElement('div');
  line.className = `out-line ${type}`;
  line.textContent = message;
  activeOutput.appendChild(line);
  activeOutput.scrollTop = activeOutput.scrollHeight;
}

/**
 * Wipe every PIN value from both the renderer's `formData` cache and the
 * corresponding <input type="password"> DOM fields.  Called as soon as a
 * PIN-bearing operation completes successfully so PINs do not linger in
 * renderer memory or in DOM input values where they could leak via heap
 * snapshots, screen sharing, or accessibility tooling.
 *
 * Note: JavaScript strings are immutable, so we cannot truly zero the
 * memory holding the old PIN — the best we can do is drop our reference
 * so the V8 GC can reclaim it on the next cycle.
 */
function clearAllPinState() {
  // Clear cached PIN values from the in-memory form data store.
  formData.userPin           = '';
  formData.adminPin          = '';
  formData.currentUserPin    = '';
  formData.currentAdminPin   = '';
  formData.newUserPin        = '';
  formData.newAdminPin       = '';
  formData.unblockAdminPin   = '';
  formData.unblockNewUserPin = '';

  // Clear DOM input values across every step so a back-navigation never
  // reveals the previously typed PIN, and so the values aren't sitting
  // in attribute storage where DevTools or extensions could read them.
  const pinInputIds = [
    'input-user-pin', 'input-user-pin-confirm',
    'input-admin-pin', 'input-admin-pin-confirm',
    'input-cur-user-pin', 'input-new-user-pin', 'input-new-user-pin-confirm',
    'input-cur-admin-pin', 'input-new-admin-pin', 'input-new-admin-pin-confirm',
    'input-unblock-admin-pin',
    'input-unblock-new-user-pin', 'input-unblock-new-user-pin-confirm',
  ];
  for (const id of pinInputIds) {
    const el = $(id);
    if (el) el.value = '';
  }

  // Also hide every default-PIN advisory warning since the inputs are blank.
  document.querySelectorAll('.pin-default-warning.visible')
    .forEach((el) => el.classList.remove('visible'));
}

/**
 * Update a step's status row (spinner → icon + text).
 * @param {string} statusId  – element id of the .step-status container
 * @param {string} textId    – element id of the status text span
 * @param {'running'|'success'|'error'} state
 * @param {string} message
 */
function setStepStatus(statusId, textId, state, message) {
  const statusEl = $(statusId);
  const textEl   = $(textId);
  if (!statusEl || !textEl) return;

  statusEl.style.display = 'flex';
  textEl.textContent = message;

  const iconEl = statusEl.querySelector('.status-icon');
  if (iconEl) {
    iconEl.classList.remove('spinning');
    if (state === 'running') { iconEl.textContent = '⟳'; iconEl.classList.add('spinning'); }
    else if (state === 'success') { iconEl.textContent = '✓'; iconEl.style.color = '#66bb6a'; }
    else if (state === 'error')   { iconEl.textContent = '✗'; iconEl.style.color = '#ef5350'; }
  }
}

/** Update the header step counter and progress bar. */
function updateProgress() {
  if (!currentPathway) {
    $('step-counter').textContent = '';
    $('progress-bar-fill').style.width = '0%';
    return;
  }
  const total   = steps.length;
  const current = Math.min(currentIdx + 1, total);
  $('step-counter').textContent = `Step ${current} of ${total}`;
  $('progress-bar-fill').style.width = `${(current / total) * 100}%`;
}

/** Configure the navigation buttons for the current step. */
function updateNav(stepId) {
  const backBtn = $('btn-back');
  const nextBtn = $('btn-next');

  // Reset button states
  backBtn.style.display = 'inline-block';
  nextBtn.style.display = 'inline-block';
  nextBtn.disabled = false;
  nextBtn.className = 'nav-btn';
  nextBtn.textContent = 'Continue';
  backBtn.disabled = false;

  // Welcome: no nav (pathway cards handle navigation)
  if (stepId === 'welcome') {
    backBtn.style.display = 'none';
    nextBtn.style.display = 'none';
    return;
  }

  // Success screens: only a Close button
  if (stepId.startsWith('success-')) {
    backBtn.style.display = 'none';
    nextBtn.textContent = 'Close';
    nextBtn.className = 'nav-btn success-btn';
    return;
  }

  // First step in pathway: no back
  if (currentIdx === 0) backBtn.style.display = 'none';

  // Detect step: label changes based on whether detection already succeeded,
  // but the button is always enabled so the user can click to detect (or re-detect).
  if (stepId === 'detect-key') {
    nextBtn.textContent = yubiKeyFound ? 'Continue' : 'Detect YubiKey';
    nextBtn.disabled = false;
    return;
  }

  // Reset step: Next triggers the reset (danger styling) then switches to Continue
  if (stepId === 'reset-key') {
    const outputVisible = $('reset-output').style.display !== 'none';
    if (!outputVisible) {
      nextBtn.textContent = 'Reset YubiKey';
      nextBtn.className = 'nav-btn danger';
    }
    return;
  }

  // Form steps with manual validation: always enabled so user can attempt submission
  if (stepId === 'user-info' || stepId === 'change-pin-form' || stepId === 'unblock-pin-form') {
    nextBtn.disabled = false;
    return;
  }

  // Auto-running steps: disable Next until the step succeeds
  if (AUTO_STEPS.has(stepId)) {
    nextBtn.disabled = true;
    backBtn.style.display = 'none';
    return;
  }
}

// ─── Step machine ─────────────────────────────────────────────────────────────

function goToStep(idx) {
  if (idx < 0 || idx >= steps.length) return;
  currentIdx = idx;
  const stepId = steps[idx];
  showStep(stepId);
  updateProgress();
  updateNav(stepId);
  onStepEnter(stepId);
}

function goNext() {
  if (currentIdx < steps.length - 1) {
    goToStep(currentIdx + 1);
  } else {
    // Last step (success screen Close button)
    window.close();
  }
}

function goBack() {
  if (currentIdx > 0) goToStep(currentIdx - 1);
  else {
    // Return to pathway selection — drop every cached PIN first so they
    // do not survive a back-out to the welcome screen.
    clearAllPinState();
    currentPathway = null;
    steps = [];
    currentIdx = 0;
    yubiKeyFound = false;
    formData = freshFormData();
    document.title = 'PGP Key Setup';
    showStep('welcome');
    updateProgress();
    updateNav('welcome');
  }
}

/** Show the UAC callout on the deps step only when running on Windows. */
async function updateDepsAdminCallout() {
  const el = $('deps-admin-callout');
  if (!el) return;
  try {
    const platform = await invokeAPI(window.setupAPI.getPlatform());
    el.hidden = platform !== 'win32';
  } catch (_) {
    el.hidden = true;
  }
}

/**
 * Called whenever we enter a new step.  Handles auto-running steps and
 * any setup that needs to happen when the step becomes visible.
 */
function onStepEnter(stepId) {
  // Any success screen marks a successful end-of-flow for a PIN-bearing
  // pathway — drop every cached PIN immediately so they can't be recovered
  // from form fields or the formData object.
  if (stepId.startsWith('success-')) {
    clearAllPinState();
  }

  switch (stepId) {
    case 'deps':
      updateDepsAdminCallout();
      runDeps();
      break;
    case 'gpg-agent':      runGpgAgent();       break;
    case 'set-attrs':      runSetAttrs();       break;
    case 'gen-key':        runGenKey();         break;
    case 'touch-policy':   runTouchPolicy();    break;
    case 'change-pins':    runChangePins();     break;
    case 'change-pin-run': runChangePinRun();   break;
    case 'unblock-pin-run': runUnblockPinRun(); break;
    case 'import-stub':    runImportStub();     break;
    case 'test-sign':      runTestSign();       break;
    case 'detect-key':
      // Reset detect state when re-entering
      yubiKeyFound = false;
      $('detect-result').textContent = '';
      $('detect-result').className = '';
      $('detected-devices') && ($('detected-devices').textContent = '');
      updateNav('detect-key');
      break;
    case 'reset-key':
      // Ensure output panel is hidden until user clicks "Reset YubiKey"
      $('reset-output').style.display = 'none';
      $('reset-status').style.display = 'none';
      break;
    default: break;
  }
}

// ─── Auto-step runners ───────────────────────────────────────────────────────

/**
 * Generic runner for steps that call a single async setupAPI function.
 * Wires up the output panel, calls the function, then enables Continue.
 */
async function runAutoStep({ outputId, statusId, statusTextId, apiCall, stepId }) {
  const outputEl = $(outputId);
  activeOutput = outputEl;
  outputEl.innerHTML = '';

  setStepStatus(statusId, statusTextId, 'running', 'Running...');
  $('btn-back').style.display = 'none';
  $('btn-next').disabled = true;
  window.setupAPI.setCloseable(false); // lock close while the operation runs

  try {
    await apiCall();
    setStepStatus(statusId, statusTextId, 'success', 'Done');
    $('btn-next').disabled = false;
    $('btn-next').textContent = 'Continue';
    window.setupAPI.setCloseable(true); // operation finished — safe to close
  } catch (err) {
    const msg = (err && err.message) ? err.message : String(err);
    setStepStatus(statusId, statusTextId, 'error', 'Failed — see details below');
    appendOutput(msg, 'error');
    // Mark button as a Retry — the global click listener checks this flag
    // before calling goNext(), so it defers entirely to the onclick handler.
    $('btn-next').disabled = false;
    $('btn-next').textContent = 'Retry';
    $('btn-next').className = 'nav-btn danger';
    $('btn-next').dataset.retry = 'true';
    window.setupAPI.setCloseable(true);
    $('btn-next').onclick = () => {
      delete $('btn-next').dataset.retry;
      $('btn-next').onclick = null;
      $('btn-next').className = 'nav-btn';
      outputEl.innerHTML = '';
      // Reset the status icon's inline colour set by the error branch so
      // the next setStepStatus('running', …) call shows the spinner in its
      // normal style rather than red.
      const iconEl = $(statusId) && $(statusId).querySelector('.status-icon');
      if (iconEl) iconEl.style.color = '';
      onStepEnter(stepId);
      updateNav(stepId);
    };
  }
}

function runDeps() {
  runAutoStep({
    outputId:     'deps-output',
    statusId:     'deps-status',
    statusTextId: 'deps-status-text',
    stepId:       'deps',
    apiCall:      () => invokeAPI(window.setupAPI.installDeps()),
  }).catch((err) => console.error('[runDeps] unexpected:', err));
}

function runGpgAgent() {
  runAutoStep({
    outputId:     'gpgagent-output',
    statusId:     'gpgagent-status',
    statusTextId: 'gpgagent-status-text',
    stepId:       'gpg-agent',
    apiCall:      () => invokeAPI(window.setupAPI.configureGpgAgent()),
  }).catch((err) => console.error('[runGpgAgent] unexpected:', err));
}

function runSetAttrs() {
  runAutoStep({
    outputId:     'setattrs-output',
    statusId:     'setattrs-status',
    statusTextId: 'setattrs-status-text',
    stepId:       'set-attrs',
    apiCall:      () => invokeAPI(window.setupAPI.setKeyAttributes()),
  }).catch((err) => console.error('[runSetAttrs] unexpected:', err));
}

function runGenKey() {
  runAutoStep({
    outputId:     'genkey-output',
    statusId:     'genkey-status',
    statusTextId: 'genkey-status-text',
    stepId:       'gen-key',
    apiCall:      () => invokeAPI(window.setupAPI.generateKey(formData.name, formData.email)),
  }).catch((err) => console.error('[runGenKey] unexpected:', err));
}

function runTouchPolicy() {
  runAutoStep({
    outputId:     'touch-output',
    statusId:     'touch-status',
    statusTextId: 'touch-status-text',
    stepId:       'touch-policy',
    apiCall:      () => invokeAPI(window.setupAPI.setTouchPolicy()),
  }).catch((err) => console.error('[runTouchPolicy] unexpected:', err));
}

function runImportStub() {
  // The card stub registration (gpg --card-status) runs silently in the
  // background.  The user always needs to import their public key file on a
  // new machine, so we show that as the only visible action from the start.
  const outputEl  = $('import-output');
  const filePanel = $('import-file-fallback');
  const fileBtnEl = $('btn-import-file');
  activeOutput = outputEl;

  outputEl.innerHTML = '';
  if (filePanel) filePanel.style.display = 'none';

  setStepStatus('import-status', 'import-status-text', 'running', 'Registering YubiKey...');
  $('btn-back').style.display = 'none';
  $('btn-next').disabled = true;
  $('btn-next').textContent = 'Continue';
  $('btn-next').className = 'nav-btn';
  window.setupAPI.setCloseable(false);

  // Run card-status in the background; reveal the import panel when done
  // regardless of whether the public key was already present.
  invokeAPI(window.setupAPI.importCardStub()).then(({ publicKeyPresent } = {}) => {
    if (publicKeyPresent) {
      // Edge case: key already in keyring on this machine — nothing more needed.
      setStepStatus('import-status', 'import-status-text', 'success', 'Done');
      $('btn-next').disabled = false;
      window.setupAPI.setCloseable(true);
      return;
    }

    // Normal case: YubiKey registered, public key import required.
    setStepStatus('import-status', 'import-status-text', 'running', 'Waiting for public key file...');
    if (filePanel) filePanel.style.display = 'block';
    window.setupAPI.setCloseable(true);

    if (fileBtnEl) {
      fileBtnEl.disabled = false;
      fileBtnEl.textContent = 'Browse for Public Key File (.asc)';
      fileBtnEl.onclick = () => {
        fileBtnEl.disabled = true;
        fileBtnEl.textContent = 'Importing...';

        invokeAPI(window.setupAPI.importPublicKeyFile()).then((result) => {
          // User dismissed the dialog without choosing a file — re-enable the button.
          if (result && result.canceled) {
            fileBtnEl.disabled = false;
            fileBtnEl.textContent = 'Browse for Public Key File (.asc)';
            return;
          }
          if (filePanel) filePanel.style.display = 'none';
          setStepStatus('import-status', 'import-status-text', 'success', 'Done');
          $('btn-next').disabled = false;
          $('btn-next').onclick = null;
          window.setupAPI.setCloseable(true);
        }).catch((fileErr) => {
          const msg = (fileErr && fileErr.message) ? fileErr.message : String(fileErr);
          appendOutput(`Import failed: ${msg}`, 'error');
          fileBtnEl.disabled = false;
          fileBtnEl.textContent = 'Browse for Public Key File (.asc)';
        });
      };
    }

  }).catch((err) => {
    // gpg --card-status itself failed — genuine error, show with retry.
    const msg = (err && err.message) ? err.message : String(err);
    setStepStatus('import-status', 'import-status-text', 'error', `Failed: ${msg}`);
    appendOutput(`ERROR: ${msg}`, 'error');
    $('btn-next').disabled = false;
    $('btn-next').textContent = 'Retry';
    $('btn-next').className = 'nav-btn danger';
    $('btn-next').dataset.retry = 'true';
    $('btn-next').onclick = () => {
      delete $('btn-next').dataset.retry;
      $('btn-next').onclick = null;
      $('btn-next').className = 'nav-btn';
      // Reset the icon colour applied by the error branch (see runAutoStep).
      const iconEl = $('import-status') && $('import-status').querySelector('.status-icon');
      if (iconEl) iconEl.style.color = '';
      onStepEnter('import-stub');
      updateNav('import-stub');
    };
    window.setupAPI.setCloseable(true);
  });
}

/**
 * Used by the new-key pathway: change factory default PINs to the
 * user's chosen PINs collected in the user-info step.
 *
 * The factory defaults are filled in by the main process (see
 * setup-handler.js `changeDefaultPinsToUserChoice`) so the renderer never
 * touches them — keeping the defaults out of renderer memory and off the
 * IPC wire.
 */
function runChangePins() {
  runAutoStep({
    outputId:     'changepins-output',
    statusId:     'changepins-status',
    statusTextId: 'changepins-status-text',
    stepId:       'change-pins',
    apiCall:      () => invokeAPI(window.setupAPI.changeDefaultPins(
      formData.userPin,
      formData.adminPin,
    )),
  }).catch((err) => console.error('[runChangePins] unexpected:', err));
}

/**
 * Used by the standalone change-pin pathway: change both PINs from
 * the user's current values to the new values they chose.
 */
function runChangePinRun() {
  runAutoStep({
    outputId:     'changepinrun-output',
    statusId:     'changepinrun-status',
    statusTextId: 'changepinrun-status-text',
    stepId:       'change-pin-run',
    apiCall:      () => invokeAPI(window.setupAPI.changePins(
      formData.currentUserPin,
      formData.currentAdminPin,
      formData.newUserPin,
      formData.newAdminPin,
    )),
  }).catch((err) => console.error('[runChangePinRun] unexpected:', err));
}

/**
 * Used by the unblock-pin pathway: unblock a blocked User PIN using
 * the Admin PIN and set a new User PIN.
 */
function runUnblockPinRun() {
  runAutoStep({
    outputId:     'unblockpinrun-output',
    statusId:     'unblockpinrun-status',
    statusTextId: 'unblockpinrun-status-text',
    stepId:       'unblock-pin-run',
    apiCall:      () => invokeAPI(window.setupAPI.unblockPin(
      formData.unblockAdminPin,
      formData.unblockNewUserPin,
    )),
  }).catch((err) => console.error('[runUnblockPinRun] unexpected:', err));
}

function runTestSign() {
  // Update the inline PIN hint to show the user's chosen PIN (or a generic
  // message for the migrate / change-pin / unblock-pin pathways where the
  // PIN is already set and known only to the user).
  const hintEl = $('testsign-pin-hint');
  if (hintEl) {
    // Never reveal the PIN value in the UI — just tell the user which PIN to use.
    hintEl.textContent = 'your User PIN';
  }

  runAutoStep({
    outputId:     'testsign-output',
    statusId:     'testsign-status',
    statusTextId: 'testsign-status-text',
    stepId:       'test-sign',
    apiCall:      async () => {
      // Pass the collected email (if any) so GPG signs with the YubiKey's key
      // specifically.  For the migrate pathway formData.email is '' — testSigning
      // treats a falsy value as "use GPG's default key".
      const result = await invokeAPI(window.setupAPI.testSigning(formData.email || null));
      if (!result || !result.success) {
        throw new Error((result && result.error) || 'Signing failed');
      }
    },
  }).catch((err) => console.error('[runTestSign] unexpected:', err));
}

// ─── Detect YubiKey ──────────────────────────────────────────────────────────

async function runDetect() {
  const resultEl  = $('detect-result');
  const nextBtn   = $('btn-next');
  const detectBtn = nextBtn; // same button

  detectBtn.disabled = true;
  detectBtn.textContent = 'Detecting...';
  resultEl.textContent = '';
  resultEl.className = '';
  window.setupAPI.setCloseable(false);

  // For the change-pin / unblock-pin pathways we skip the 'deps' and
  // 'gpg-agent' steps (those flows assume the user already has a working
  // YubiKey setup).  Do a silent prerequisite check here so we can give a
  // helpful pointer instead of letting `ykman` fail with a cryptic error
  // deep inside the run step.
  if (currentPathway === 'change-pin' || currentPathway === 'unblock-pin') {
    try {
      const deps = await invokeAPI(window.setupAPI.checkDeps());
      if (!deps || !deps.gpg || !deps.ykman) {
        const missing = [];
        if (!deps || !deps.gpg)   missing.push('GPG');
        if (!deps || !deps.ykman) missing.push('YubiKey Manager (ykman)');
        yubiKeyFound = false;
        resultEl.className = 'not-found';
        // Build the message with DOM APIs to avoid innerHTML and its implicit
        // XSS surface, even though the values here are static strings.
        resultEl.textContent = '';
        const boldLabel = document.createElement('strong');
        boldLabel.textContent = 'Missing required tools:';
        const missingText = document.createTextNode(` ${missing.join(', ')}.`);
        const br = document.createElement('br');
        const runText = document.createTextNode('Run ');
        const boldSetup = document.createElement('strong');
        boldSetup.textContent = 'New YubiKey Setup';
        const trailingText = document.createTextNode(
          ' from the welcome screen first — it installs everything you need.'
        );
        resultEl.append(boldLabel, missingText, br, runText, boldSetup, trailingText);
        detectBtn.textContent = 'Detect YubiKey';
        detectBtn.disabled = false;
        window.setupAPI.setCloseable(true);
        return;
      }
    } catch (_) {
      // checkDeps shouldn't fail with safeHandle, but if it does we fall
      // through to the normal detect path — the worse error is still
      // recoverable.
    }
  }

  try {
    const result = await invokeAPI(window.setupAPI.detectYubiKey());

    if (result.detected && result.devices.length > 1) {
      // Multiple keys — cannot safely proceed; user must remove the extras
      yubiKeyFound = false;
      resultEl.className = 'not-found';
      // Build the message with DOM APIs — avoids innerHTML entirely.
      resultEl.textContent = '';
      const boldMulti = document.createElement('strong');
      boldMulti.style.color = '#ffca28';
      boldMulti.textContent = `Multiple YubiKeys detected (${result.devices.length})`;
      const brMulti = document.createElement('br');
      const multiText = document.createTextNode(
        'Please unplug all but the one you want to set up, then try again.'
      );
      resultEl.append(boldMulti, brMulti, multiText);

      const devBox = document.createElement('div');
      devBox.id = 'detected-devices';
      devBox.textContent = result.devices.join('\n');
      resultEl.appendChild(devBox);

      detectBtn.textContent = 'Detect YubiKey';
      detectBtn.disabled = false;
      window.setupAPI.setCloseable(true);

    } else if (result.detected) {
      yubiKeyFound = true;
      resultEl.className = 'found';
      resultEl.textContent = 'YubiKey detected!';

      // Show device info
      if (result.devices && result.devices.length) {
        const devBox = document.createElement('div');
        devBox.id = 'detected-devices';
        devBox.textContent = result.devices.join('\n');
        resultEl.appendChild(devBox);
      }

      // Button transitions to Continue — click handler checks yubiKeyFound
      detectBtn.textContent = 'Continue';
      detectBtn.disabled = false;
      window.setupAPI.setCloseable(true);

    } else {
      yubiKeyFound = false;
      resultEl.className = 'not-found';
      resultEl.textContent = result.error
        ? `Detection failed: ${result.error}`
        : 'No YubiKey found. Make sure it is fully inserted and try again.';

      detectBtn.textContent = 'Detect YubiKey';
      detectBtn.disabled = false;
      window.setupAPI.setCloseable(true);
    }
  } catch (err) {
    yubiKeyFound = false;
    resultEl.className = 'not-found';
    const msg = (err && err.message) ? err.message : String(err);
    resultEl.textContent = `Error: ${msg}`;
    detectBtn.textContent = 'Detect YubiKey';
    detectBtn.disabled = false;
    window.setupAPI.setCloseable(true);
  }
}

// ─── Reset YubiKey (confirm → run) ───────────────────────────────────────────

async function runReset() {
  // Show output panel and switch to running state
  $('reset-output').style.display = 'block';
  $('reset-status').style.display = 'flex';
  activeOutput = $('reset-output');

  $('btn-next').disabled = true;
  $('btn-next').textContent = 'Resetting...';
  $('btn-next').className = 'nav-btn';
  $('btn-back').style.display = 'none';
  window.setupAPI.setCloseable(false);

  setStepStatus('reset-status', 'reset-status-text', 'running', 'Resetting...');

  try {
    await invokeAPI(window.setupAPI.resetOpenPGP());
    setStepStatus('reset-status', 'reset-status-text', 'success', 'Reset complete');
    $('btn-next').textContent = 'Continue';
    $('btn-next').disabled = false;
    $('btn-next').className = 'nav-btn';
    window.setupAPI.setCloseable(true);
  } catch (err) {
    const msg = (err && err.message) ? err.message : String(err);
    setStepStatus('reset-status', 'reset-status-text', 'error', `Failed: ${msg}`);
    appendOutput(`ERROR: ${msg}`, 'error');
    $('btn-next').textContent = 'Retry';
    $('btn-next').disabled = false;
    $('btn-next').className = 'nav-btn danger';
    window.setupAPI.setCloseable(true);
  }
}

// ─── User info form validation ────────────────────────────────────────────────

function validateUserInfo() {
  let valid = true;

  const name  = $('input-name').value.trim();
  const email = $('input-email').value.trim();
  const emailRe = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  // Reject ASCII control chars (including newlines from pasted clipboards)
  // and "<"/">" which GPG reserves for user-ID syntax.  Mirrors the
  // assertion in setup-handler.js so the user gets an inline error rather
  // than a cryptic IPC failure later in the wizard.
  const nameInvalidRe = /[\x00-\x1F\x7F<>]/;

  const nameGroup  = $('group-name');
  const emailGroup = $('group-email');
  const nameErrEl  = $('err-name');

  if (!name) {
    nameErrEl.textContent = 'Please enter your full name.';
    nameGroup.classList.add('has-error');
    valid = false;
  } else if (nameInvalidRe.test(name)) {
    nameErrEl.textContent = 'Name contains invalid characters (newlines or < > are not allowed).';
    nameGroup.classList.add('has-error');
    valid = false;
  } else {
    nameGroup.classList.remove('has-error');
  }

  if (!emailRe.test(email)) {
    emailGroup.classList.add('has-error');
    valid = false;
  } else {
    emailGroup.classList.remove('has-error');
  }

  // Helper: a PIN passes basic length checks if it's between min and max
  // characters inclusive.  Returns true when the value is OUT OF range
  // (i.e. the form group should be flagged with .has-error).
  const outOfRange = (val, min) => val.length < min || val.length > PIN_MAX_LEN;

  // User PIN — min 6, max 127 characters
  const userPin        = $('input-user-pin').value;
  const userPinConfirm = $('input-user-pin-confirm').value;
  const userPinGroup   = $('group-user-pin');
  const userPinConfirmGroup = $('group-user-pin-confirm');
  const userPinErr     = $('err-user-pin');

  if (outOfRange(userPin, USER_PIN_MIN_LEN)) {
    if (userPinErr) {
      userPinErr.textContent = userPin.length > PIN_MAX_LEN
        ? `User PIN must be at most ${PIN_MAX_LEN} characters.`
        : `User PIN must be at least ${USER_PIN_MIN_LEN} characters.`;
    }
    userPinGroup.classList.add('has-error');
    valid = false;
  } else {
    userPinGroup.classList.remove('has-error');
  }

  if (userPin !== userPinConfirm) {
    userPinConfirmGroup.classList.add('has-error');
    valid = false;
  } else {
    userPinConfirmGroup.classList.remove('has-error');
  }

  // Admin PIN — min 8, max 127 characters
  const adminPin        = $('input-admin-pin').value;
  const adminPinConfirm = $('input-admin-pin-confirm').value;
  const adminPinGroup   = $('group-admin-pin');
  const adminPinConfirmGroup = $('group-admin-pin-confirm');
  const adminPinErr     = $('err-admin-pin');

  if (outOfRange(adminPin, ADMIN_PIN_MIN_LEN)) {
    if (adminPinErr) {
      adminPinErr.textContent = adminPin.length > PIN_MAX_LEN
        ? `Admin PIN must be at most ${PIN_MAX_LEN} characters.`
        : `Admin PIN must be at least ${ADMIN_PIN_MIN_LEN} characters.`;
    }
    adminPinGroup.classList.add('has-error');
    valid = false;
  } else {
    adminPinGroup.classList.remove('has-error');
  }

  if (adminPin !== adminPinConfirm) {
    adminPinConfirmGroup.classList.add('has-error');
    valid = false;
  } else {
    adminPinConfirmGroup.classList.remove('has-error');
  }

  if (valid) {
    formData.name     = name;
    formData.email    = email;
    formData.userPin  = userPin;
    formData.adminPin = adminPin;
  }

  return valid;
}

/**
 * Validate the change-pin-form step fields.
 * Collects: currentUserPin, currentAdminPin, newUserPin, newAdminPin.
 */
function validateChangePinForm() {
  let valid = true;

  const curUserPin    = $('input-cur-user-pin').value;
  const newUserPin    = $('input-new-user-pin').value;
  const newUserPinC   = $('input-new-user-pin-confirm').value;
  const curAdminPin   = $('input-cur-admin-pin').value;
  const newAdminPin   = $('input-new-admin-pin').value;
  const newAdminPinC  = $('input-new-admin-pin-confirm').value;

  // Apply the YubiKey hardware minimum AND the OpenPGP 127-byte maximum to
  // every field — anything outside that range is rejected by the card and
  // would consume a retry from the 3-strike Admin PIN limit, so we catch it
  // client-side with a friendlier message.
  const outOfRange = (val, min) => val.length < min || val.length > PIN_MAX_LEN;
  const groups = {
    'group-cur-user-pin':          outOfRange(curUserPin,  USER_PIN_MIN_LEN),
    'group-new-user-pin':          outOfRange(newUserPin,  USER_PIN_MIN_LEN),
    'group-new-user-pin-confirm':  newUserPin !== newUserPinC,
    'group-cur-admin-pin':         outOfRange(curAdminPin, ADMIN_PIN_MIN_LEN),
    'group-new-admin-pin':         outOfRange(newAdminPin, ADMIN_PIN_MIN_LEN),
    'group-new-admin-pin-confirm': newAdminPin !== newAdminPinC,
  };

  for (const [id, hasError] of Object.entries(groups)) {
    const el = $(id);
    if (!el) continue;
    if (hasError) { el.classList.add('has-error'); valid = false; }
    else          { el.classList.remove('has-error'); }
  }

  if (valid) {
    formData.currentUserPin  = curUserPin;
    formData.currentAdminPin = curAdminPin;
    formData.newUserPin      = newUserPin;
    formData.newAdminPin     = newAdminPin;
  }

  return valid;
}

/**
 * Validate the unblock-pin-form step fields.
 * Collects: unblockAdminPin, unblockNewUserPin.
 */
function validateUnblockPinForm() {
  let valid = true;

  const adminPin   = $('input-unblock-admin-pin').value;
  const newUserPin = $('input-unblock-new-user-pin').value;
  const newUserPinC = $('input-unblock-new-user-pin-confirm').value;

  // YubiKey Admin PIN is always ≥8 chars in normal use; reject shorter or
  // longer values client-side instead of letting ykman fail with a less
  // helpful error and consuming a retry from the 3-strike limit.
  const outOfRange = (val, min) => val.length < min || val.length > PIN_MAX_LEN;
  const groups = {
    'group-unblock-admin-pin':             outOfRange(adminPin,   ADMIN_PIN_MIN_LEN),
    'group-unblock-new-user-pin':          outOfRange(newUserPin, USER_PIN_MIN_LEN),
    'group-unblock-new-user-pin-confirm':  newUserPin !== newUserPinC,
  };

  for (const [id, hasError] of Object.entries(groups)) {
    const el = $(id);
    if (!el) continue;
    if (hasError) { el.classList.add('has-error'); valid = false; }
    else          { el.classList.remove('has-error'); }
  }

  if (valid) {
    formData.unblockAdminPin    = adminPin;
    formData.unblockNewUserPin  = newUserPin;
  }

  return valid;
}

// ─── Default-PIN advisory warnings ───────────────────────────────────────────
//
// YubiKey factory defaults: User PIN = "123456", Admin PIN = "12345678".
// Entering a default PIN is permitted but triggers a visible advisory warning.
// Warnings are driven by real-time input/change events so they appear as the
// user types rather than only on form submission.

const DEFAULT_USER_PIN_VALUE  = '123456';
const DEFAULT_ADMIN_PIN_VALUE = '12345678';

/**
 * Wire up real-time default-PIN advisory warnings on every PIN input field
 * across all three PIN-related wizard steps.  Safe to call once at init time
 * since all step DOM nodes exist even when not visible.
 */
function setupDefaultPinWarnings() {
  // Each entry maps an input field to its warning div and the default value to compare.
  // "current" PIN fields get a softer message (user IS changing the default — good);
  // "new" PIN fields get a stronger message (user is choosing the default — bad).
  const rules = [
    // ── user-info step ────────────────────────────────────────────────────
    { inputId: 'input-user-pin',              warnId: 'warn-user-pin-default',              defaultVal: DEFAULT_USER_PIN_VALUE  },
    { inputId: 'input-admin-pin',             warnId: 'warn-admin-pin-default',             defaultVal: DEFAULT_ADMIN_PIN_VALUE },

    // ── change-pin-form step — current PINs ───────────────────────────────
    { inputId: 'input-cur-user-pin',          warnId: 'warn-cur-user-pin-default',          defaultVal: DEFAULT_USER_PIN_VALUE  },
    { inputId: 'input-cur-admin-pin',         warnId: 'warn-cur-admin-pin-default',         defaultVal: DEFAULT_ADMIN_PIN_VALUE },

    // ── change-pin-form step — new PINs ───────────────────────────────────
    { inputId: 'input-new-user-pin',          warnId: 'warn-new-user-pin-default',          defaultVal: DEFAULT_USER_PIN_VALUE  },
    { inputId: 'input-new-admin-pin',         warnId: 'warn-new-admin-pin-default',         defaultVal: DEFAULT_ADMIN_PIN_VALUE },

    // ── unblock-pin-form step ─────────────────────────────────────────────
    { inputId: 'input-unblock-admin-pin',     warnId: 'warn-unblock-admin-pin-default',     defaultVal: DEFAULT_ADMIN_PIN_VALUE },
    { inputId: 'input-unblock-new-user-pin',  warnId: 'warn-unblock-new-user-pin-default',  defaultVal: DEFAULT_USER_PIN_VALUE  },
  ];

  for (const { inputId, warnId, defaultVal } of rules) {
    const inputEl = $(inputId);
    const warnEl  = $(warnId);
    if (!inputEl || !warnEl) continue;

    // Toggle warning visibility whenever the value changes (covers typing and paste).
    const check = () => {
      warnEl.classList.toggle('visible', inputEl.value === defaultVal);
    };

    inputEl.addEventListener('input',  check);
    inputEl.addEventListener('change', check);
  }
}

// ─── Navigation button handler ────────────────────────────────────────────────

$('btn-next').addEventListener('click', () => {
  // If a Retry onclick handler is installed, it fires after this listener
  // (addEventListener registers before onclick in our load order). Bail out
  // here so the onclick can re-run the step without also calling goNext().
  if ($('btn-next').dataset.retry) return;

  const stepId = steps[currentIdx];

  if (stepId === 'detect-key') {
    // If detection already succeeded this visit, treat the button as Continue
    if (yubiKeyFound) { goNext(); return; }
    runDetect();
    return;
  }
  if (stepId === 'reset-key') {
    const alreadyRunning = $('reset-output').style.display !== 'none';
    if (!alreadyRunning) { runReset(); return; }
    goNext(); return;
  }
  if (stepId === 'user-info') {
    if (!validateUserInfo()) return;
    goNext(); return;
  }
  if (stepId === 'change-pin-form') {
    if (!validateChangePinForm()) return;
    goNext(); return;
  }
  if (stepId === 'unblock-pin-form') {
    if (!validateUnblockPinForm()) return;
    goNext(); return;
  }
  if (stepId.startsWith('success-')) { window.close(); return; }

  goNext();
});

$('btn-back').addEventListener('click', () => {
  goBack();
});

// ─── Pathway card clicks ──────────────────────────────────────────────────────

document.querySelectorAll('.pathway-card').forEach(card => {
  card.addEventListener('click', () => {
    const pathway = card.getAttribute('data-pathway');
    if (!PATHWAYS[pathway]) return;

    currentPathway = pathway;
    steps = PATHWAYS[pathway];
    currentIdx = 0;
    yubiKeyFound = false;
    formData = freshFormData();

    goToStep(0);
  });
});

// ─── Progress event listener ──────────────────────────────────────────────────
// Registered once; routes to whichever output panel is currently active.

window.setupAPI.onProgress((data) => {
  appendOutput(data.message, data.type);
});

// ─── Init ─────────────────────────────────────────────────────────────────────

/** Start a pathway directly, bypassing the welcome screen. */
function startPathway(pathway) {
  if (!PATHWAYS[pathway]) return;
  currentPathway = pathway;
  steps = PATHWAYS[pathway];
  currentIdx = 0;
  yubiKeyFound = false;
  formData = freshFormData();
  document.title = PATHWAY_TITLES[pathway] || 'PGP Key Setup';
  goToStep(0);
}

// Check if a specific pathway was requested via URL hash (set by main.js when
// opening the wizard from the tray or menu bar for a specific operation).
const hashPathway = window.location.hash.replace('#', '');
if (PATHWAYS[hashPathway]) {
  startPathway(hashPathway);
} else {
  showStep('welcome');
  updateProgress();
  updateNav('welcome');
}

// Handle live pathway navigation when the wizard window is already open and
// the user selects a different operation from the tray or menu bar.
window.setupAPI.onNavigatePathway((pathway) => {
  if (!PATHWAYS[pathway]) return;
  startPathway(pathway);
});

// Wire up default-PIN advisory warnings on all PIN input fields.
// Called once here; the listeners remain active for the lifetime of the window.
setupDefaultPinWarnings();

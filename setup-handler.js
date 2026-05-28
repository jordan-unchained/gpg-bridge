/**
 * setup-handler.js
 *
 * Main-process module for all GPG / YubiKey setup operations invoked
 * by the in-app setup wizard (setup.html / setup.js).
 *
 * Every exported function that runs a long operation accepts a
 * `sendProgress(message, type)` callback so callers can stream output
 * back to the renderer.  `type` is one of:
 *   'info'    – neutral status line
 *   'output'  – raw command output
 *   'success' – step completed successfully
 *   'warning' – non-fatal heads-up
 *   'error'   – failure detail
 */

'use strict';

const { execFile, spawn } = require('child_process');
const fs   = require('fs').promises;
const path = require('path');
const os   = require('os');

const IS_MAC   = process.platform === 'darwin';
const IS_WIN   = process.platform === 'win32';
const IS_LINUX = process.platform === 'linux';

// Default YubiKey OpenPGP PINs immediately after a factory / force reset
const DEFAULT_ADMIN_PIN = '12345678';
const DEFAULT_USER_PIN  = '123456';

// ─── Timeouts / settle delays ────────────────────────────────────────────────
// Promoted from inline magic numbers so the durations are visible at the top
// of the file and so the rationale for each value lives next to its constant.

// execFile default timeout — most ykman/gpg list operations complete in <1s,
// but `brew install` shell-outs and PIN-prompted ykman calls can take longer.
// 30 s is well above worst-case for non-network ops; network installs use
// runStreaming which has no timeout (the user can watch progress instead).
const EXEC_TIMEOUT_MS = 30_000;

// Bounded waits for the loopback-driven gpg state machines.  Key generation
// is the slow one — Ed25519 keygen on YubiKey 5 takes ~5–15 s but the user
// may also need to physically touch the card if a previous touch policy
// applied; 3 min covers worst-case retry.
const SET_ATTR_TIMEOUT_MS = 120_000;
const KEY_GEN_TIMEOUT_MS  = 180_000;

// Settle delays after killing scdaemon/gpg-agent.  The OS CCID/USB layer
// needs a moment to fully release the reader before the next scdaemon spawn
// can grab it; without this we get "card not present" intermittently.
const POST_AGENT_RELOAD_SETTLE_MS = 800;
// scdaemon-only kill keeps gpg-agent (and its pinentry connection) warm.
// A full gpg-agent kill on Windows often delays the PIN dialog by 30–60 s.
const POST_SCDAEMON_RELOAD_SETTLE_MS = 400;
const RETRY_SETTLE_MS             = 1200;

// YubiKey PIN constraints.  Min lengths are enforced by the hardware;
// max length comes from the OpenPGP applet (127 bytes per ISO 7816-4).
const USER_PIN_MIN_LEN  = 6;
const ADMIN_PIN_MIN_LEN = 8;
const PIN_MAX_LEN       = 127;

// ─── Internal helpers ────────────────────────────────────────────────────────

// Memoised tool path lookups.  `findInPath` shells out to `which` / `where`
// which is cheap but not free, and the wizard touches the same binaries
// (gpg, ykman, brew, gpg-connect-agent) repeatedly across steps.  Caching
// is safe because the binary location does not change inside a session;
// `autoInstallDependencies` invalidates the cache after a successful
// install so subsequent lookups pick up the freshly installed path.
const _pathCache = {
  gpg:               undefined,
  ykman:             undefined,
  brew:              undefined,
  gpgconf:           undefined,
  gpgConnectAgent:   undefined,
  pinentry:          undefined,
  // Resolved GPG home directory (where gpg.conf / gpg-agent.conf live).
  // Cached because we look it up once at the start of configureGpgAgent
  // and the value cannot change inside a single app session.
  gnupgHome:         undefined,
};
function _invalidatePathCache() {
  for (const k of Object.keys(_pathCache)) _pathCache[k] = undefined;
}

/**
 * Promisified execFile with a 30-second timeout.
 * Rejects with { error, stdout, stderr } on non-zero exit.
 */
function execPromise(command, args = [], opts = {}) {
  return new Promise((resolve, reject) => {
    execFile(command, args, { timeout: EXEC_TIMEOUT_MS, ...opts }, (error, stdout, stderr) => {
      if (error) reject({ error, stdout, stderr });
      else resolve({ stdout, stderr });
    });
  });
}

/**
 * Return the first path in the list that exists AND is executable by the
 * current user.  Using F_OK alone (existence only) can return a non-executable
 * file at a well-known location (e.g. an old broken `/usr/local/bin/gpg`
 * leftover after an uninstall), which then fails downstream at spawn() with
 * an EACCES that the user can't easily diagnose.
 *
 * On Windows the X_OK bit is not meaningful — every file with a recognised
 * extension is considered executable — so we fall back to F_OK there.
 */
async function probeFirst(...candidates) {
  const mode = IS_WIN ? fs.constants.F_OK : fs.constants.X_OK;
  for (const p of candidates) {
    if (!p) continue;
    try { await fs.access(p, mode); return p; } catch (_) {}
  }
  return null;
}

/** Ask the shell where a command lives (`which` / `where`). */
async function findInPath(cmd) {
  try {
    const whichCmd = IS_WIN ? 'where' : 'which';
    const { stdout } = await execPromise(whichCmd, [cmd]);
    const first = stdout.trim().split(/\r?\n/)[0].trim();
    return first || null;
  } catch (_) {
    return null;
  }
}

async function findGpgPath() {
  if (_pathCache.gpg !== undefined) return _pathCache.gpg;
  const resolved = (await findInPath('gpg')) || await probeFirst(
    '/opt/homebrew/bin/gpg',
    '/usr/local/bin/gpg',
    '/usr/bin/gpg',
    '/opt/local/bin/gpg',
    '/snap/bin/gpg',
    IS_WIN && 'C:\\Program Files\\GnuPG\\bin\\gpg.exe',
    IS_WIN && 'C:\\Program Files (x86)\\GnuPG\\bin\\gpg.exe',
    IS_WIN && process.env.ProgramFiles && `${process.env.ProgramFiles}\\GnuPG\\bin\\gpg.exe`,
  );
  _pathCache.gpg = resolved;
  return resolved;
}

async function findYkmanPath() {
  if (_pathCache.ykman !== undefined) return _pathCache.ykman;
  const resolved = (await findInPath('ykman')) || await probeFirst(
    '/opt/homebrew/bin/ykman',
    '/usr/local/bin/ykman',
    '/usr/bin/ykman',
    IS_WIN && 'C:\\Program Files\\Yubico\\YubiKey Manager\\ykman.exe',
    IS_WIN && 'C:\\Program Files (x86)\\Yubico\\YubiKey Manager\\ykman.exe',
    IS_WIN && process.env.ProgramFiles && `${process.env.ProgramFiles}\\Yubico\\YubiKey Manager\\ykman.exe`,
  );
  _pathCache.ykman = resolved;
  return resolved;
}

async function findBrewPath() {
  if (!IS_MAC) return null;
  if (_pathCache.brew !== undefined) return _pathCache.brew;
  const resolved = await probeFirst('/opt/homebrew/bin/brew', '/usr/local/bin/brew');
  _pathCache.brew = resolved;
  return resolved;
}

async function findGpgConfPath() {
  if (_pathCache.gpgconf !== undefined) return _pathCache.gpgconf;
  const resolved = (await findInPath('gpgconf')) || await probeFirst(
    '/opt/homebrew/bin/gpgconf',
    '/usr/local/bin/gpgconf',
    '/usr/bin/gpgconf',
    IS_WIN && 'C:\\Program Files\\GnuPG\\bin\\gpgconf.exe',
    IS_WIN && 'C:\\Program Files (x86)\\GnuPG\\bin\\gpgconf.exe',
  );
  _pathCache.gpgconf = resolved;
  return resolved;
}

async function findGpgConnectAgentPath() {
  if (_pathCache.gpgConnectAgent !== undefined) return _pathCache.gpgConnectAgent;
  const resolved = (await findInPath('gpg-connect-agent')) || await probeFirst(
    '/opt/homebrew/bin/gpg-connect-agent',
    '/usr/local/bin/gpg-connect-agent',
    '/usr/bin/gpg-connect-agent',
    IS_WIN && 'C:\\Program Files\\GnuPG\\bin\\gpg-connect-agent.exe',
    IS_WIN && 'C:\\Program Files (x86)\\GnuPG\\bin\\gpg-connect-agent.exe',
  );
  _pathCache.gpgConnectAgent = resolved;
  return resolved;
}

/**
 * gpg-agent.conf pinentry-program line.  Quote paths that contain spaces
 * (standard on Windows under Program Files).
 */
function gpgAgentPinentryLine(pinentryPath) {
  if (/[\s"]/.test(pinentryPath)) {
    const escaped = pinentryPath.replace(/"/g, '\\"');
    return `pinentry-program "${escaped}"`;
  }
  return `pinentry-program ${pinentryPath}`;
}

/**
 * Resolve the directory where GPG keeps its configuration files
 * (gpg.conf, gpg-agent.conf, etc.).  This is platform-specific:
 *
 *   - Unix:    ~/.gnupg                        (overridable via $GNUPGHOME)
 *   - Windows: %APPDATA%\gnupg                 (overridable via $GNUPGHOME)
 *
 * Hard-coding ~/.gnupg on Windows was a silent bug: the wizard's
 * gpg-agent.conf landed in C:\Users\<name>\.gnupg\ while GPG itself was
 * reading from C:\Users\<name>\AppData\Roaming\gnupg\, so the
 * pinentry-program directive was never applied (PIN dialogs fell back to
 * the slow default behaviour on Windows).
 *
 * Resolution order, mirroring GPG's own precedence:
 *   1. $GNUPGHOME if set (explicit user override).
 *   2. `gpgconf --list-dirs homedir` (asks the installed GPG itself —
 *      authoritative).  Values are percent-encoded by gpgconf; we decode
 *      any %XX sequences before returning.
 *   3. Documented OS default (%APPDATA%\gnupg on Windows, ~/.gnupg
 *      elsewhere).
 */
async function findGnupgHomeDir() {
  if (_pathCache.gnupgHome !== undefined) return _pathCache.gnupgHome;

  // (1) Explicit user override always wins — same precedence GPG uses.
  if (process.env.GNUPGHOME) {
    _pathCache.gnupgHome = process.env.GNUPGHOME;
    return _pathCache.gnupgHome;
  }

  // (2) Canonical: ask the installed GPG where its files live.
  //     Output format is one "name:percent-encoded-value" line per dir;
  //     gpgconf encodes ":", "%", "\n" and "\r" as %XX hex pairs.
  const gpgconf = await findGpgConfPath();
  if (gpgconf) {
    try {
      const { stdout } = await execPromise(gpgconf, ['--list-dirs']);
      const line = stdout.split(/\r?\n/).find((l) => l.startsWith('homedir:'));
      if (line) {
        const decoded = line.slice('homedir:'.length).replace(
          /%([0-9A-Fa-f]{2})/g,
          (_, hex) => String.fromCharCode(parseInt(hex, 16)),
        ).trim();
        if (decoded) {
          _pathCache.gnupgHome = decoded;
          return decoded;
        }
      }
    } catch (_) { /* fall through to OS defaults */ }
  }

  // (3) OS-default fallback.  These mirror GPG's compiled-in defaults
  //     when GNUPGHOME is unset.
  const fallback = (IS_WIN && process.env.APPDATA)
    ? path.join(process.env.APPDATA, 'gnupg')
    : path.join(os.homedir(), '.gnupg');
  _pathCache.gnupgHome = fallback;
  return fallback;
}

async function findPinentryPath() {
  if (_pathCache.pinentry !== undefined) return _pathCache.pinentry;
  let resolved = null;
  if (IS_MAC) {
    resolved = await probeFirst(
      '/opt/homebrew/bin/pinentry-mac',
      '/usr/local/bin/pinentry-mac',
    );
  } else if (IS_WIN) {
    // Gpg4win often installs gpg under …\GnuPG\bin and pinentry under …\Gpg4win\bin.
    resolved = await probeFirst(
      'C:\\Program Files\\Gpg4win\\bin\\pinentry.exe',
      'C:\\Program Files (x86)\\Gpg4win\\bin\\pinentry.exe',
      'C:\\Program Files\\GnuPG\\bin\\pinentry.exe',
      'C:\\Program Files (x86)\\GnuPG\\bin\\pinentry.exe',
      'C:\\Program Files\\GnuPG\\bin\\pinentry-w32.exe',
      'C:\\Program Files (x86)\\GnuPG\\bin\\pinentry-w32.exe',
      process.env.ProgramFiles && `${process.env.ProgramFiles}\\Gpg4win\\bin\\pinentry.exe`,
      process.env.ProgramFiles && `${process.env.ProgramFiles}\\GnuPG\\bin\\pinentry.exe`,
    );
    if (!resolved) {
      const gpgPath = await findGpgPath();
      if (gpgPath) {
        const gpgBin = path.dirname(gpgPath);
        resolved = await probeFirst(
          path.join(gpgBin, 'pinentry.exe'),
          path.join(gpgBin, 'pinentry-w32.exe'),
        );
        if (!resolved && /[\\/]GnuPG[\\/]bin$/i.test(gpgBin)) {
          const gpg4winBin = gpgBin.replace(/[\\/]GnuPG[\\/]bin$/i, `${path.sep}Gpg4win${path.sep}bin`);
          resolved = await probeFirst(
            path.join(gpg4winBin, 'pinentry.exe'),
            path.join(gpg4winBin, 'pinentry-w32.exe'),
          );
        }
      }
    }
    if (!resolved) resolved = await findInPath('pinentry');
  }
  _pathCache.pinentry = resolved;
  return resolved;
}

// Track every detached child we spawn so we can clean them up if the main
// Electron process exits unexpectedly.  A detached child is its own process-
// group leader (setsid on Unix), which means it survives the parent by
// default — fine when we await the close event normally, but a leak if the
// app crashes mid-operation.  We kill the whole process group on app exit.
const _detachedChildren = new Set();
function _trackDetachedChild(proc) {
  if (!proc || !proc.pid) return;
  _detachedChildren.add(proc);
  const drop = () => _detachedChildren.delete(proc);
  proc.once('close', drop);
  proc.once('exit',  drop);
}
function killTrackedDetachedChildren() {
  for (const proc of _detachedChildren) {
    try {
      // process.kill(-pid) signals the entire process group (Unix only).
      // On Windows detached:true has no setsid-equivalent so we just kill
      // the child directly.
      if (IS_WIN) {
        proc.kill('SIGTERM');
      } else {
        try { process.kill(-proc.pid, 'SIGTERM'); }
        catch (_) { proc.kill('SIGTERM'); }
      }
    } catch (_) { /* already dead — ignore */ }
  }
  _detachedChildren.clear();
}
// Belt-and-braces: also clean up if Node itself is exiting (e.g. uncaught
// exception in main).  Electron's own quit lifecycle is wired up in main.js
// via app.on('before-quit').
process.on('exit', () => { try { killTrackedDetachedChildren(); } catch (_) {} });

/**
 * True when a winget console line is spinner/progress noise rather than
 * user-facing status (progress bars, animation frames, bare percentages).
 */
function isWingetNoiseLine(line) {
  const t = line.trim();
  if (!t) return true;
  if (/^[-\\|/]+$/.test(t)) return true;
  if (/[\u2580-\u259F\u25A0-\u25FF]/.test(t)) return true;
  if (/^\d+(\.\d+)?\s*(KB|MB|GB)\s*\/\s*\d/i.test(t)) return true;
  if (/^\d+\s*%$/.test(t)) return true;
  const letters = (t.match(/[a-zA-Z]/g) || []).length;
  if (t.length > 24 && letters < 3) return true;
  return false;
}

/**
 * Map winget / installer failures to actionable messages (UAC cancel, etc.).
 */
function formatWingetInstallFailure(productName, manualUrl, err) {
  const detail = [err && err.stderr, err && err.message].filter(Boolean).join('\n');
  if (/0x800704c7|canceled by the user|operation was canceled/i.test(detail)) {
    return (
      `${productName} install was canceled. Windows requires Administrator (UAC) approval ` +
      `to install this software — click Yes on the prompt when it appears, or install from ` +
      `${manualUrl} yourself and run this wizard again.`
    );
  }
  if (/administrator|elevation|0x80070005|access is denied|requires elevation/i.test(detail)) {
    return (
      `${productName} needs Administrator (UAC) approval. Click Yes on the Windows prompt, ` +
      `or install from ${manualUrl} and run this wizard again.`
    );
  }
  const firstLine = detail.split(/\r?\n/).map((l) => l.trim()).find((l) => l && !isWingetNoiseLine(l));
  if (firstLine) {
    return `${productName} installation failed: ${firstLine} Install manually from ${manualUrl}.`;
  }
  return `${productName} installation failed. Install manually from ${manualUrl}.`;
}

/**
 * Install a winget package with filtered console output and clear errors.
 * Machine-scope installers require UAC — cannot be bypassed from the app.
 */
async function installViaWinget(wingetId, productName, manualUrl, sendProgress) {
  sendProgress(
    `Installing ${productName}… When Windows shows an Administrator (UAC) prompt, click Yes.`,
    'warning',
  );
  try {
    await runStreaming('winget', [
      'install', '--id', wingetId,
      '--silent', '--accept-package-agreements', '--accept-source-agreements',
    ], sendProgress, { shell: true, filterLine: isWingetNoiseLine });
  } catch (err) {
    throw new Error(formatWingetInstallFailure(productName, manualUrl, err));
  }
  sendProgress(`${productName} installed.`, 'success');
}

/**
 * Spawn a command and stream stdout/stderr to `sendProgress`.
 * Resolves on exit code 0; rejects with a descriptive Error otherwise.
 *
 * Supports extra options:
 *   stdinInput  – string written to the child's stdin (then stdin is closed).
 *   detached    – Unix-only: process-group leader for ykman stdin prompts.
 *   filterLine  – if provided, lines for which this returns true are skipped.
 *
 * Defaults shell to false everywhere; callers that genuinely need the OS
 * shell (e.g. winget on Windows, which may resolve via PATHEXT) must opt
 * in explicitly with `{ shell: true }` in opts.
 */
function runStreaming(command, args, sendProgress, opts = {}) {
  return new Promise((resolve, reject) => {
    // Extract our extension options before forwarding to spawn().
    const { stdinInput, filterLine, ...spawnOpts } = opts;

    // Default shell:false on every platform.  We previously defaulted to
    // shell:true on Windows, which made cmd.exe interpret special characters
    // in any user-supplied argv value (PINs, emails) and was both unsafe
    // (shell injection) and unreliable (argument quoting differences across
    // Node versions).  Callers that need shell resolution opt in explicitly.
    const proc = spawn(command, args, { shell: false, ...spawnOpts });

    // Register detached children for cleanup on unexpected parent exit.
    if (spawnOpts.detached) _trackDetachedChild(proc);

    // Accumulate stderr so the rejection message carries diagnostic text
    // (e.g. "signing failed: No secret key") in addition to the exit code.
    let stderrBuf = '';

    const emit = (text) => {
      for (const part of text.split(/\r|\n/)) {
        const trimmed = part.trim();
        if (!trimmed) continue;
        if (filterLine && filterLine(trimmed)) continue;
        sendProgress(trimmed, 'output');
      }
    };

    proc.stdout.on('data', (d) => emit(d.toString()));
    proc.stderr.on('data', (d) => {
      const s = d.toString();
      stderrBuf += s;
      emit(s);
    });
    proc.on('error', (err) => reject(new Error(`Failed to start ${path.basename(command)}: ${err.message}`)));
    proc.on('close', (code) => {
      if (code === 0) {
        resolve();
      } else {
        const base = `${path.basename(command)} exited with code ${code}`;
        const detail = stderrBuf.trim();
        const err = new Error(detail ? `${base}: ${detail}` : base);
        // Attach structured fields so callers can react to specific failures
        // (e.g. detect "No secret key" without re-parsing the message).
        err.exitCode = code;
        err.stderr   = detail;
        reject(err);
      }
    });

    // Pipe PIN/admin-PIN values into the child's stdin and close the stream.
    // ykman uses click's hide_input prompts which, under a controlling
    // terminal, read from /dev/tty (blocking forever for us).  When spawned
    // with detached:true on Unix the child has no controlling terminal, so
    // getpass falls back to sys.stdin and consumes the lines we write here.
    if (stdinInput != null && proc.stdin) {
      proc.stdin.write(stdinInput);
      proc.stdin.end();
    }
  });
}

// ─── Exported API ────────────────────────────────────────────────────────────

/**
 * Probe installed tool locations without making changes.
 * Returns { gpg, ykman, brew } — each is the resolved path or null.
 */
async function checkDependencies() {
  const [gpg, ykman, brew] = await Promise.all([
    findGpgPath(),
    findYkmanPath(),
    findBrewPath(),
  ]);
  return { gpg, ykman, brew };
}

/**
 * Auto-install all required tools for the current platform.
 * On macOS: Homebrew → gnupg, pinentry-mac, ykman
 * On Windows: winget → GPG4Win, YubiKey Manager
 * On Linux: apt / dnf → gnupg2, scdaemon, yubikey-manager
 *
 * After successful install we clear the cached tool paths so the next
 * find*Path() call discovers the freshly installed binaries.
 */
async function autoInstallDependencies(sendProgress) {
  // Clear cached "not found" results so post-install lookups re-probe.
  _invalidatePathCache();
  if (IS_MAC) {
    // ── Step 1: Ensure Homebrew is present ──────────────────────────────────
    let brew = await findBrewPath();
    if (!brew) {
      sendProgress('Homebrew not found — installing (this may take a few minutes)...', 'info');
      // CI=1 suppresses Homebrew's interactive prompts
      await runStreaming(
        '/bin/bash',
        ['-c', 'curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh | bash'],
        sendProgress,
        { env: { ...process.env, CI: '1', NONINTERACTIVE: '1' } },
      );
      brew = await findBrewPath();
      if (!brew) throw new Error('Homebrew installation failed. Visit https://brew.sh to install manually.');
      sendProgress('Homebrew installed.', 'success');
    } else {
      sendProgress(`Homebrew found at ${brew}.`, 'info');
    }

    // ── Step 2: Install GPG tools + ykman ───────────────────────────────────
    // Check each package individually so we only call `brew install` for
    // packages that are actually missing.  This avoids the "Warning: X is
    // already installed and up-to-date" messages that alarm non-technical users.
    const packages = ['gnupg', 'pinentry-mac', 'ykman'];
    for (const pkg of packages) {
      try {
        const { stdout } = await execPromise(brew, ['list', '--versions', pkg]);
        const version = stdout.trim();
        if (version) {
          sendProgress(`${pkg} — already installed (${version})`, 'info');
          continue;
        }
      } catch (_) {
        // `brew list` exits non-zero when the package is not installed — fall through to install
      }
      sendProgress(`Installing ${pkg}...`, 'info');
      await runStreaming(brew, ['install', pkg], sendProgress);
    }
    sendProgress('All dependencies installed.', 'success');

  } else if (IS_WIN) {
    const gpg   = await findGpgPath();
    const ykman = await findYkmanPath();

    if (!gpg) {
      await installViaWinget('GnuPG.Gpg4win', 'GPG4Win', 'https://gpg4win.org', sendProgress);
      _invalidatePathCache();
    } else {
      sendProgress('GPG already installed.', 'info');
    }

    if (!ykman) {
      await installViaWinget('Yubico.YubikeyManager', 'YubiKey Manager', 'https://www.yubico.com/support/download/yubikey-manager/', sendProgress);
      _invalidatePathCache();
    } else {
      sendProgress('YubiKey Manager already installed.', 'info');
    }

  } else if (IS_LINUX) {
    const hasApt = await findInPath('apt-get');
    const hasDnf = await findInPath('dnf');
    if (!hasApt && !hasDnf) {
      throw new Error('Unsupported Linux package manager. Install gnupg2 and yubikey-manager manually.');
    }
    sendProgress(`Installing dependencies via ${hasApt ? 'apt' : 'dnf'}...`, 'info');
    if (hasApt) {
      await runStreaming('sudo', ['apt-get', 'install', '-y', 'gnupg2', 'scdaemon', 'yubikey-manager'], sendProgress);
    } else {
      await runStreaming('sudo', ['dnf', 'install', '-y', 'gnupg2', 'pcsc-lite', 'yubikey-manager'], sendProgress);
    }
    sendProgress('Dependencies installed.', 'success');
  }
}

/**
 * Write gpg-agent.conf into GPG's actual home directory and reload the
 * gpg-agent.  Safe to run multiple times.
 *
 * The home dir is resolved via findGnupgHomeDir() rather than hard-coded
 * to ~/.gnupg — on Windows GPG lives in %APPDATA%\gnupg, so writing to
 * ~/.gnupg there left the config in a directory GPG never reads.
 */
async function configureGpgAgent(sendProgress) {
  sendProgress('Configuring GPG agent...', 'info');

  const gnupgDir = await findGnupgHomeDir();
  await fs.mkdir(gnupgDir, { recursive: true });
  if (!IS_WIN) {
    try { await execPromise('chmod', ['700', gnupgDir]); } catch (_) {}
  }
  sendProgress(`Using GPG home directory: ${gnupgDir}`, 'info');

  const pinentryPath = await findPinentryPath();
  const agentLines = [
    'use-standard-socket',
    'default-cache-ttl 600',
    'max-cache-ttl 7200',
  ];

  if (IS_MAC) {
    if (!pinentryPath) {
      throw new Error(
        'pinentry-mac was not found in /opt/homebrew/bin or /usr/local/bin. ' +
        'Re-run the "Install Dependencies" step or install it manually with ' +
        '`brew install pinentry-mac` before configuring the GPG agent.'
      );
    }
    agentLines.unshift(gpgAgentPinentryLine(pinentryPath));
    agentLines.push('enable-ssh-support');
  } else if (IS_WIN) {
    if (!pinentryPath) {
      sendProgress(
        'Warning: pinentry.exe not found — PIN dialogs may be slow or hidden. ' +
        'Re-run Install Dependencies if GPG4Win is installed.',
        'warning',
      );
    } else {
      agentLines.unshift(gpgAgentPinentryLine(pinentryPath));
      sendProgress(`Using pinentry at ${pinentryPath}`, 'info');
    }
  } else if (pinentryPath) {
    agentLines.unshift(gpgAgentPinentryLine(pinentryPath));
  }

  const agentConf = [...agentLines, ''].join('\n');

  await fs.writeFile(path.join(gnupgDir, 'gpg-agent.conf'), agentConf, 'utf8');
  sendProgress('gpg-agent.conf written.', 'info');

  await reloadGpgAgent(sendProgress);
  sendProgress('GPG agent configured.', 'success');
}

/** Kill and restart the gpg-agent and scdaemon.  Safe to call at any time.
 *
 * scdaemon must also be killed (not just gpg-agent) because it maintains its
 * own persistent connection to the smartcard reader.  After ykman operations
 * or key generation the scdaemon connection can become stale, which causes
 * pinentry to pop up "Please insert the card with serial number …" in a loop
 * when GPG next tries to access the card.  Killing it here forces a clean
 * reconnect on the next GPG operation.
 */
/**
 * Drop only the smart-card daemon connection.  Keeps gpg-agent running so
 * pinentry does not need a cold start (important on Windows).
 */
async function reloadScdaemonOnly(sendProgress) {
  const gpgconf = await findGpgConfPath();
  if (gpgconf) {
    try { await execPromise(gpgconf, ['--kill', 'scdaemon']); } catch (_) {}
  }
  if (sendProgress) sendProgress('Card reader connection reset.', 'info');
}

async function reloadGpgAgent(sendProgress) {
  // Resolve the path explicitly — bare 'gpgconf' fails silently when the app
  // is launched from the Dock, Spotlight, or a LaunchAgent whose PATH does
  // not include /opt/homebrew/bin (the typical Homebrew install location).
  const gpgconf = await findGpgConfPath();
  if (gpgconf) {
    try { await execPromise(gpgconf, ['--kill', 'scdaemon']);   } catch (_) {}
    try { await execPromise(gpgconf, ['--kill', 'gpg-agent']); } catch (_) {}
  }
  const ca = await findGpgConnectAgentPath();
  if (ca) {
    try {
      await execPromise(ca, ['reloadagent', '/bye']);
      if (sendProgress) sendProgress('GPG agent reloaded.', 'info');
    } catch (_) {}
  }
}

/**
 * List connected YubiKeys via `ykman list`.
 * Returns { detected: boolean, devices: string[] }.
 */
async function detectYubiKey() {
  const ykman = await findYkmanPath();
  if (!ykman) return { detected: false, devices: [], error: 'ykman not found' };

  try {
    const { stdout } = await execPromise(ykman, ['list']);
    const devices = stdout.trim().split(/\r?\n/).filter(l => l.trim());
    return { detected: devices.length > 0, devices };
  } catch (err) {
    return { detected: false, devices: [], error: String(err.stderr || err.message) };
  }
}

/**
 * Factory-reset the OpenPGP applet on the inserted YubiKey.
 * This wipes all existing PGP keys from the card.
 */
async function resetOpenPGP(sendProgress) {
  const ykman = await findYkmanPath();
  if (!ykman) throw new Error('ykman not found. Cannot reset YubiKey OpenPGP applet.');

  sendProgress('Resetting YubiKey OpenPGP applet — all existing PGP keys will be wiped...', 'warning');
  await runStreaming(ykman, ['openpgp', 'reset', '--force'], sendProgress);
  sendProgress('OpenPGP applet reset. PINs restored to defaults (admin: 12345678, user: 123456).', 'success');
}

/**
 * Set key attributes on all three YubiKey OpenPGP slots to Ed25519 / Cv25519.
 *
 * Uses GPG's --command-fd / --status-fd / --pinentry-mode loopback flags:
 *
 *   --command-fd=0           GPG reads interactive commands from stdin
 *   --status-fd=2            Machine-readable [GNUPG:] events go to stderr
 *   --pinentry-mode loopback All PIN prompts also come through stdin
 *
 * IMPORTANT: with --command-fd=0 + --no-tty, GPG does NOT write human-
 * readable prompts ("gpg/card>", "Your selection?") to stdout — those only
 * go to a real TTY which we have disabled.  The ONLY reliable signal that
 * GPG is waiting for input is the [GNUPG:] GET_LINE / GET_HIDDEN / GET_BOOL
 * status events on stderr.  We use an event-driven state machine rather than
 * a buffer-scan queue so that optional prompts (e.g. "Replace existing key?")
 * are handled if present without blocking when they are absent.
 *
 * After the operation completes, `gpg --card-status` is parsed to verify
 * that Ed25519 was actually applied (exit code 0 is not sufficient — GPG can
 * exit cleanly even if the PIN prompt silently failed).
 *
 * In the new-key pathway this runs immediately after resetOpenPGP() when
 * the Admin PIN is guaranteed to be at the factory default, so we hard-code
 * DEFAULT_ADMIN_PIN here.  If a future flow needs to call this with a
 * user-supplied Admin PIN, accept it as a parameter and thread it through
 * the IPC layer at the same time.
 */
async function setKeyAttributes(sendProgress) {
  const adminPin = DEFAULT_ADMIN_PIN;
  const gpgPath = await findGpgPath();
  if (!gpgPath) throw new Error('GPG not found.');

  sendProgress('Setting Ed25519 key algorithm on all key slots...', 'info');
  sendProgress(`Admin PIN will be used automatically for key attribute configuration.`, 'info');

  await new Promise((resolve, reject) => {
    const proc = spawn(gpgPath, [
      '--card-edit',
      '--command-fd=0',         // read all interactive input from stdin
      '--status-fd=2',          // write [GNUPG:] status events to stderr
      '--no-tty',
      '--pinentry-mode', 'loopback',  // PINs come through stdin, not a GUI dialog
    ], { stdio: ['pipe', 'pipe', 'pipe'] });

    const timer = setTimeout(() => {
      proc.kill();
      reject(new Error('setKeyAttributes timed out after 2 minutes.'));
    }, SET_ATTR_TIMEOUT_MS);

    // State counters for repeated [GNUPG:] events
    let mainPromptCount = 0;  // GET_LINE cardedit.prompt firings
    let algoCount       = 0;  // algo selections sent (one per slot)
    let curveCount      = 0;  // curve selections sent (one per slot)
    let pinCount        = 0;  // admin PINs sent (one per slot)

    // Respond to a single [GNUPG:] status line from stderr.
    // Each status line looks like: [GNUPG:] GET_LINE cardedit.prompt
    //
    // Curve prompt ID note: after choosing ECC in the key-attr menu, GPG
    // delegates to the shared keygen module whose curve prompt uses the ID
    // "keygen.curve".  Some builds also emit "cardedit.genkeys.curve".
    // We match both to be version-agnostic.
    const handleStatus = (line) => {
      const l = line.trim();
      // Extract just the status keyword + argument for cleaner display
      const statusPart = l.replace('[GNUPG:] ', '');

      if (l.includes('GET_LINE cardedit.prompt')) {
        // Main card-edit prompt fires: (1) before admin, (2) before key-attr, (3) before quit
        mainPromptCount++;
        if (mainPromptCount === 1) {
          sendProgress('  → enter admin mode', 'info');
          proc.stdin.write('admin\n');
        } else if (mainPromptCount === 2) {
          sendProgress('  → open key-attr menu', 'info');
          proc.stdin.write('key-attr\n');
        } else {
          sendProgress('  → quit', 'info');
          proc.stdin.write('quit\n');
        }

      } else if (l.includes('GET_LINE cardedit.genkeys.algo')) {
        // Algorithm selection: choose ECC (option 2) for each slot
        algoCount++;
        const slot = algoCount === 1 ? 'sig' : algoCount === 2 ? 'enc' : 'aut';
        sendProgress(`  → ${slot}: select ECC`, 'info');
        proc.stdin.write('2\n');

      } else if (
        l.includes('GET_LINE cardedit.genkeys.curve') ||
        l.includes('GET_LINE keygen.curve')          // shared keygen module (most GPG builds)
      ) {
        // Curve selection: choose Curve 25519 (option 1) for each slot
        curveCount++;
        const slot = curveCount === 1 ? 'sig' : curveCount === 2 ? 'enc' : 'aut';
        sendProgress(`  → ${slot}: select Curve 25519`, 'info');
        proc.stdin.write('1\n');

      } else if (
        l.includes('GET_LINE cardedit.genkeys.replace_key') ||
        l.includes('GET_BOOL cardedit.genkeys.replace_key')
      ) {
        // Some GPG versions ask "Replace existing key? (y/N)" — answer yes
        sendProgress('  → confirm key replacement', 'info');
        proc.stdin.write('y\n');

      } else if (l.includes('GET_HIDDEN')) {
        // Admin PIN requested (once per slot, three times total).  Uses the
        // caller-supplied adminPin (defaulting to the factory default) so the
        // function still works if a previous step changed the Admin PIN.
        pinCount++;
        const slot = pinCount === 1 ? 'sig' : pinCount === 2 ? 'enc' : 'aut';
        sendProgress(`  → ${slot}: admin PIN (loopback)`, 'info');
        proc.stdin.write(`${adminPin}\n`);

      } else if (l.includes('GET_LINE') || l.includes('GET_BOOL')) {
        // Catch-all: surface any unhandled GET_LINE / GET_BOOL prompt in the
        // wizard output so we can identify its ID and add a handler if
        // needed.  GET_HIDDEN is excluded here because the previous branch
        // already consumes every GET_HIDDEN event.
        sendProgress(`  [unhandled GPG prompt: ${statusPart}]`, 'warning');
      }
    };

    const handle = (text) => {
      // Show human-readable output; suppress [GNUPG:] status lines from display
      const display = text.split('\n').filter(l => !l.startsWith('[GNUPG:]')).join('\n');
      if (display.trim()) sendProgress(display.trimEnd(), 'output');
      // Route each status line to the state machine
      for (const line of text.split('\n')) {
        if (line.includes('[GNUPG:]')) handleStatus(line);
      }
    };

    proc.stdout.on('data', (d) => handle(d.toString()));
    proc.stderr.on('data', (d) => handle(d.toString()));
    proc.on('error', (err) => { clearTimeout(timer); reject(err); });
    proc.on('close', (code) => {
      clearTimeout(timer);
      if (code === 0 || code === 2) resolve();
      else reject(new Error(`gpg --card-edit exited with code ${code}`));
    });
  });

  // ── Post-verification ─────────────────────────────────────────────────────
  // GPG can exit 0 even when a PIN step silently failed, so confirm by
  // reading the card status and checking for "ed25519" in the output.
  //
  // We distinguish two failure modes here so the user gets actionable
  // guidance instead of a generic "continuing":
  //   1. gpg --card-status itself failed (card removed, daemon dead, etc.)
  //      → surface the GPG error explicitly so the wizard can show a
  //        retry button rather than progressing into key generation which
  //        will fail with a worse message.
  //   2. card-status succeeded but did not mention ed25519
  //      → the attribute write silently no-op'd (usually a wrong Admin PIN
  //        in loopback).  Tell the user to retry the reset.
  sendProgress('Verifying key attributes...', 'info');
  let cardStatus;
  try {
    ({ stdout: cardStatus } = await execPromise(gpgPath, ['--card-status']));
  } catch (statusErr) {
    throw new Error(
      `Could not verify key attributes — gpg --card-status failed: ` +
      `${statusErr.stderr || statusErr.message || String(statusErr)}. ` +
      `Make sure the YubiKey is still inserted and retry.`
    );
  }
  if (!/ed25519/i.test(cardStatus)) {
    throw new Error(
      'Ed25519 was not applied to the card. ' +
      'Ensure the card was fully reset (step 4) and retry.'
    );
  }

  sendProgress('Key attributes set to Ed25519 / Cv25519.', 'success');
}

/**
 * Remove every key for `email` whose fingerprint does NOT match
 * `keepFingerprint` (the key currently on the YubiKey).
 *
 * Repeated setup runs on the same email accumulate old keys in three forms:
 *
 *   sec>  — active card stub pointing to a key on a now-reset card
 *   sec#  — offline/unavailable stub whose private material is gone
 *   pub   — orphaned public key whose secret entry was removed by a prior run
 *
 * All three are caught by querying BOTH `--list-secret-keys` and `--list-keys`
 * and taking the union of non-matching fingerprints.  Deletion tries
 * `--delete-secret-and-public-key` first; if that fails (no secret part
 * remains), it falls back to `--delete-key`.
 *
 * @param {string}   email            Scopes both keyring queries.
 * @param {string}   gpgPath          Absolute path to the gpg binary.
 * @param {string}   keepFingerprint  40-char uppercase hex fingerprint to KEEP.
 * @param {Function} sendProgress
 */
async function purgeStaleKeysForEmail(email, gpgPath, keepFingerprint, sendProgress) {
  const normalizedKeep = keepFingerprint.replace(/\s+/g, '').toUpperCase();

  // Extract primary-key fingerprints from `--list-*-keys --with-colons` output
  // whose record type is in `primaryTypes`.  Returns a Set of FP strings that
  // do NOT match the keeper.
  //
  // GPG's --with-colons output emits the primary key's "fpr:" record on the
  // line immediately after its "sec"/"pub" record.  We only care about that
  // first fpr — any later fpr lines belong to subkeys.  Tracking capture as
  // a boolean that's cleared on consumption (and not on every other record
  // type) is both simpler and less brittle than the previous allow-list of
  // non-terminating record types.
  function collectStale(colonsOutput, primaryTypes) {
    const fps = new Set();
    let capture = false;
    for (const line of colonsOutput.split('\n')) {
      const fields = line.split(':');
      const type   = fields[0];
      if (primaryTypes.has(type)) {
        capture = true;
      } else if (capture && type === 'fpr') {
        const fp = (fields[9] || '').replace(/\s+/g, '').toUpperCase();
        if (fp && fp !== normalizedKeep) fps.add(fp);
        capture = false;
      }
    }
    return fps;
  }

  const stale = new Set();

  // Secret keyring: catches sec>, sec# (dead stubs) and sec (full local key)
  try {
    const { stdout } = await execPromise(gpgPath, ['--list-secret-keys', '--with-colons', email]);
    for (const fp of collectStale(stdout, new Set(['sec', 'sec>', 'sec#']))) stale.add(fp);
  } catch (_) { /* no secret keys for this email */ }

  // Public keyring: catches orphaned public keys whose secret part is already gone
  try {
    const { stdout } = await execPromise(gpgPath, ['--list-keys', '--with-colons', email]);
    for (const fp of collectStale(stdout, new Set(['pub']))) stale.add(fp);
  } catch (_) { /* no public keys for this email */ }

  if (stale.size === 0) return;

  sendProgress(
    `Removing ${stale.size} old key(s) for ${email} from prior setup run(s)...`,
    'warning',
  );

  for (const fp of stale) {
    const shortFp = fp.slice(-8);
    try {
      await execPromise(gpgPath, ['--batch', '--yes', '--delete-secret-and-public-key', fp]);
      sendProgress(`Removed old key …${shortFp}.`, 'info');
    } catch (_) {
      // Secret part may already be gone — fall back to public-only deletion.
      try {
        await execPromise(gpgPath, ['--batch', '--yes', '--delete-key', fp]);
        sendProgress(`Removed orphaned public key …${shortFp}.`, 'info');
      } catch (err2) {
        sendProgress(
          `Warning: could not remove old key …${shortFp}: ${err2.stderr || err2.message}`,
          'warning',
        );
      }
    }
  }
}

/**
 * After on-card key generation, ensure no full private key was accidentally
 * written to the local keyring — only the card stub should remain.
 *
 * GPG's `--with-colons` format prefixes the primary-key record type with `>`
 * when the key lives on a smartcard (`sec>`) and with `#` when the secret
 * material is entirely absent (`sec#`).  A plain `sec:` record means a full
 * private key is present locally, which should not happen after on-card
 * generation.  If one is found it is deleted and the stub is re-imported via
 * `gpg --card-status` to restore the expected state.
 *
 * @param {string|null} currentCardFingerprint  When provided (after a fresh
 *   key generation), any existing `sec>` stubs for this email whose fingerprint
 *   does NOT match are treated as orphaned remnants of a prior setup and are
 *   deleted together with their public key.
 */
async function cleanupLocalSecretKey(email, gpgPath, sendProgress, currentCardFingerprint = null) {
  sendProgress('Verifying no full private key is stored locally...', 'info');
  try {
    const { stdout } = await execPromise(gpgPath, [
      '--list-secret-keys', '--with-colons', email,
    ]);

    const lines = stdout.split('\n');

    // Split each line on ':' and compare the exact record-type field (field 0).
    // 'sec'  = full local private key — should not be present after on-card generation
    // 'sec>' = stub pointing to a smartcard — expected and correct
    // 'sec#' = key material unavailable (offline master, etc.) — safe to ignore
    const hasFullLocalKey = lines.some(line => line.split(':')[0] === 'sec');

    if (!hasFullLocalKey) {
      sendProgress('Confirmed: private key is stored on YubiKey only (stub present locally).', 'success');

      // Even when no full local key is present, there may be orphaned stubs or
      // public keys from prior setup runs (e.g. YubiKey reset → new key generated
      // with the same email).  Purge anything that does not belong to the current
      // card so the keyring is left with exactly one key for this email.
      if (currentCardFingerprint) {
        await purgeStaleKeysForEmail(email, gpgPath, currentCardFingerprint, sendProgress);
      }
      return;
    }

    // gpg --delete-secret-keys in --batch mode requires a fingerprint, not a
    // user ID / email.  Walk the colon records and extract the fpr: record that
    // immediately follows the sec: line (the primary key fingerprint).  Simply
    // grabbing the first fpr: is wrong when there are multiple keys listed —
    // e.g. an old sec> stub may appear before the sec: full-local-key entry and
    // its fpr: would be extracted instead, causing a "Not found" delete error.
    let fingerprint = null;
    let inFullLocalKeyBlock = false;
    for (const line of lines) {
      const recType = line.split(':')[0];
      if (recType === 'sec') {
        // Entering a full-local-key block — we want the next fpr: record.
        inFullLocalKeyBlock = true;
      } else if (recType === 'fpr' && inFullLocalKeyBlock) {
        // Field 10 (0-indexed: 9) holds the fingerprint.  Exit immediately
        // once we have a non-empty fingerprint; subsequent fpr records are
        // for subkeys and aren't what --delete-secret-keys wants.
        fingerprint = line.split(':')[9];
        inFullLocalKeyBlock = false;
        if (fingerprint) break;
      } else if (recType !== 'uid' && recType !== 'ssb' && recType !== 'ssb>' && recType !== 'ssb#') {
        // Any non-sub-key / non-UID record ends the current primary-key block.
        inFullLocalKeyBlock = false;
      }
    }

    if (!fingerprint) {
      sendProgress('Warning: could not extract key fingerprint for cleanup — skipping deletion.', 'warning');
      return;
    }

    sendProgress(
      'Full private key detected in local keyring — removing ' +
      '(only the card stub should exist)...',
      'warning',
    );

    // Do NOT append '!' here.  The '!' subkey-selector modifier is intended for
    // signing / encryption operations; some GPG builds on macOS do not accept it
    // in --delete-secret-keys and return "Not found" when it is present.  A full
    // 40-character fingerprint already uniquely identifies the key without '!'.
    await execPromise(gpgPath, ['--batch', '--yes', '--delete-secret-keys', fingerprint]);
    sendProgress('Local private key removed.', 'info');

    // Re-import the stub from the YubiKey so GPG can still use the card
    sendProgress('Regenerating key stub from YubiKey...', 'info');
    await execPromise(gpgPath, ['--card-status']);
    sendProgress('Key stub regenerated — private key is now on YubiKey only.', 'success');

    // After deleting the full local key and re-importing the stub, also purge
    // any additional orphaned keys from earlier setups.
    if (currentCardFingerprint) {
      await purgeStaleKeysForEmail(email, gpgPath, currentCardFingerprint, sendProgress);
    }

  } catch (err) {
    // `gpg --list-secret-keys` exits non-zero when no matching key is found yet,
    // (normal immediately after on-card generation), and --delete-secret-keys can
    // fail if the key was already removed or is only present as a card stub.
    // Neither case prevents successful YubiKey use — treat as non-fatal.
    const detail = err.stderr || err.message || String(err);
    sendProgress(
      `Note: local keyring cleanup encountered an expected non-fatal condition (${detail}) — key is on YubiKey, continuing.`,
      'info',
    );
  }
}

/**
 * Verify that the system has sufficient entropy for cryptographic operations
 * by asking GPG to generate a small random block.  Emits a warning — but does
 * NOT throw — when entropy appears low, matching the behaviour of the original
 * shell script.
 */
async function checkEntropy(sendProgress) {
  const gpgPath = await findGpgPath();
  if (!gpgPath) return; // entropy check is best-effort; missing GPG caught elsewhere

  sendProgress('Checking system entropy...', 'info');
  try {
    await execPromise(gpgPath, ['--gen-random', '--armor', '1', '10']);
    sendProgress('System entropy is sufficient.', 'info');
  } catch (_) {
    sendProgress(
      'Warning: entropy check failed — key generation may be slow or unreliable. ' +
      'If problems occur, try moving the mouse or typing to generate entropy and retry.',
      'warning',
    );
  }
}

/**
 * Generate a new PGP key directly on the YubiKey via `gpg --card-edit`.
 *
 * Uses the same --command-fd / --status-fd / --pinentry-mode loopback +
 * event-driven state machine as setKeyAttributes.  All prompts — including
 * both PINs — are driven by [GNUPG:] status events on stderr so no human-
 * readable prompt scraping is needed.
 *
 * PIN order observed in practice (scdaemon asks in this sequence):
 *   1st [GNUPG:] GET_HIDDEN  → User PIN   (cardholder authentication, PW1)
 *   2nd [GNUPG:] GET_HIDDEN  → Admin PIN  (authorises the key write,  PW3)
 *
 * After generation a post-verification step confirms the Signature key slot
 * is no longer [none] before reporting success.
 */
async function generateKeyOnCard(name, email, sendProgress) {
  const gpgPath = await findGpgPath();
  if (!gpgPath) throw new Error('GPG not found.');

  // Validate identity fields BEFORE driving the gpg state machine.  A name
  // containing a newline would terminate gpg's GET_LINE keygen.name prompt
  // early and have the rest of the name interpreted as the next answer
  // (e.g. confirming "O" on the identity-confirm menu), corrupting the
  // prompt counter.  Reject control chars and anything that looks like a
  // GPG-significant separator.
  if (typeof name !== 'string' || !name.trim()) {
    throw new Error('Name is required.');
  }
  if (/[\x00-\x1F\x7F]/.test(name)) {
    throw new Error('Name contains a control character (e.g. newline) — please use only printable characters.');
  }
  // GPG enforces additional restrictions on user-ID strings ("<", ">", and "\0").
  // Reject them up front so we can give a clear error rather than a cryptic
  // gpg failure ("invalid character in name").
  if (/[<>]/.test(name)) {
    throw new Error('Name may not contain "<" or ">" — those characters are reserved for GPG user IDs.');
  }
  if (typeof email !== 'string' || !email.trim()) {
    throw new Error('Email is required.');
  }
  if (/[\x00-\x1F\x7F\s<>]/.test(email)) {
    throw new Error('Email contains an invalid character — please use a standard email address.');
  }

  // Verify entropy before beginning key generation (warns but does not abort)
  await checkEntropy(sendProgress);

  sendProgress(`Generating PGP key for: ${name} <${email}>`, 'info');
  sendProgress(
    'Key generation is fully automated — your YubiKey will blink while it generates. Do not remove it.',
    'info'
  );

  await new Promise((resolve, reject) => {
    const proc = spawn(gpgPath, [
      '--card-edit',
      '--command-fd=0',
      '--status-fd=2',
      '--no-tty',
      '--pinentry-mode', 'loopback',
    ], { stdio: ['pipe', 'pipe', 'pipe'] });

    // 3-minute timeout to accommodate key generation on the card
    const timer = setTimeout(() => {
      proc.kill();
      reject(new Error('Key generation timed out after 3 minutes.'));
    }, KEY_GEN_TIMEOUT_MS);

    // State counters for repeated events
    let mainPromptCount = 0;  // cardedit.prompt firings
    let hiddenCount     = 0;  // GET_HIDDEN firings (1=user PIN, 2=admin PIN)

    // Respond to a single [GNUPG:] status line.
    // Status message names from GnuPG source (g10/card-util.c, g10/keygen.c):
    //   cardedit.prompt             – main gpg/card> prompt
    //   cardedit.genkeys.backup_enc – "Make off-card backup?" (bool)
    //   cardedit.genkeys.valid      – validity period input
    //   cardedit.genkeys.validchk   – "Is this correct?" (bool)
    //   keygen.name / .email / .comment – user identity fields
    //   keygen.userid.cmd           – N/C/E/O/Q confirmation menu
    //   GET_HIDDEN (×1)             – User PIN  (PW1, cardholder auth)
    //   GET_HIDDEN (×2)             – Admin PIN (PW3, authorises key write)
    const handleStatus = (line) => {
      const l = line.trim();

      if (l.includes('GET_LINE cardedit.prompt')) {
        mainPromptCount++;
        if (mainPromptCount === 1) {
          sendProgress('  → enter admin mode', 'info');
          proc.stdin.write('admin\n');
        } else if (mainPromptCount === 2) {
          sendProgress('  → start key generation', 'info');
          proc.stdin.write('generate\n');
        } else {
          sendProgress('  → quit card-edit', 'info');
          proc.stdin.write('quit\n');
        }

      } else if (
        l.includes('GET_LINE cardedit.genkeys.backup_enc') ||
        l.includes('GET_BOOL cardedit.genkeys.backup_enc')
      ) {
        sendProgress('  → no off-card backup', 'info');
        proc.stdin.write('n\n');

      } else if (
        l.includes('GET_LINE cardedit.genkeys.valid') ||
        l.includes('GET_LINE keygen.valid')           // shared keygen module ID
      ) {
        sendProgress('  → no expiry', 'info');
        proc.stdin.write('0\n');

      } else if (
        l.includes('GET_LINE cardedit.genkeys.validchk') ||
        l.includes('GET_BOOL cardedit.genkeys.validchk') ||
        l.includes('GET_LINE keygen.validchk') ||     // shared keygen module ID
        l.includes('GET_BOOL keygen.validchk')
      ) {
        sendProgress('  → confirm expiry', 'info');
        proc.stdin.write('y\n');

      } else if (l.includes('GET_LINE keygen.name')) {
        sendProgress(`  → name: ${name}`, 'info');
        proc.stdin.write(`${name}\n`);

      } else if (l.includes('GET_LINE keygen.email')) {
        sendProgress(`  → email: ${email}`, 'info');
        proc.stdin.write(`${email}\n`);

      } else if (l.includes('GET_LINE keygen.comment')) {
        sendProgress('  → no comment', 'info');
        proc.stdin.write('\n');

      } else if (l.includes('GET_LINE keygen.userid.cmd')) {
        sendProgress('  → confirm identity (O)', 'info');
        proc.stdin.write('O\n');

      } else if (l.includes('GET_HIDDEN')) {
        // scdaemon requests User PIN first (cardholder auth), then Admin PIN (key write)
        hiddenCount++;
        if (hiddenCount === 1) {
          sendProgress('  → user PIN (loopback)', 'info');
          proc.stdin.write(`${DEFAULT_USER_PIN}\n`);
        } else {
          sendProgress('  → admin PIN (loopback)', 'info');
          proc.stdin.write(`${DEFAULT_ADMIN_PIN}\n`);
        }

      } else if (l.includes('GET_LINE') || l.includes('GET_BOOL')) {
        // Catch-all: surface any unhandled GET_LINE / GET_BOOL prompt so its
        // ID can be added to the handlers above.  GET_HIDDEN is omitted
        // because the previous branch already consumes every GET_HIDDEN.
        const statusPart = l.replace('[GNUPG:] ', '').trim();
        sendProgress(`  [unhandled GPG prompt: ${statusPart}]`, 'warning');
      }
    };

    const handleOutput = (text) => {
      const display = text.split('\n').filter(l => !l.startsWith('[GNUPG:]')).join('\n');
      if (display.trim()) sendProgress(display.trimEnd(), 'output');
      for (const line of text.split('\n')) {
        if (line.includes('[GNUPG:]')) handleStatus(line);
      }
    };

    proc.stdout.on('data', (d) => handleOutput(d.toString()));
    proc.stderr.on('data', (d) => handleOutput(d.toString()));

    proc.on('error', (err) => { clearTimeout(timer); reject(err); });
    proc.on('close', (code) => {
      clearTimeout(timer);
      // Resolve on 0 or 2; actual key-write success is verified below
      if (code === 0 || code === 2) resolve();
      else reject(new Error(`gpg --card-edit exited with code ${code}`));
    });
  });

  // ── Post-verification ─────────────────────────────────────────────────────
  // GPG can exit 0/2 even when the key was never written (e.g. bad PIN).
  // Confirm by reading card status and checking that the Signature key slot
  // is no longer [none].
  sendProgress('Verifying key was written to YubiKey...', 'info');
  await reloadGpgAgent(null);

  // execPromise rejects with { error, stdout, stderr } (a plain object, not an
  // Error) on non-zero exit.  Without a try/catch here that object would
  // propagate to safeHandle which would stringify it as "[object Object]",
  // giving the user an opaque failure message even though the key was actually
  // written.  We wrap it and surface the stderr/message explicitly instead.
  let cardStatus;
  try {
    ({ stdout: cardStatus } = await execPromise(gpgPath, ['--card-status']));
  } catch (statusErr) {
    throw new Error(
      `Could not verify key was written — gpg --card-status failed: ` +
      `${statusErr.stderr || (statusErr.error && statusErr.error.message) || String(statusErr)}. ` +
      `The key may have been generated successfully; try the test-signing step, ` +
      `or retry from the reset step if the card is in an inconsistent state.`
    );
  }

  if (/Signature key.*\[none\]/i.test(cardStatus)) {
    throw new Error(
      'Key generation failed — the Signature key slot is still empty. ' +
      'Ensure the card was fully reset (step 4) and retry.'
    );
  }

  sendProgress('Key generation complete.', 'success');

  // Parse the fingerprint of the newly-generated key from card-status so that
  // cleanupLocalSecretKey can also remove any orphaned stubs from prior setups
  // (e.g. the same email was used when setting up a different YubiKey that was
  // later reset).
  const newKeyFingerprint = parseCardSignatureFingerprint(cardStatus);

  // Ensure no full private key was inadvertently written to the local keyring,
  // and purge any stale card stubs left over from a previous setup run.
  await cleanupLocalSecretKey(email, gpgPath, sendProgress, newKeyFingerprint);

  // Refresh GPG's view of the card after generation
  sendProgress('Refreshing card status...', 'info');
  await runStreaming(gpgPath, ['--card-status'], sendProgress);
}

/**
 * Parse the signature key fingerprint from `gpg --card-status` output.
 * Returns a 40-char uppercase hex string (spaces stripped), or null if not found.
 */
function parseCardSignatureFingerprint(cardStatusOutput) {
  // The line looks like:  "Signature key ....: ABCD EF01 2345 … ABCD EF01"
  // Capture everything after the colon; fingerprints are always 40 hex chars.
  const match = cardStatusOutput.match(/Signature key[\s.]+:\s+([0-9A-Fa-f ]{47,})/i);
  if (!match) return null;
  const fp = match[1].replace(/\s+/g, '').toUpperCase();
  return fp.length >= 40 ? fp.slice(0, 40) : null;
}

/**
 * Register the YubiKey with the local GPG keyring by running `gpg --card-status`.
 * Used in the "new computer" pathway where the key already exists on the YubiKey.
 *
 * Returns { publicKeyPresent: boolean }.  On a fresh machine the public key is
 * never in the keyring after card-status — the caller must prompt the user to
 * import the .asc file they exported from their old computer.  publicKeyPresent
 * true is an edge case (e.g. same user, same machine, re-running setup).
 */
async function importCardStub(sendProgress) {
  const gpgPath = await findGpgPath();
  if (!gpgPath) throw new Error('GPG not found.');

  sendProgress('Registering YubiKey with GPG on this computer...', 'info');
  await reloadGpgAgent(null);

  // Run --card-status and capture the full output for inspection.
  let cardStatusOutput = '';
  try {
    const { stdout, stderr } = await execPromise(gpgPath, ['--card-status']);
    cardStatusOutput = stdout + (stderr || '');
    if (cardStatusOutput.trim()) sendProgress(cardStatusOutput.trimEnd(), 'output');
  } catch (err) {
    cardStatusOutput = (err.stdout || '') + '\n' + (err.stderr || '');
    if (cardStatusOutput.trim()) sendProgress(cardStatusOutput.trimEnd(), 'output');
    throw new Error(
      `gpg --card-status failed: ${err.stderr || err.message || String(err.error)}`
    );
  }

  // "General key info..: [none]" means only the secret stub was created.
  // The public key must be imported separately — the expected case on a new machine.
  const publicKeyMissing = /General key info[\s.]+:\s+\[none\]/i.test(cardStatusOutput);

  if (!publicKeyMissing) {
    sendProgress('Public key is already present in the local keyring.', 'success');
    return { publicKeyPresent: true };
  }

  const fingerprint = parseCardSignatureFingerprint(cardStatusOutput);
  if (fingerprint) {
    sendProgress(`YubiKey registered. Signature key fingerprint: ${fingerprint}`, 'info');
  } else {
    sendProgress('YubiKey registered.', 'info');
  }

  sendProgress('Public key not yet in keyring — import it from your old computer using the panel below.', 'info');
  return { publicKeyPresent: false };
}

/**
 * Import a PGP public key from a .asc / .pgp / .gpg file selected by the user.
 * Used as a fallback in the migrate pathway when keyserver lookup fails.
 */
async function importPublicKeyFromFile(filePath, sendProgress) {
  const gpgPath = await findGpgPath();
  if (!gpgPath) throw new Error('GPG not found.');

  // Verify the selected path is a regular file before handing it to GPG.
  // On Unix a user could theoretically select a FIFO, device node, or a
  // symlink to one — `gpg --import` would then block indefinitely reading
  // from it.  Fail fast with a clear message instead.
  try {
    const stat = await fs.stat(filePath);
    if (!stat.isFile()) {
      throw new Error(`The selected path is not a regular file: ${path.basename(filePath)}`);
    }
  } catch (statErr) {
    // Re-throw our own error unchanged; wrap only unexpected stat errors.
    if (statErr.message && statErr.message.startsWith('The selected path')) throw statErr;
    throw new Error(`Cannot access file: ${statErr.message}`);
  }

  sendProgress(`Importing public key from: ${path.basename(filePath)}`, 'info');
  try {
    const { stdout, stderr } = await execPromise(gpgPath, ['--import', filePath]);
    const out = (stdout + '\n' + (stderr || '')).trim();
    if (out) sendProgress(out, 'output');
    sendProgress('Public key imported successfully.', 'success');
  } catch (err) {
    const out = ((err.stdout || '') + '\n' + (err.stderr || '')).trim();
    if (out) sendProgress(out, 'output');
    throw new Error(`Import failed: ${err.stderr || err.message || String(err)}`);
  }
}

/**
 * Require a physical touch for every signature operation on the YubiKey.
 * Runs in the new-key pathway immediately after key generation and before
 * the user-chosen PINs replace the defaults, so the Admin PIN at this point
 * is guaranteed to still be the factory default.
 *
 * Security: the Admin PIN is delivered via the child's stdin (consumed by
 * ykman's click `hide_input` prompt) instead of `--admin-pin` argv to keep
 * the secret out of `ps`/Task Manager output.  `detached: true` ensures the
 * child has no controlling terminal so Python's `getpass` falls back to
 * reading stdin instead of /dev/tty (which would block).
 */
async function setTouchPolicy(sendProgress) {
  const adminPin = DEFAULT_ADMIN_PIN;
  const ykman = await findYkmanPath();
  if (!ykman) throw new Error('ykman not found.');

  sendProgress('Requiring touch for signature operations...', 'info');
  await runStreaming(
    ykman,
    ['openpgp', 'keys', 'set-touch', 'sig', 'on', '--force'],
    sendProgress,
    {
      stdinInput: `${adminPin}\n`,
      detached:   !IS_WIN,  // setsid() unavailable on Windows; ykman.exe uses msvcrt and reads stdin directly
    },
  );
  sendProgress('Touch policy enabled — every signature requires a physical YubiKey press.', 'success');
}

/**
 * Validate a PIN string before sending it to ykman.  Disallows newlines
 * (which would break the stdin-driven prompt protocol) and any non-printable
 * control characters that could corrupt the child's input buffer.  Also
 * enforces the OpenPGP applet's 127-byte maximum so we can fail fast with
 * a clear message instead of letting ykman emit a cryptic error.
 *
 * The renderer already validates min-length client-side, but the main process
 * must do so independently (defence-in-depth) so that a compromised or
 * directly-crafted IPC call cannot bypass the check and waste a retry attempt
 * against the YubiKey's 3-strike limit.
 *
 * @param {string} pin     The PIN value to validate.
 * @param {string} label   Human-readable label used in the error message.
 * @param {number} minLen  Minimum acceptable length (default: USER_PIN_MIN_LEN).
 *                         Pass ADMIN_PIN_MIN_LEN for Admin PIN fields.
 */
function assertSafePin(pin, label, minLen = USER_PIN_MIN_LEN) {
  if (typeof pin !== 'string' || pin.length === 0) {
    throw new Error(`${label} is missing.`);
  }
  // Reject CR, LF, NUL, and any other ASCII control characters.  YubiKey PINs
  // are technically allowed to contain arbitrary bytes, but a PIN containing
  // \n would terminate the prompt early and corrupt the next-line response.
  if (/[\x00-\x1F\x7F]/.test(pin)) {
    throw new Error(`${label} contains a control character — please use only printable characters.`);
  }
  // Hardware minimum enforced here (not just in the renderer) so a crafted IPC
  // call cannot pass a too-short PIN that the card would reject after consuming
  // one of the three allowed retry attempts.
  if (pin.length < minLen) {
    throw new Error(`${label} must be at least ${minLen} characters.`);
  }
  // ISO 7816-4 / OpenPGP card spec caps PIN length at 127 bytes.  Anything
  // longer is rejected by the card itself, so we catch it client-side.
  if (pin.length > PIN_MAX_LEN) {
    throw new Error(`${label} is too long (max ${PIN_MAX_LEN} characters).`);
  }
}

/**
 * Change both the User PIN and Admin PIN from known current values.
 *
 * Called by two pathways:
 *  - New setup:        currentUserPin = DEFAULT_USER_PIN (123456),
 *                      currentAdminPin = DEFAULT_ADMIN_PIN (12345678)
 *  - Change-PIN wizard: currentUserPin / currentAdminPin are user-entered
 *
 * YubiKey hardware minimum lengths:
 *   User PIN  — 6 characters
 *   Admin PIN — 8 characters
 *
 * Security: every PIN is delivered via the child's stdin (consumed by ykman's
 * click `hide_input` prompts) instead of `--pin` / `--admin-pin` argv values.
 * Passing PINs on the command line would expose them to other processes via
 * `ps`/Task Manager.  `detached: true` ensures the child has no controlling
 * terminal so Python's `getpass` falls back to reading stdin instead of
 * /dev/tty (which would otherwise block when the app was launched from a
 * real terminal, e.g. during development with `npm start`).
 */
async function changePins(currentUserPin, currentAdminPin, newUserPin, newAdminPin, sendProgress) {
  const ykman = await findYkmanPath();
  if (!ykman) throw new Error('ykman not found.');

  // Validate every PIN up front so we fail before touching the card.
  assertSafePin(currentUserPin,  'Current User PIN',  USER_PIN_MIN_LEN);
  assertSafePin(currentAdminPin, 'Current Admin PIN', ADMIN_PIN_MIN_LEN);
  assertSafePin(newUserPin,      'New User PIN',      USER_PIN_MIN_LEN);
  assertSafePin(newAdminPin,     'New Admin PIN',     ADMIN_PIN_MIN_LEN);

  sendProgress('Changing User PIN...', 'info');
  // ykman's change-pin click command prompts in this order:
  //   1. "Enter the current PIN"
  //   2. "Enter the new PIN"
  //   3. "Repeat for confirmation" (confirmation_prompt=True)
  await runStreaming(ykman, ['openpgp', 'access', 'change-pin'], sendProgress, {
    stdinInput: `${currentUserPin}\n${newUserPin}\n${newUserPin}\n`,
    detached:   !IS_WIN,
  });
  sendProgress('User PIN changed successfully.', 'success');

  sendProgress('Changing Admin PIN...', 'info');
  // ykman's change-admin-pin uses the same 3-line prompt pattern.
  await runStreaming(ykman, ['openpgp', 'access', 'change-admin-pin'], sendProgress, {
    stdinInput: `${currentAdminPin}\n${newAdminPin}\n${newAdminPin}\n`,
    detached:   !IS_WIN,
  });
  sendProgress('Admin PIN changed successfully.', 'success');

  // ykman PIN operations communicate directly with the card and leave the
  // gpg-agent / scdaemon with a stale card connection.  Reset both daemons
  // and re-establish the card link so subsequent GPG operations work cleanly.
  sendProgress('Resetting GPG card connection...', 'info');
  await reloadGpgAgent(null);
  const gpgPath = await findGpgPath();
  if (gpgPath) {
    try { await execPromise(gpgPath, ['--card-status']); } catch (_) {}
  }
  sendProgress('Card connection refreshed.', 'success');
}

/**
 * Convenience wrapper for the new-setup pathway.  Encapsulates the factory
 * default PINs inside the handler so the renderer never has to know them
 * or transmit them as plaintext over IPC.
 *
 * Called immediately after `resetOpenPGP` + key generation, when the card
 * PINs are guaranteed to still be at factory defaults.
 */
async function changeDefaultPinsToUserChoice(newUserPin, newAdminPin, sendProgress) {
  return changePins(DEFAULT_USER_PIN, DEFAULT_ADMIN_PIN, newUserPin, newAdminPin, sendProgress);
}

/**
 * Unblock a blocked User PIN using the Admin PIN.
 *
 * After 3 incorrect User PIN attempts the User PIN is blocked.
 * This command resets it to a new value in a single ykman call using
 * the Admin PIN (PW3) as the authority credential.
 *
 * IMPORTANT: If the Admin PIN is also blocked (3 wrong Admin PIN attempts),
 * only a full factory reset can recover the card — direct the user to the
 * New YubiKey / Lost Key pathway instead.
 */
async function unblockPin(adminPin, newUserPin, sendProgress) {
  const ykman = await findYkmanPath();
  if (!ykman) throw new Error('ykman not found.');

  // Validate every PIN up front — see security note on changePins() above.
  assertSafePin(adminPin,   'Admin PIN',     ADMIN_PIN_MIN_LEN);
  assertSafePin(newUserPin, 'New User PIN',  USER_PIN_MIN_LEN);

  sendProgress('Unblocking User PIN using Admin PIN...', 'info');
  // ykman's unblock-pin click command prompts in this order:
  //   1. "Enter the Admin PIN"
  //   2. "Enter the new PIN"
  //   3. "Repeat for confirmation" (confirmation_prompt=True)
  await runStreaming(ykman, ['openpgp', 'access', 'unblock-pin'], sendProgress, {
    stdinInput: `${adminPin}\n${newUserPin}\n${newUserPin}\n`,
    detached:   !IS_WIN,
  });
  sendProgress('User PIN unblocked and reset to new value successfully.', 'success');

  // Same scdaemon stale-connection cleanup as changePins.
  sendProgress('Resetting GPG card connection...', 'info');
  await reloadGpgAgent(null);
  const gpgPath = await findGpgPath();
  if (gpgPath) {
    try { await execPromise(gpgPath, ['--card-status']); } catch (_) {}
  }
  sendProgress('Card connection refreshed.', 'success');
}

/**
 * Sign a small test message using the YubiKey.
 * The user will be prompted by pinentry to enter their PIN (default: 123456)
 * and then to touch the YubiKey.
 *
 * @param {string|null} email  When provided, passes `-u <email>` so GPG uses
 *                             the YubiKey's key rather than whatever the
 *                             default key happens to be.  Pass null or '' for
 *                             the migrate pathway where the email is unknown.
 * @param {Function} sendProgress
 * Returns { success: boolean, error?: string }.
 */
async function testSigning(email, sendProgress) {
  const gpgPath = await findGpgPath();
  if (!gpgPath) throw new Error('GPG not found.');

  // Drop stale scdaemon state from prior ykman / gpg --card-edit steps, but
  // keep gpg-agent running so pinentry stays warm.  A full gpg-agent kill
  // here routinely delays the PIN dialog by 30–60 s on Windows.
  sendProgress('Preparing card connection...', 'info');
  await reloadScdaemonOnly(null);
  await new Promise(r => setTimeout(r, POST_SCDAEMON_RELOAD_SETTLE_MS));

  // Retry gpg --card-status up to 3 times, capturing the output each time.
  // We need the card's current signature-key fingerprint so we can:
  //   (a) sign with -u <fingerprint>! instead of -u <email>, which forces GPG
  //       to use the key that is actually on the card rather than whichever
  //       stub it happens to select when multiple stubs share the same email;
  //   (b) proactively purge any orphaned stubs from prior setup runs before
  //       the sign attempt so they cannot interfere.
  let cardReady        = false;
  let cardFingerprint  = null;   // 40-char hex FP of the card's signing key
  let cardStatusOutput = '';

  for (let attempt = 0; attempt < 3; attempt++) {
    if (attempt > 0) await new Promise(r => setTimeout(r, RETRY_SETTLE_MS));
    try {
      const { stdout, stderr } = await execPromise(gpgPath, ['--card-status']);
      cardStatusOutput  = stdout + (stderr || '');
      cardFingerprint   = parseCardSignatureFingerprint(cardStatusOutput);
      cardReady         = true;
      break;
    } catch (_) {}
  }

  if (!cardReady) {
    sendProgress(
      'Warning: could not verify YubiKey connection after 3 attempts. ' +
      'Make sure the key is inserted and try again.',
      'warning',
    );
    // Do not throw here — let the signing attempt surface a clearer error
    // if the card is truly absent.
  }

  // Proactively purge any orphaned stubs from previous setup runs.
  // "No secret key" occurs when GPG selects a dead stub (pointing to a key
  // that is no longer on the card) before it even tries to ask for the PIN.
  // Doing this before the first sign attempt avoids a redundant failure.
  // purgeStaleKeysForEmail handles sec>, sec#, and orphaned public keys — all
  // three types that accumulate across repeated setup runs on the same email.
  if (email && cardFingerprint) {
    await purgeStaleKeysForEmail(email, gpgPath, cardFingerprint, sendProgress).catch(() => {});
  }

  // Use the card fingerprint directly when available.  The trailing '!' makes
  // GPG match that exact key rather than any key sharing the email UID.
  // This is more reliable than -u <email> when multiple stubs coexist.
  const signingKeyRef = cardFingerprint ? `${cardFingerprint}!` : email;

  if (cardFingerprint) {
    sendProgress(`Using card key …${cardFingerprint.slice(-8)} for signing.`, 'info');
  }

  const keySelector = email ? ` for ${email}` : '';
  if (IS_WIN) {
    sendProgress(
      'Opening the PIN entry window — this can take up to a minute the first time. ' +
      'Check the taskbar if you do not see it.',
      'warning',
    );
  }
  sendProgress(
    `Testing signing${keySelector} — enter your PIN in the popup, then touch your YubiKey...`,
    'info',
  );

  // Create a fresh per-call temp directory inside the OS tmpdir.  Using
  // mkdtemp gives a unique, unguessable path so another local user can't
  // pre-create a symlink at `gpg-bridge-test-<timestamp>.txt` pointing at
  // a sensitive file (which fs.writeFile would otherwise follow and clobber).
  // The 'wx' flag belt-and-braces refuses to open an existing file.
  const tmpDir  = await fs.mkdtemp(path.join(os.tmpdir(), 'gpg-bridge-test-'));
  const tmpFile = path.join(tmpDir, 'verification.txt');
  await fs.writeFile(tmpFile, 'GPG Bridge setup verification\n', { encoding: 'utf8', flag: 'wx' });

  const gpgArgs = ['--clearsign', '--no-tty', '--output', '-'];
  if (signingKeyRef) gpgArgs.push('-u', signingKeyRef);
  gpgArgs.push(tmpFile);

  try {
    await runStreaming(gpgPath, gpgArgs, sendProgress);
    sendProgress('Test signing successful!', 'success');
    return { success: true };
  } catch (err) {
    const isNoSecretKey = /No secret key|no secret key/i.test(err.message);

    // If signing still fails with "No secret key" despite targeting the card
    // fingerprint directly, it usually means scdaemon can see the card but
    // cannot retrieve the key (e.g., the card key doesn't match the stub
    // fingerprint, or the card was reset after the stub was written).
    // Reload the agent, re-run card-status to rebuild the stub from scratch,
    // and retry once more before giving up.
    if (isNoSecretKey) {
      sendProgress('Signing failed — fully reloading GPG agent and retrying...', 'warning');
      try {
        await reloadGpgAgent(null);
        await new Promise(r => setTimeout(r, POST_AGENT_RELOAD_SETTLE_MS));

        // Re-read card-status to rebuild the stub now that the agent is fresh.
        let retryCardFp = cardFingerprint;
        try {
          const { stdout: cs2, stderr: cs2e } = await execPromise(gpgPath, ['--card-status']);
          retryCardFp = parseCardSignatureFingerprint(cs2 + (cs2e || '')) || retryCardFp;
        } catch (_) {}

        // Build a fresh arg list in case the fingerprint was updated.
        const retryRef  = retryCardFp ? `${retryCardFp}!` : signingKeyRef;
        const retryArgs = ['--clearsign', '--no-tty', '--output', '-'];
        if (retryRef) retryArgs.push('-u', retryRef);
        retryArgs.push(tmpFile);

        sendProgress(
          `Retrying signing${keySelector} — enter your PIN, then touch your YubiKey...`,
          'info',
        );
        await runStreaming(gpgPath, retryArgs, sendProgress);
        sendProgress('Test signing successful!', 'success');
        return { success: true };
      } catch (retryErr) {
        const detail = 'GPG cannot access the private key on the YubiKey. ' +
          'This can happen when the card was reset and old key stubs remain in ' +
          'the local keyring. Click Retry — the wizard will attempt to clean up ' +
          'stale keys automatically. If the problem persists, restart the setup ' +
          'wizard from step 1.';
        sendProgress(`Test signing failed: ${detail}`, 'error');
        return { success: false, error: detail };
      }
    }

    sendProgress(`Test signing failed: ${err.message}`, 'error');
    return { success: false, error: err.message };
  } finally {
    // Clean up both the file and its parent mkdtemp directory so we don't
    // leak per-run artefacts under /tmp.  Both calls are best-effort —
    // failure to unlink isn't fatal for the user-facing flow.
    try { await fs.unlink(tmpFile); } catch (_) {}
    // fs.rmdir is deprecated in Node 16+ for directory removal; fs.rm with
    // { recursive: true, force: true } is the current equivalent.
    try { await fs.rm(tmpDir, { recursive: true, force: true }); } catch (_) {}
  }
}

/**
 * List the fingerprints of every YubiKey-backed signing key currently
 * registered with the local GPG keyring.  Throws a descriptive Error if
 * none are present.
 *
 * Returns the array of 40-char hex fingerprints (no spaces) — typically
 * a single entry, but multiple are supported if more than one YubiKey
 * has been registered against this user account.
 */
async function findCardBackedKeyFingerprints() {
  const gpgPath = await findGpgPath();
  if (!gpgPath) throw new Error('GPG not found. Make sure GPG is installed via the PGP Key Setup wizard.');

  // Parse `gpg --list-secret-keys --with-colons`.  Each primary-key block
  // starts with a "sec" / "sec>" / "sec#" record:
  //   "sec"  – full private key stored locally
  //   "sec>" – card stub: key material lives on a smartcard
  //   "sec#" – stub with no available secret part (offline master, etc.)
  // We want sec> primarily; "sec" is accepted too in case some GPG builds
  // report a stub without the ">" suffix after `gpg --card-status`.
  const cardFingerprints = [];
  let stdout;
  try {
    ({ stdout } = await execPromise(gpgPath, ['--list-secret-keys', '--with-colons']));
  } catch (err) {
    throw new Error(
      `Could not list secret keys: ${err.stderr || err.message}. ` +
      'Make sure your YubiKey is inserted and GPG is configured.'
    );
  }

  let lastWasCardSec = false;
  for (const line of stdout.split('\n')) {
    const fields = line.split(':');
    if (fields[0] === 'sec>' || fields[0] === 'sec') {
      lastWasCardSec = true;
    } else if (fields[0] === 'fpr' && lastWasCardSec) {
      const fp = fields[9];
      if (fp) cardFingerprints.push(fp);
      lastWasCardSec = false;
    } else if (fields[0] !== 'uid' && fields[0] !== 'ssb' && fields[0] !== 'ssb>') {
      // Reset on any record that isn't a UID, subkey, or fpr — those don't
      // close out the primary-key block, but anything else does.
      lastWasCardSec = false;
    }
  }

  if (cardFingerprints.length === 0) {
    throw new Error(
      'No YubiKey-backed key found in the local keyring. ' +
      'Make sure your YubiKey is inserted and has been registered with GPG ' +
      '(run the PGP Key Setup wizard if this is a new installation).'
    );
  }
  return cardFingerprints;
}

/**
 * Export the public key for every YubiKey-backed signing key in the local
 * keyring as a single ASCII-armored block written to `destPath`.
 *
 * Used by the "Export Public Key for Transfer" button in the main window and
 * tray menu so a user can prepare a file to bring to a new computer without
 * opening a terminal.
 *
 * @param {string} destPath  Absolute path where the .asc file should be written.
 * @returns {{ fingerprints: string[], destPath: string }}
 */
async function exportPublicKeyForTransfer(destPath) {
  if (!destPath || typeof destPath !== 'string') {
    throw new Error('exportPublicKeyForTransfer requires a destination path; use findCardBackedKeyFingerprints() for a pre-check.');
  }
  const gpgPath = await findGpgPath();
  if (!gpgPath) throw new Error('GPG not found. Make sure GPG is installed via the PGP Key Setup wizard.');

  // Validate that at least one card-backed key exists before doing any work.
  const cardFingerprints = await findCardBackedKeyFingerprints();

  // Export all card-backed keys into one armored block.
  let armoredKey = '';
  try {
    const { stdout } = await execPromise(gpgPath, [
      '--export', '--armor', ...cardFingerprints,
    ]);
    armoredKey = stdout;
  } catch (err) {
    throw new Error(`gpg --export failed: ${err.stderr || err.message}`);
  }

  if (!armoredKey.trim()) {
    throw new Error(
      'GPG exported an empty key block. ' +
      'The public key may be missing from the keyring — try running gpg --card-status first.'
    );
  }

  await fs.writeFile(destPath, armoredKey, 'utf8');
  return { fingerprints: cardFingerprints, destPath };
}

module.exports = {
  checkDependencies,
  autoInstallDependencies,
  configureGpgAgent,
  reloadGpgAgent,
  detectYubiKey,
  resetOpenPGP,
  setKeyAttributes,
  generateKeyOnCard,
  findCardBackedKeyFingerprints,
  exportPublicKeyForTransfer,
  importCardStub,
  importPublicKeyFromFile,
  setTouchPolicy,
  changePins,
  changeDefaultPinsToUserChoice,
  unblockPin,
  testSigning,
  // Exposed for the main process's before-quit hook so detached ykman
  // children (Unix process-group leaders) are reaped on app exit.
  killTrackedDetachedChildren,
};

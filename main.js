const { app, BrowserWindow, Tray, Menu, dialog, ipcMain } = require("electron");
if (require('electron-squirrel-startup')) app.quit();

const setupHandler = require('./setup-handler');
const path = require("path");
const os   = require("os");
const WebSocket = require("ws");
const { execFile, spawn } = require("child_process");
const fs = require("fs").promises;
const { z } = require("zod");
const { createServer } = require('https');
const crypto = require('crypto');
const tmp = require("tmp-promise")
const isMac = process.platform === 'darwin'

const { loadCertificates } = require('./certs.js');

tmp.setGracefulCleanup()

// Temporary directory location
let tempDir

// gpg path - we use this global variable to memo-ise the findGpgPath function
let GPG_Path = null

// Schema Definitions
const GpgKeySchema = z.object({
  fingerprint: z.string(),
  uid: z.string(),
  pubkey: z.string(),
});

const OutboundPayloadSchema = z.object({
  message: z.string().optional(),
  name: z.string().optional(),
  version: z.string().optional(),
  communication: z.string(),
  signature: z.string().optional(),
  error: z.string().optional(),
  gpgkeys: z.array(GpgKeySchema).optional(),
});

const InboundPayloadSchema = z.object({
  command: z.enum(["sign", "getkeys", "version", "importkey", "passcode"]),
  message: z.string().optional(),
  fingerprint: z.string().optional(),
});

// Electron App Variables
let mainWindow;
let tray = null;

// Function to create the main window
function createWindow() {
  mainWindow = new BrowserWindow({
    width: 500,
    height: 700,
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      preload: path.join(__dirname, "preload.js"),
    },
  });

  mainWindow.loadFile("index.html");

  // Wait for the window to finish loading before setting up the WebSocket server
  mainWindow.webContents.on("did-finish-load", async () => {
    console.log(`${app.getName()} ${app.getVersion()}`)
    const GPG_PATH = await findGpgPath();
    console.log("Using gpg executable ", GPG_PATH);
    setupWebSocketServer();

  });

  const template = [
    // { role: 'appMenu' }
    ...(isMac
      ? [{
          label: app.name,
          submenu: [
            { role: 'about' },
            { type: 'separator' },
            { role: 'services' },
            { type: 'separator' },
            { role: 'hide' },
            { role: 'hideOthers' },
            { role: 'unhide' },
            { type: 'separator' },
            { role: 'quit' }
          ]
        }]
      : []),
    // { role: 'fileMenu' }
    {
      label: 'File',
      submenu: [
        isMac ? { role: 'close' } : { role: 'quit' }
      ]
    },
    // { role: 'editMenu' }
    // Required for cut/copy/paste keyboard shortcuts to work in all windows.
    // Without this, macOS never registers the clipboard roles with the app.
    {
      label: 'Edit',
      submenu: [
        { role: 'undo' },
        { role: 'redo' },
        { type: 'separator' },
        { role: 'cut' },
        { role: 'copy' },
        { role: 'paste' },
        ...(isMac
          ? [
              { role: 'pasteAndMatchStyle' },
              { role: 'delete' },
              { role: 'selectAll' },
              { type: 'separator' },
              {
                label: 'Speech',
                submenu: [
                  { role: 'startSpeaking' },
                  { role: 'stopSpeaking' },
                ],
              },
            ]
          : [
              { role: 'delete' },
              { type: 'separator' },
              { role: 'selectAll' },
            ]),
      ]
    },
    {
      label: 'YubiKey',
      submenu: [
        {
          label: '🔑 PGP Key Setup',
          click: () => openSetupWindow(),
        },
        { type: 'separator' },
        {
          label: '🔒 Change PINs',
          click: () => openSetupWindow('change-pin'),
        },
        {
          label: '🔓 Unblock User PIN',
          click: () => openSetupWindow('unblock-pin'),
        },
        { type: 'separator' },
        {
          label: '📤 Export Public Key for Transfer...',
          // .catch() is required because Electron menu click handlers discard
          // the returned promise — an unhandled rejection here would be silent.
          click: () => exportPublicKeyDialog().catch((err) => {
            console.error('exportPublicKeyDialog (menu bar) failed:', err);
          }),
        },
      ]
    },
    {
      role: 'help',
      submenu: [
        {
          label: 'About',
          click: async () => {
            const { shell } = require('electron')
            await shell.openExternal('https://github.com/unchained-capital/gpg-bridge')
          }
        }
      ]
    }
  ]

  const menu = Menu.buildFromTemplate(template)
  Menu.setApplicationMenu(menu)
}

// Function to create the system tray
function createTray() {
  tray = new Tray(path.join(__dirname, "icons", "png", "32x32.png"));
  const contextMenu = Menu.buildFromTemplate([
    {
      label: "Show GPG Bridge UI",
      click: () => {
        mainWindow.show();
      },
    },
    { type: "separator" },
    {
      label: "🔑 PGP Key Setup",
      click: () => openSetupWindow(),
    },
    {
      label: "🔒 Change PINs",
      click: () => openSetupWindow('change-pin'),
    },
    {
      label: "🔓 Unblock User PIN",
      click: () => openSetupWindow('unblock-pin'),
    },
    {
      label: "📤 Export Public Key for Transfer...",
      click: () => exportPublicKeyDialog().catch((err) => {
        console.error('exportPublicKeyDialog (tray) failed:', err);
      }),
    },
    { type: "separator" },
    {
      label: "Quit",
      click: () => {
        app.quit();
      },
    },
  ]);
  tray.setToolTip("GPG Bridge");
  tray.setContextMenu(contextMenu);
}

// Function to send messages to the renderer process
function sendToRenderer(channel, data) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, data);
  }
}

const acceptableRemoteHosts = ['::1', '127.0.0.1', 'localhost'];

// crypto.getRandomValues fills a typed array in place, so we allocate a
// single-element Uint32Array, read the random uint32 back out, then reduce
// it into the 6-digit range (0–999_999) and zero-pad to a fixed width.
const passCode = (crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000).toString().padStart(6, '0');

// Constant-time string comparison to avoid leaking secret length/content via
// timing side-channels. timingSafeEqual requires equal-length buffers, so we
// guard on length first; the passcode length is fixed and not itself secret.
function safeStringCompare(userInput, secretString) {
  if (typeof userInput !== 'string' || typeof secretString !== 'string') {
    return false;
  }
  const inputBuffer = Buffer.from(userInput);
  const secretBuffer = Buffer.from(secretString);
  if (inputBuffer.length !== secretBuffer.length) {
    return false;
  }
  return crypto.timingSafeEqual(inputBuffer, secretBuffer);
}

// WebSocket Server Setup

let wss;
let httpsServer;

const assetsDir = path.join(__dirname, 'assets');
console.log('INFO assetsDir =', assetsDir);

async function setupWebSocketServer() {
  try {
    const {privateKey, certificate} = await loadCertificates();
    const credentials = { key: privateKey, cert: certificate };

    httpsServer = createServer(credentials);
    wss = new WebSocket.Server({ 
      // we hook the server up below so we can serve an HTML page too.
      noServer: true,
      verifyClient: ({secure, req}) => {
        if (!secure) {
          return false;
        }
        const remoteHost = req?.socket?.remoteAddress ?? 'NULL';
        if (!acceptableRemoteHosts.includes(remoteHost)) {
          return false;
        }
        return true;
      }
    });
  } catch (e) {
    console.error(e);
    console.log("Error starting server on port 5151")
    console.error("Shutting down in 5 seconds");
    setTimeout(() => { app.quit(); }, 5000);
  }

  wss.on("error", (msg) => {
    console.error(msg);
    console.error("Shutting down in 5 seconds");
    setTimeout(() => { app.quit(); }, 5000);
  });

  wss.on("connection", (ws) => {
    console.log("WebSocket connection opened.");

    let authenticated = false;

    ws.on("message", async (message) => {
      try {
        const parsedPayload = InboundPayloadSchema.parse(JSON.parse(message));

        if (parsedPayload.command === "passcode") {
          if (safeStringCompare(parsedPayload.message, passCode)) {
            authenticated = true;
            sendMessage(ws, { communication: "Authentication successful." });
            return;
          } else {
            sendMessage(ws, { communication: "Incorrect passcode." });
            return;
          }
        }
        
        if (!authenticated) {
          sendMessage(ws, { communication: "You must authenticate." });
          return;
        }
        if (parsedPayload.command === "sign") {
          await handleSignRequest(
            ws,
            parsedPayload.message,
            parsedPayload.fingerprint
          );
        } else if (parsedPayload.command === "getkeys") {
          await handleGetGpgPubKeys(ws);
        } else if (parsedPayload.command === "version") {
          await handleGetVersion(ws);
        } else if (parsedPayload.command === "importkey") {
          await handleImportKey(ws, parsedPayload.message);
        }
        else {
          sendMessage(ws, { communication: "Unknown command." });
          console.error(`Unknown command ${parsedPayload.command}`)
        }
      } catch (error) {
        sendMessage(ws, { communication: "Invalid payload." });
        console.error(`Invalid payload. ${error}`)
      }
    });

    ws.on("close", (code, reason) => {
      console.log(
        `WebSocket connection closed. Code: ${code}, Reason: ${reason}`
      );
    });
  });

  // Send initial server status to the renderer
  sendToRenderer("server-status", { running: true, port: 5151, passCode });

  // Optionally, handle server closure
  wss.on("close", () => {
    sendToRenderer("server-status", { running: false });
  });

  httpsServer.on('upgrade', function upgrade(request, socket, head) {
    wss.handleUpgrade(request, socket, head, function done(ws) {
      wss.emit('connection', ws, request);
    });
  });
  const pathModule = path;
  httpsServer.on('request', async function(req, res) {
    const {method, url} = req;
    if (method !== 'GET') {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not Found');
    }

    const contentMap = {
      '/connect': {
        encoding: 'utf8',
        contentType: 'text/html',
        path: pathModule.join(assetsDir, 'success.html'),
      },
      '/assets/bridge.png': {
        encoding: undefined,
        contentType: 'image/png',
        path: pathModule.join(assetsDir, 'bridge.png'),
      },
      '/assets/favicon.png': {
        encoding: undefined,
        contentType: 'image/png',
        path: pathModule.join(assetsDir, 'Unchained_Favicon.png'),
      }
    }
    const content = contentMap[url];
    if (!content) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not Found');
    }

    const { encoding, contentType, path } = content;
    const body = await fs.readFile(path, encoding);
    res.writeHead(200, { 'Content-Type': contentType });
    res.end(body);
  });

  httpsServer.listen(5151, () => {
      console.log('Secure WebSocket server listening on port 5151');
  });
}

// Helper Functions

async function handleSignRequest(ws, messageToSign, fingerprint) {
  const GPG_PATH = await findGpgPath();
  try {
    // Decode the message from base64
    const decodedMessage = Buffer.from(messageToSign, "base64");

    // Define the temporary file path
    const tempFilePath = path.join(tempDir.path, `message_${Date.now()}.txt`);
    await fs.writeFile(tempFilePath, decodedMessage);

    // Notify the client about the signing process
    sendMessage(ws, {
      communication: "Signing process started. Please touch your YubiKey.",
    });

    console.log(`Signing message with key\n${fingerprint}`)

    // Send a message to the renderer process to update the UI
    sendToRenderer(
      "yubikey-touch-required",
      "You may need to touch your YubiKey to sign."
    );

    if (!GPG_PATH) {
      const errorMsg = "GPG executable not found.";
      console.error(errorMsg);
      sendMessage(ws, {
        communication: "Failed to start GPG process",
        error: errorMsg,
      });
      return;
    }

    // Execute the GPG command to sign the message using spawn
    const signProcess = spawn(GPG_PATH, [
      "--sign",
      "--detach-sign",
      "--armor",
      "--local-user",
      fingerprint,
      "--output",
      "-",
      "--no-tty",
      tempFilePath,
    ]);

    let stdout = "";
    let stderr = "";

    signProcess.stdout.on("data", (data) => {
      stdout += data.toString();
    });

    signProcess.stderr.on("data", (data) => {
      stderr += data.toString();
    });

    signProcess.on("error", (error) => {
      console.error("Error spawning GPG process:", error.message);
      sendMessage(ws, {
        communication: "Failed to start GPG process",
        error: error.message,
      });
    });

    signProcess.on("close", async (code) => {
      try {
        // Clean up the temporary file
        await fs.unlink(tempFilePath);
      } catch (cleanupError) {
        console.error("Error cleaning up temp file:", cleanupError);
      }

      if (code === 0) {
        // Signing successful
        console.log(`Successfully signed message with\n${fingerprint}.`)
        sendMessage(ws, {
          communication: "Message has been signed successfully.",
          message: messageToSign,
          signature: stdout,
        });
        // Inform the renderer that the signing is complete
        sendToRenderer("yubikey-touch-complete", "Signing process completed.");
      } else {
        // Signing failed
        console.error("GPG signing process failed:", stderr);
        sendMessage(ws, { communication: "Signing process failed." });
        sendMessage(ws, {
          communication: "Signing failed",
          error: stderr,
        });
        sendToRenderer("yubikey-touch-complete", "Signing process failed.");
      }
    });
  } catch (error) {
    console.error("Error in sign request:", error);
    sendMessage(ws, {
      communication: "Internal server error",
      error: error.message,
    });
  }
}

async function handleGetGpgPubKeys(ws) {
  console.log("Retrieving GPG public keys.")
  try {
    const keys = await getGpgKeys();
    if (keys && keys.length > 0) {
      console.log("GPG keys retrieved successfully.");
      sendMessage(ws, { communication: "Keys retrieved.", gpgkeys: keys });
    } else {
      console.error("No GPG keys found.");
      sendMessage(ws, { communication: "No GPG keys found.", gpgkeys: [] });
    }
  } catch (error) {
    console.error("Error retrieving GPG keys:", error);
    sendMessage(ws, {
      communication: "Failed to retrieve keys.",
      error: error.message,
    });
  }
}

async function getGpgKeys() {
  const GPG_PATH = await findGpgPath();
  return new Promise((resolve, reject) => {
    if (!GPG_PATH) {
      const errorMsg = "GPG executable not found.";
      console.error(errorMsg);
      return reject(new Error(errorMsg));
    }

    execFile(
        GPG_PATH,
      ["--list-keys", "--with-colons"],
      async (error, stdout, stderr) => {
        if (error) {
          console.error("Error listing GPG keys:", stderr);
          return reject(new Error(stderr));
        }

        const lines = stdout.split("\n");
        const keys = [];
        let currentKey = {};

        lines.forEach((line) => {
          const parts = line.split(":");
          if (parts[0] === "pub") {
            currentKey = {
              fingerprint: "",
              uid: "",
              pubkey: "",
            };
          } else if (parts[0] === "fpr") {
            currentKey.fingerprint = parts[9];
          } else if (parts[0] === "uid") {
            currentKey.uid = parts[9];
            keys.push({ ...currentKey });
          }
        });

        // Fetch armored keys using exec with Promises
        try {
          const armoredKeys = await Promise.all(
            keys.map((key) =>
              execPromise(
                 GPG_PATH,
                 [
                    "--export", "--armor", "--export-options",
                    "export-minimal", `${key.fingerprint}!`
                 ]
              ).then(
                ({ stdout }) => {
                  key.pubkey = stdout;
                },
                (err) => {
                  console.error(`Failed to retrieve pubkey ${key.fingerprint}.`, err);
                  key.pubkey = null;
                }
              )
            )
          );

          resolve(keys.filter((key)=>key.pubkey));
        } catch (err) {
          reject("Error retrieving keys");
        }
      }
    );
  });
}

async function handleGetVersion(ws) {
  sendMessage(ws, {
    name: app.getName(),
    version: app.getVersion(),
    communication: "version",
  });
}


function execPromise(command, args) {
  return new Promise((resolve, reject) => {
    execFile(command, args, (error, stdout, stderr) => {
      if (error) {
        reject(error);
      } else {
        resolve({ stdout, stderr });
      }
    });
  });
}

function sendMessage(ws, payload) {
  try {
    const validatedPayload = OutboundPayloadSchema.parse(payload);
    ws.send(JSON.stringify(validatedPayload));
  } catch (error) {
    console.error("Invalid outbound payload:", error);
  }
}

// Initialize Temporary Directory on App Startup
async function initializeApp() {
  tempDir = await tmp.dir()

  // Continue with other initialization tasks if necessary
}

// Function to find the GPG executable
async function findGpgPath() {
  if (GPG_Path) {
    return GPG_Path;
  }
  const possiblePaths = [
    "/usr/local/bin/gpg",
    "/opt/homebrew/bin/gpg", // For Apple Silicon Macs with Homebrew
    "/usr/bin/gpg",
    "/bin/gpg",
    "/opt/local/bin/gpg", // MacPorts installation path
    "/snap/bin/gpg", // Snap package installation path on Linux

    "C:\\Program Files (x86)\\GnuPG\\bin\\gpg.exe", // Windows path (32-bit)
    "C:\\Program Files\\GnuPG\\bin\\gpg.exe", // Windows path (64-bit)
    "C:\\Program Files\\Git\\usr\\bin\\gpg.exe", // Git for Windows path

    process.env.ProgramFiles + "\\GnuPG\\bin\\gpg.exe", // Dynamic Windows path
    process.env["ProgramFiles(x86)"] + "\\GnuPG\\bin\\gpg.exe", // Dynamic Windows path (32-bit)

    // Add more paths if needed
  ];

  // Check if gpg is in PATH
  try {
    const { stdout } = await execPromise("which", ["gpg"]);
    if (stdout.trim()) {
      possiblePaths.unshift(stdout.trim());
    }
  } catch (error) {
    try {
      const { stdout } = await execPromise("where", ["gpg"]);
      if (stdout.trim()) {
        possiblePaths.unshift(stdout.trim());
      }
    } catch (error) {
      console.warn("GPG not found in PATH");
    }
  }

  for (const path of possiblePaths) {
    try {
      await fs.access(path, fs.constants.X_OK);
      GPG_Path = path;
      return path;
    } catch (error) {
      // Path not accessible or not executable, continue to next path
    }
  }

  console.error("GPG not found in any known paths.");
  return null;
}

// ─── Setup wizard window ──────────────────────────────────────────────────────

let setupWindow = null;

// Whether the setup wizard window may be closed without a confirmation prompt.
// Set to false by the renderer while an async operation is in progress so an
// accidental click on the red X cannot interrupt mid-process state.
let setupWindowCloseable = true;

// Guards against opening a second "Operation in progress" confirm dialog while
// the first is still on screen (e.g. user rage-clicks the red X).
let setupCloseDialogOpen = false;

// Human-readable titles for each wizard pathway, used to set the native
// window title so the OS title bar and taskbar show the right label.
const SETUP_WINDOW_TITLES = {
  'new':          'New YubiKey Setup',
  'migrate':      'New Computer Setup',
  'change-pin':   'Change PINs',
  'unblock-pin':  'Unblock User PIN',
};

/** Open (or focus) the one-shot setup wizard window.
 *
 * @param {string|null} pathway  Optional pathway key (e.g. 'change-pin',
 *   'unblock-pin').  When provided the wizard skips the welcome screen and
 *   starts directly at that pathway.  When the window is already open the
 *   pathway is forwarded via IPC so the wizard can navigate without a reload.
 */
function openSetupWindow(pathway = null) {
  const title = (pathway && SETUP_WINDOW_TITLES[pathway]) || 'PGP Key Setup';

  if (setupWindow && !setupWindow.isDestroyed()) {
    if (pathway) {
      setupWindow.setTitle(title);
      setupWindow.webContents.send('setup:navigate-pathway', pathway);
    }
    setupWindow.focus();
    return;
  }

  setupWindow = new BrowserWindow({
    width: 620,
    height: 720,
    resizable: false,
    title,
    // autoHideMenuBar avoids a brief menu-bar flash on Windows/Linux while
    // loadFile is in flight (setMenuBarVisibility called after loadFile lets
    // the bar render once before being hidden).
    autoHideMenuBar: true,
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      preload: path.join(__dirname, 'preload.js'),
    },
  });

  // Pass the requested pathway via URL hash so setup.js can read it on load.
  // loadFile's `hash` option sets window.location.hash without a network request.
  // Use __dirname so the path resolves correctly regardless of CWD (e.g. when
  // the app is launched from the macOS Dock or a packaged app bundle).
  setupWindow.loadFile(path.join(__dirname, 'setup.html'), pathway ? { hash: pathway } : {});

  // Intercept close events while an operation is in progress so the user
  // cannot accidentally interrupt key generation, PIN changes, etc.
  setupWindow.on('close', (event) => {
    if (setupWindowCloseable) return; // nothing running — allow close normally
    event.preventDefault();
    if (setupCloseDialogOpen) return; // dialog already on screen — don't stack
    setupCloseDialogOpen = true;
    const dialogParent = setupWindow; // capture in case it's nulled out below
    dialog.showMessageBox(dialogParent, {
      type:      'warning',
      title:     'Operation in progress',
      message:   'An operation is currently running.',
      detail:    'Closing now may leave your YubiKey in an incomplete or inconsistent state. Wait for the current step to finish, or close anyway if you want to start over.',
      buttons:   ['Keep window open', 'Close anyway'],
      defaultId: 0,
      cancelId:  0,
    }).then(({ response }) => {
      setupCloseDialogOpen = false;
      // The window may have been destroyed while the dialog was open (e.g.
      // app quit, force close).  Re-check before calling .close() on it.
      if (response === 1 && setupWindow && !setupWindow.isDestroyed()) {
        setupWindowCloseable = true;
        setupWindow.close();
      }
    }).catch(() => { setupCloseDialogOpen = false; });
  });

  setupWindow.on('closed', () => {
    setupWindowCloseable = true; // reset for the next time the window is opened
    setupCloseDialogOpen = false;
    setupWindow = null;
  });
}

// ─── Export public key dialog ─────────────────────────────────────────────────
//
// Triggered by the "Export Public Key for Transfer" button/menu item.
// Finds the YubiKey-backed key, opens a native save dialog, writes the armored
// public key, then shows a follow-up dialog explaining how to use the file.

async function exportPublicKeyDialog() {
  // Cheap pre-check: only list the keyring; no export, no card I/O beyond
  // what `gpg --list-secret-keys` already does.  Splits the validation
  // from the actual write so we don't perform redundant work and so the
  // user can be told *immediately* if there is no card-backed key.
  try {
    await setupHandler.findCardBackedKeyFingerprints();
  } catch (preCheckErr) {
    await dialog.showMessageBox({
      type: 'warning',
      title: 'Export Public Key',
      message: 'Could not find a YubiKey-backed key',
      detail: preCheckErr.message,
      buttons: ['OK'],
    });
    return;
  }

  // Prompt the user where to save the file.
  // Desktop is the standard location on both macOS and Windows:
  //   macOS   → ~/Desktop/gpg-bridge-public-key.asc
  //   Windows → C:\Users\<name>\Desktop\gpg-bridge-public-key.asc
  const saveResult = await dialog.showSaveDialog({
    title: 'Save Public Key for Transfer',
    defaultPath: path.join(os.homedir(), 'Desktop', 'gpg-bridge-public-key.asc'),
    filters: [
      { name: 'PGP Armored Key', extensions: ['asc'] },
      { name: 'All Files', extensions: ['*'] },
    ],
  });

  if (saveResult.canceled || !saveResult.filePath) return;

  // Write the file
  try {
    await setupHandler.exportPublicKeyForTransfer(saveResult.filePath);
  } catch (writeErr) {
    await dialog.showMessageBox({
      type: 'error',
      title: 'Export Failed',
      message: 'Could not export public key',
      detail: writeErr.message,
      buttons: ['OK'],
    });
    return;
  }

  // Success — tell the user what to do with the file
  await dialog.showMessageBox({
    type: 'info',
    title: 'Public Key Exported',
    message: 'Public key saved successfully',
    detail:
      `File: ${saveResult.filePath}\n\n` +
      'To set up a new computer (macOS or Windows):\n' +
      '1. Send this file to yourself via FlowCrypt (encrypted email).\n' +
      '2. On the new computer, open GPG Bridge and choose "Moving to a New Computer".\n' +
      '3. When prompted, click "Browse for Public Key File" and select this file.',
    buttons: ['OK'],
  });
}

// ─── Setup IPC handlers ───────────────────────────────────────────────────────
//
// Each handler forwards to setup-handler.js and streams progress events back
// to the renderer that made the invoke call via event.sender.send().
// These are registered once at app startup and persist for the app's lifetime.
//
// IPC contract: every handler registered through `safeHandle` returns a
// uniform envelope { ok: true, value } on success or { ok: false, error } on
// failure.  Handlers NEVER throw across the IPC boundary, which means:
//   1. Electron does not log "Error invoking remote method 'X'" to stderr,
//      so the main bridge window's console stays clean without the brittle
//      regex filter we used to rely on.
//   2. The renderer gets a predictable shape (see invokeAPI in setup.js).

function registerSetupHandlers() {
  // Helper: builds a sendProgress callback that routes to the invoking window.
  // Guards against the window being destroyed before the async operation finishes.
  const progress = (event) => (message, type) => {
    if (!event.sender.isDestroyed()) {
      event.sender.send('setup:progress', { message, type });
    }
  };

  // Wrap an async handler so exceptions become { ok:false, error } returns.
  // The handler's natural return value (anything) becomes { ok:true, value }.
  function safeHandle(channel, fn) {
    ipcMain.handle(channel, async (event, ...args) => {
      try {
        const value = await fn(event, ...args);
        return { ok: true, value };
      } catch (err) {
        const message = (err && err.message) ? err.message : String(err);
        // Log to stdout (not stderr) so the main bridge window doesn't pick
        // it up; the renderer surfaces the user-visible error itself.
        console.log(`[setup IPC] ${channel} failed: ${message}`);
        return { ok: false, error: message };
      }
    });
  }

  safeHandle('setup:get-platform', async () => process.platform);

  safeHandle('setup:check-dependencies', async () => {
    return setupHandler.checkDependencies();
  });

  safeHandle('setup:install-dependencies', async (event) => {
    await setupHandler.autoInstallDependencies(progress(event));
  });

  safeHandle('setup:configure-gpg-agent', async (event) => {
    await setupHandler.configureGpgAgent(progress(event));
  });

  safeHandle('setup:detect-yubikey', async () => {
    return setupHandler.detectYubiKey();
  });

  safeHandle('setup:reset-openpgp', async (event) => {
    await setupHandler.resetOpenPGP(progress(event));
  });

  safeHandle('setup:set-key-attributes', async (event) => {
    await setupHandler.setKeyAttributes(progress(event));
  });

  safeHandle('setup:generate-key', async (event, { name, email }) => {
    await setupHandler.generateKeyOnCard(name, email, progress(event));
  });

  safeHandle('setup:set-touch-policy', async (event) => {
    await setupHandler.setTouchPolicy(progress(event));
  });

  safeHandle('setup:import-card-stub', async (event) => {
    return await setupHandler.importCardStub(progress(event));
  });

  // Note: the "Export Public Key for Transfer" dialog is invoked directly
  // from the native menu bar and tray (see openSetupWindow / createTray /
  // the YubiKey menu submenu), which already run in the main process — they
  // call exportPublicKeyDialog() without going through IPC.  No renderer
  // path currently invokes it, so we don't expose an IPC handler for it.

  // File-picker fallback for the migrate pathway when keyserver lookup fails.
  // Opens a native open-file dialog, then imports the chosen public key file.
  // Returns an explicit { canceled, imported } object so the renderer can
  // discriminate the three outcomes (canceled / success / handler threw)
  // without relying on undefined.
  safeHandle('setup:import-public-key-file', async (event) => {
    // Attach the dialog to the setup window so it appears as a child sheet on
    // macOS and stays centred over the wizard on other platforms.  Guard
    // against the race between window destruction and the 'closed' event
    // (during which setupWindow is non-null but already destroyed).
    const dialogParent = (setupWindow && !setupWindow.isDestroyed()) ? setupWindow : null;
    const result = await dialog.showOpenDialog(dialogParent, {
      title: 'Select Public Key File',
      filters: [
        { name: 'PGP Public Key', extensions: ['asc', 'pgp', 'gpg', 'pub', 'txt'] },
        { name: 'All Files', extensions: ['*'] },
      ],
      properties: ['openFile'],
    });
    if (result.canceled || !result.filePaths.length) {
      return { canceled: true, imported: false };
    }
    await setupHandler.importPublicKeyFromFile(result.filePaths[0], progress(event));
    return { canceled: false, imported: true, filePath: result.filePaths[0] };
  });

  safeHandle('setup:change-pins', async (event, { currentUserPin, currentAdminPin, newUserPin, newAdminPin }) => {
    await setupHandler.changePins(currentUserPin, currentAdminPin, newUserPin, newAdminPin, progress(event));
  });

  // Convenience handler for the new-setup pathway.  The renderer only sends
  // the user's chosen PINs; the factory defaults are filled in here so the
  // renderer never needs to know or transmit them as plaintext over IPC.
  safeHandle('setup:change-default-pins', async (event, { newUserPin, newAdminPin }) => {
    await setupHandler.changeDefaultPinsToUserChoice(newUserPin, newAdminPin, progress(event));
  });

  safeHandle('setup:unblock-pin', async (event, { adminPin, newUserPin }) => {
    await setupHandler.unblockPin(adminPin, newUserPin, progress(event));
  });

  safeHandle('setup:test-signing', async (event, { email } = {}) => {
    return setupHandler.testSigning(email || null, progress(event));
  });

  // Renderer signals whether the window may be closed without confirmation.
  // Locked (false) while any async operation is running; unlocked on completion.
  ipcMain.on('setup:set-closeable', (_event, closeable) => {
    setupWindowCloseable = !!closeable;
  });

  // Renderer-triggered window open (from the Setup button in index.html)
  ipcMain.on('open-setup-window', (_event, pathway = null) => openSetupWindow(pathway));
}

// ─────────────────────────────────────────────────────────────────────────────

setupLogging();

// Electron App Event Listeners
app.whenReady().then(async () => {
  await initializeApp(); // Ensure 'temp' directory is created
  registerSetupHandlers();
  createWindow();
  createTray();

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      if (!mainWindow || mainWindow.isDestroyed()) {
        createWindow();
      }
    }
  });
});

// Quit when all windows are closed, except on macOS
app.on("window-all-closed", () => {
  if (process.platform !== "darwin") {
    app.exit(0);
  }
});

// Best-effort cleanup of any detached child processes (ykman) spawned by the
// setup wizard.  `detached:true` on Unix makes the child its own process-
// group leader so it would otherwise survive a parent crash; we kill the
// whole group here.
app.on("before-quit", () => {
  try { setupHandler.killTrackedDetachedChildren && setupHandler.killTrackedDetachedChildren(); }
  catch (_) { /* never block app quit on cleanup failure */ }
});

function setupLogging() {
  const originalLog = console.log;
  const originalError = console.error;
  const originalWarn = console.warn

  console.log = (...args) => {
    const logMessage = `${new Date().toLocaleTimeString()}  ${args.join(" ")}`;
    originalLog.apply(console, args);
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send("log-message", logMessage);
    }
  };

  console.error = (...args) => {
    const logMessage = `${new Date().toLocaleTimeString()}  ERROR: ${args.join(" ")}`;
    originalError.apply(console, args);
    // Setup-wizard IPC errors no longer reach console.error — they are
    // returned to the renderer as { ok:false, error } envelopes via
    // safeHandle(), so the wizard surfaces them in its own output panel.
    // Anything that reaches this path is a genuine main-process error
    // worth showing in the main bridge window's log.
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send("log-message", logMessage);
    }
  };
  console.warn = (...args) => {
    const logMessage = `${new Date().toLocaleTimeString()}  WARNING: ${args.join(" ")}`;
    originalWarn.apply(console, args);
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send("log-message", logMessage);
    }
  };

}

/**
 * @async
 * @param {WebSocket} ws - The WebSocket connection to respond through
 * @param {string} pgpPublicKey - The base64 encoded PGP key to import
 * @returns {Promise<void>}
 * @description Processes an incoming PGP key from a client and imports it to the system's keyring
 */
async function handleImportKey(ws, pgpPublicKey) {
  const GPG_PATH = await findGpgPath();
  try {
    const decodedMessage = Buffer.from(pgpPublicKey, "base64");
    const tempFilePath = path.join(tempDir.path, `key_${Date.now()}.asc`);
    await fs.writeFile(tempFilePath, decodedMessage);

    console.log("Key import process started.");
    sendMessage(ws, {
      communication: "Key import process started.",
    });

    if (!GPG_PATH) {
      const errorMsg = "GPG executable not found.";
      console.error(errorMsg);
      sendMessage(ws, {
        communication: "Failed to start GPG process",
        error: errorMsg,
      });
      return;
    }

    const ps = spawn(GPG_PATH, [
      "--import",
      tempFilePath,
    ]);

    let stdout = "";
    let stderr = "";

    ps.stdout.on("data", (data) => {
      stdout += data.toString();
    });

    ps.stderr.on("data", (data) => {
      stderr += data.toString();
    });

    ps.on("error", (error) => {
      console.error("Error spawning GPG process:", error.message);
      sendMessage(ws, {
        communication: "Failed to start GPG process",
        error: error.message,
      });
    });

    ps.on("close", async (code) => {
      try {
        await fs.unlink(tempFilePath);
      } catch (cleanupError) {
        console.error("Error cleaning up temp file:", cleanupError);
      }

      if (code === 0) {
        console.log("Key successfully imported.")
        sendMessage(ws, {
          communication: "Key successfully imported.",
          message: "done",
          out: stdout,
        });
      } else {
        console.error("GPG import process failed:", stderr);
        sendMessage(ws, { communication: "Import process failed." });
        sendMessage(ws, {
          communication: "import failed failed",
          error: stderr,
        });
      }
    });
  } catch (error) {
    console.error("Error in import request:", error);
    sendMessage(ws, {
      communication: "Internal server error",
      error: error.message,
    });
  }
}


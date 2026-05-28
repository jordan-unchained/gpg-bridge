const { contextBridge, ipcRenderer } = require("electron");

// ── Main window API ───────────────────────────────────────────────────────────

contextBridge.exposeInMainWorld("api", {
  onServerStatus: (callback) => ipcRenderer.on("server-status", callback),
});

contextBridge.exposeInMainWorld("electronAPI", {
  onLogMessage: (callback) =>
    ipcRenderer.on("log-message", (event, message) => callback(message)),
});

contextBridge.exposeInMainWorld("electron", {
  onYubiKeyTouchRequired: (callback) => {
    ipcRenderer.on("yubikey-touch-required", (_, message) => callback(message));
  },
  onYubiKeyTouchComplete: (callback) => {
    ipcRenderer.on("yubikey-touch-complete", (_, message) => callback(message));
  },
  openSetupWizard:    () => ipcRenderer.send("open-setup-window"),
  openChangePins:     () => ipcRenderer.send("open-setup-window", "change-pin"),
  openUnblockPin:     () => ipcRenderer.send("open-setup-window", "unblock-pin"),
  // Note: the Export Public Key feature is only triggered from the native
  // tray / menu-bar in main.js, never from the renderer.  We deliberately
  // do not expose an exportPublicKey() method here — leaving unused IPC
  // channels in the preload bridge enlarges the attack surface for little
  // benefit.  If the main window ever grows an in-page "Export" button,
  // re-add the exposure at that time.
});

// ── Setup wizard API (used by setup.html / setup.js) ─────────────────────────
//
// Each invoke call returns a Promise that resolves with the handler's return
// value.  Long-running operations also emit 'setup:progress' events back to
// this window while the invoke is pending.

contextBridge.exposeInMainWorld("setupAPI", {
  getPlatform:      () => ipcRenderer.invoke("setup:get-platform"),

  // Dependency management
  checkDeps:        () => ipcRenderer.invoke("setup:check-dependencies"),
  installDeps:      () => ipcRenderer.invoke("setup:install-dependencies"),

  // GPG agent
  configureGpgAgent: () => ipcRenderer.invoke("setup:configure-gpg-agent"),

  // YubiKey detection
  detectYubiKey:    () => ipcRenderer.invoke("setup:detect-yubikey"),

  // Card operations
  resetOpenPGP:     () => ipcRenderer.invoke("setup:reset-openpgp"),
  setKeyAttributes: () => ipcRenderer.invoke("setup:set-key-attributes"),
  generateKey:        (name, email) => ipcRenderer.invoke("setup:generate-key", { name, email }),
  setTouchPolicy:     () => ipcRenderer.invoke("setup:set-touch-policy"),

  // Key import (new-computer pathway)
  importCardStub:   () => ipcRenderer.invoke("setup:import-card-stub"),
  importPublicKeyFile: () => ipcRenderer.invoke("setup:import-public-key-file"),

  // PIN management
  changePins: (currentUserPin, currentAdminPin, newUserPin, newAdminPin) =>
    ipcRenderer.invoke("setup:change-pins", { currentUserPin, currentAdminPin, newUserPin, newAdminPin }),

  // Used by the new-setup pathway only.  The renderer never sees the factory
  // defaults — they live in the main process where they can't be observed by
  // a compromised renderer or by IPC inspection.
  changeDefaultPins: (newUserPin, newAdminPin) =>
    ipcRenderer.invoke("setup:change-default-pins", { newUserPin, newAdminPin }),

  unblockPin: (adminPin, newUserPin) =>
    ipcRenderer.invoke("setup:unblock-pin", { adminPin, newUserPin }),

  // Verification
  testSigning:      (email) => ipcRenderer.invoke("setup:test-signing", { email: email || null }),

  // Lock / unlock the window close button during async operations.
  // Pass false before starting an operation, true when it finishes.
  setCloseable: (val) => ipcRenderer.send('setup:set-closeable', val),

  // Streaming progress events sent back from main while an invoke is running.
  // callback receives { message: string, type: string }.
  // Returns a cleanup function so callers can deregister the listener when
  // the component/window is torn down (prevents listener accumulation on soft
  // re-renders or future soft-reload paths).
  onProgress: (callback) => {
    const listener = (_, data) => callback(data);
    ipcRenderer.on("setup:progress", listener);
    return () => ipcRenderer.removeListener("setup:progress", listener);
  },

  // Fired when the wizard is already open and the user triggers a different
  // pathway from the tray or menu bar.  callback receives the pathway key string.
  // Returns a cleanup function (same rationale as onProgress above).
  onNavigatePathway: (callback) => {
    const listener = (_, pathway) => callback(pathway);
    ipcRenderer.on("setup:navigate-pathway", listener);
    return () => ipcRenderer.removeListener("setup:navigate-pathway", listener);
  },
});

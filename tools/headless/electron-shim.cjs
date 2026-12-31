// Minimal Electron shim: lets app/electron/main.js load in plain Node (no GUI).
// All ipcMain.handle registrations are captured so the bridge can invoke them.
'use strict';
const path = require('path');
const os = require('os');
const { spawn } = require('child_process');

const handlers = new Map();

class Emitter {
  constructor() { this._listeners = new Map(); }
  on(ev, fn) { if (!this._listeners.has(ev)) this._listeners.set(ev, []); this._listeners.get(ev).push(fn); return this; }
  once(ev, fn) {
    const wrap = (...a) => { this._listeners.set(ev, (this._listeners.get(ev) || []).filter((x) => x !== wrap)); fn(...a); };
    return this.on(ev, wrap);
  }
  off(ev, fn) { if (this._listeners.has(ev)) this._listeners.set(ev, this._listeners.get(ev).filter((x) => x !== fn)); return this; }
  removeAllListeners(ev) { if (ev) this._listeners.delete(ev); else this._listeners.clear(); return this; }
  emit(ev, ...a) { for (const fn of (this._listeners.get(ev) || []).slice()) { try { fn(...a); } catch (e) { console.error(`[headless] listener ${ev} failed:`, e && e.message); } } return this; }
}

class WebContents extends Emitter {
  send() {}
  openDevTools() {}
  setWindowOpenHandler() {}
  reload() {}
  isDestroyed() { return true; }
  setZoomFactor() {}
  getURL() { return ''; }
}

class BrowserWindow extends Emitter {
  constructor() { super(); this.webContents = new WebContents(); this._destroyed = false; }
  static getAllWindows() { return []; }
  static fromWebContents() { return null; }
  loadFile() {}
  loadURL() {}
  show() {}
  hide() {}
  focus() {}
  maximize() {}
  unmaximize() {}
  minimize() {}
  restore() {}
  close() {}
  destroy() { this._destroyed = true; }
  isMaximized() { return false; }
  isMinimized() { return false; }
  isDestroyed() { return this._destroyed; }
  setTitle() {}
  setBounds() {}
  getBounds() { return { x: 0, y: 0, width: 1400, height: 900 }; }
}

const fs = require('fs');
const REPO_ROOT = path.join(__dirname, '..', '..');
// 本仓库布局：app 根 == 仓库根；userData 复用 Electron 桌面端目录（存在时）。
const defaultAppRoot = fs.existsSync(path.join(REPO_ROOT, 'electron', 'main.js'))
  ? REPO_ROOT
  : path.join(REPO_ROOT, 'app');
const defaultUserData = (() => {
  const electronUserData = process.env.APPDATA ? path.join(process.env.APPDATA, 'revbin') : null;
  if (electronUserData && fs.existsSync(electronUserData)) return electronUserData;
  return path.join(REPO_ROOT, 'runtime-data');
})();
const userDataDir = process.env.CTF_USER_DATA || process.env.RE_USER_DATA || defaultUserData;
const appRoot = process.env.CTF_APP_ROOT || defaultAppRoot;

const appState = { isPackaged: false, version: '1.12.0-headless' };
const appEvents = new Emitter();
const app = {
  get isPackaged() { return appState.isPackaged; },
  set isPackaged(v) { appState.isPackaged = !!v; },
  getAppPath() { return appRoot; },
  getAppPathAsync() { return Promise.resolve(appRoot); },
  getPath(name) {
    switch (name) {
      case 'userData': return userDataDir;
      case 'temp': return os.tmpdir();
      case 'home': return os.homedir();
      case 'logs': return path.join(userDataDir, 'logs');
      case 'appData': return process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming');
      case 'exe': return process.execPath;
      default: return path.join(userDataDir, String(name || 'data'));
    }
  },
  setPath() {},
  getVersion() { return appState.version; },
  getName() { return 'RevBin'; },
  getLocale() { return 'zh-CN'; },
  whenReady() {
    // Run the callback synchronously so config loads before require() returns.
    return {
      then(cb) { try { cb(); } catch (e) { console.error('[headless] whenReady callback failed:', e && e.stack || e); } return { catch() { return this; }, then() { return this; } }; },
      catch() { return this; },
    };
  },
  on(ev, fn) { appEvents.on(ev, fn); return this; },
  once(ev, fn) { appEvents.once(ev, fn); return this; },
  off(ev, fn) { appEvents.off(ev, fn); return this; },
  emit(ev, ...a) { appEvents.emit(ev, ...a); return this; },
  quit() {},
  exit() {},
  relaunch() {},
  commandLine: { appendSwitch() {}, appendArgument() {}, getSwitchValue() { return ''; }, hasSwitch() { return false; } },
  requestSingleInstanceLock() { return true; },
  releaseSingleInstanceLock() {},
  setAppUserModelId() {},
  setLoginItemSettings() {},
  getLoginItemSettings() { return { openAtLogin: false }; },
  disableHardwareAcceleration() {},
  addRecentDocument() {},
  clearRecentDocuments() {},
  isReady() { return true; },
};

const ipcMain = {
  handle(channel, fn) { handlers.set(channel, fn); },
  handleOnce(channel, fn) { handlers.set(channel, fn); },
  removeHandler(channel) { handlers.delete(channel); },
  on() { return this; },
  once() { return this; },
  removeAllListeners() { return this; },
};

const dialog = {
  showOpenDialog: async () => ({ canceled: true, filePaths: [] }),
  showOpenDialogSync: () => undefined,
  showSaveDialog: async () => ({ canceled: true, filePath: undefined }),
  showSaveDialogSync: () => undefined,
  showMessageBox: async () => ({ response: 0 }),
  showMessageBoxSync: () => 0,
  showErrorBox: () => {},
};

function openExternal(target) {
  return new Promise((resolve) => {
    try {
      if (process.platform === 'win32') {
        spawn('cmd', ['/c', 'start', '', String(target)], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
      }
      resolve('');
    } catch (e) { resolve(''); }
  });
}
const shell = {
  openExternal,
  openPath: (p) => openExternal(p),
  showItemInFolder: () => {},
  beep: () => {},
};

const Tray = class { setToolTip() {} setContextMenu() {} on() { return this; } destroy() {} };
const Menu = { buildFromTemplate() { return {}; }, setApplicationMenu() {} };
const nativeImage = { createFromPath() { return { isEmpty() { return true; }, resize() { return this; } }; } };
const clipboard = { writeText() {}, readText() { return ''; } };
const screen = { getPrimaryDisplay() { return { workAreaSize: { width: 1920, height: 1080 }, scaleFactor: 1 }; } };
const Notification = class { show() {} on() { return this; } };
const session = { defaultSession: { clearCache: async () => {} } };

const fakeEvent = { sender: { send() {}, isDestroyed() { return true; }, getURL() { return ''; } }, preventDefault() {}, reply() {} };

async function invoke(channel, ...args) {
  const fn = handlers.get(channel);
  if (!fn) {
    const err = new Error(`未知 IPC 通道: ${channel}（已注册 ${handlers.size} 个）`);
    err.code = 'UNKNOWN_IPC_CHANNEL';
    throw err;
  }
  return await fn(fakeEvent, ...args);
}

function listHandlers() { return [...handlers.keys()]; }

module.exports = {
  app, BrowserWindow, ipcMain, dialog, shell, Tray, Menu, nativeImage, clipboard, screen, Notification, session,
  __shim: { handlers, invoke, listHandlers, appRoot, userDataDir },
};

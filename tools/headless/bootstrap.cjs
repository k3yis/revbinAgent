// Loads the original Electron main process headlessly (no GUI): electron -> shim.
'use strict';
const Module = require('module');
const path = require('path');
const fs = require('fs');

const shimPath = path.join(__dirname, 'electron-shim.cjs');
const REPO_ROOT = path.resolve(__dirname, '..', '..');
// 本仓库布局：Electron 应用根 == 仓库根（electron/main.js 直接在根下）；
// 只有根下没有 electron/main.js 时才回退到旧的 <根>/app 布局。
const appRoot = process.env.CTF_APP_ROOT
  || (fs.existsSync(path.join(REPO_ROOT, 'electron', 'main.js')) ? REPO_ROOT : path.join(REPO_ROOT, 'app'));

// 跨平台 Python：原 main.js 里写死 spawn('python')；若本机只有 python3 / py -3，
// 在加载 main.js 前包装 child_process 的 python 调用（不改原项目源码）。
const pythonInfo = require('../lib/python-detect.cjs').detectPython(process.env);
if (pythonInfo && (pythonInfo.cmd !== 'python' || (pythonInfo.prefixArgs && pythonInfo.prefixArgs.length))) {
  const cp = require('child_process');
  const isPy = (cmd) => typeof cmd === 'string' && /^python(\.exe)?$/i.test(cmd);
  const mapArgs = (args) => [pythonInfo.cmd, [...(pythonInfo.prefixArgs || []), ...(Array.isArray(args) ? args : [])]];
  const origSpawn = cp.spawn;
  cp.spawn = function patchedSpawn(cmd, args, ...rest) {
    if (isPy(cmd)) { const [c, a] = mapArgs(args); return origSpawn.call(cp, c, a, ...rest); }
    return origSpawn.call(cp, cmd, args, ...rest);
  };
  const origSpawnSync = cp.spawnSync;
  cp.spawnSync = function patchedSpawnSync(cmd, args, ...rest) {
    if (isPy(cmd)) { const [c, a] = mapArgs(args); return origSpawnSync.call(cp, c, a, ...rest); }
    return origSpawnSync.call(cp, cmd, args, ...rest);
  };
  const origExecFile = cp.execFile;
  cp.execFile = function patchedExecFile(cmd, args, ...rest) {
    if (isPy(cmd)) { const [c, a] = mapArgs(args); return origExecFile.call(cp, c, a, ...rest); }
    return origExecFile.call(cp, cmd, args, ...rest);
  };
  const origExecFileSync = cp.execFileSync;
  cp.execFileSync = function patchedExecFileSync(cmd, args, ...rest) {
    if (isPy(cmd)) { const [c, a] = mapArgs(args); return origExecFileSync.call(cp, c, a, ...rest); }
    return origExecFileSync.call(cp, cmd, args, ...rest);
  };
}
process.env.CTF_APP_ROOT = appRoot;
if (!process.env.CTF_USER_DATA && !process.env.RE_USER_DATA) {
  // 复用 Electron 桌面端的真实 userData（%APPDATA%\revbin）：
  // 这样无头 CLI 与 GUI 共享同一份 config.json（体外工具路径、模型配置），无需二次配置。
  const electronUserData = process.env.APPDATA ? path.join(process.env.APPDATA, 'revbin') : null;
  process.env.CTF_USER_DATA = (electronUserData && fs.existsSync(electronUserData))
    ? electronUserData
    : path.resolve(REPO_ROOT, 'runtime-data');
}
// 原 main.js 的 saveConfig 假设 userData 已存在；无头/新环境先建目录
try { fs.mkdirSync(process.env.CTF_USER_DATA || process.env.RE_USER_DATA, { recursive: true }); } catch { /* ignore */ }

const origLoad = Module._load;
Module._load = function patchedLoad(request, parent, isMain) {
  if (request === 'electron') return require(shimPath);
  return origLoad.call(this, request, parent, isMain);
};

let mainExports;
let loadError = null;
try {
  // main.js registers all ipcMain handlers and, through the shim, runs its whenReady callback synchronously.
  mainExports = require(path.join(appRoot, 'electron', 'main.js'));
} catch (e) {
  loadError = e;
}
const shim = require(shimPath);

module.exports = {
  appRoot,
  shim,
  main: mainExports || null,
  loadError,
  ready: !!mainExports,
  python: pythonInfo || null,
};

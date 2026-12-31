#!/usr/bin/env node
// 跨机器/跨平台自适应自检：检查 Node/Python/依赖/技能/工具，可选初始化与修复本机路径。
// 用法：
//   node tools/setup.mjs [--root <工作区>] [--json]
//   node tools/setup.mjs --write [--discover-tools] [--prune-missing] [--install-deps]
'use strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { parseArgs, flagString, flagBool } from './lib/args.mjs';

const require = createRequire(import.meta.url);
const { detectPython, pythonArgs } = require('./lib/python-detect.cjs');
const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT_ROOT = path.resolve(HERE, '..');

function exists(p) { try { return fs.existsSync(p); } catch { return false; } }
function readJson(p, def) { try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch { return def; } }
function whichSync(cmd, env = process.env) {
  if (!cmd) return null;
  const isWin = process.platform === 'win32';
  const dirs = String(env.PATH || '').split(path.delimiter).filter(Boolean);
  const exts = isWin ? String(env.PATHEXT || '.EXE;.CMD;.BAT;.COM').split(';').filter(Boolean) : [''];
  const hasExt = path.extname(cmd);
  for (const dir of dirs) {
    const tries = hasExt ? [cmd] : exts.map((e) => cmd + e.toLowerCase()).concat(exts.map((e) => cmd + e.toUpperCase()), [cmd]);
    for (const name of tries) {
      const p = path.join(dir, name);
      try {
        if (fs.statSync(p).isFile()) {
          if (!isWin) { fs.accessSync(p, fs.constants.X_OK); }
          return p;
        }
      } catch { /* next */ }
    }
  }
  return null;
}
function isInsideDir(parent, child) {
  const rel = path.relative(path.resolve(parent), path.resolve(child));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

const TOOL_CANDIDATES = {
  ida: { env: 'IDA_PATH', bins: ['ida'] },
  ida64: { env: 'IDA64_PATH', bins: ['ida64', 'ida64.exe'] },
  die: { env: 'DIE_PATH', bins: ['die'] },
  diec: { env: 'DIEC_PATH', bins: ['diec', 'diec.exe'] },
  jeb: { env: 'JEB_PATH', bins: ['jeb', 'jeb.sh', 'jeb.exe'] },
  jadx: { env: 'JADX_PATH', bins: ['jadx', 'jadx.bat'] },
  pycdc: { env: 'PYCDC_PATH', bins: ['pycdc'] },
  pycdas: { env: 'PYCDAS_PATH', bins: ['pycdas'] },
  gdre_tools: { env: 'GDRE_TOOLS_PATH', bins: ['gdre_tools', 'gdre_tools.exe'] },
  dnspy: { env: 'DNSPY_PATH', bins: ['dnSpy.Console.exe', 'dnSpy.exe'] },
  goresym: { env: 'GORESYM_PATH', bins: ['GoReSym', 'GoReSym.exe', 'goresym'] },
  x64dbg: { env: 'X64DBG_PATH', bins: ['x64dbg', 'x64dbg.exe'] },
  upx: { env: 'UPX_PATH', bins: ['upx'] },
  apktool: { env: 'APKTOOL_PATH', bins: ['apktool', 'apktool.bat'] },
  apkckgj: { env: 'APKCKGJ_PATH', bins: ['apkckgj'] },
  vscode: { env: 'VSCODE_PATH', bins: ['code', 'code.cmd'] },
  jebMcpPy: { env: 'JEBMCPPY_PATH', bins: [] },
  burp: { env: 'BURP_PATH', bins: ['burpsuite', 'BurpSuitePro'] },
  nox_adb: { env: 'NOX_ADB_PATH', bins: ['nox_adb', 'nox_adb.exe'] },
};

function discoverTools() {
  const found = {};
  for (const [key, { env, bins }] of Object.entries(TOOL_CANDIDATES)) {
    const envVal = process.env[env];
    if (envVal && exists(envVal)) { found[key] = envVal; continue; }
    for (const b of bins) {
      const hit = whichSync(b);
      if (hit) { found[key] = hit; break; }
    }
  }
  return found;
}

async function runSetup(argv) {
  const { flags } = parseArgs(argv);
  const asJson = flagBool(flags, 'json');
  const write = flagBool(flags, 'write');
  const discover = flagBool(flags, 'discover-tools');
  const pruneMissing = flagBool(flags, 'prune-missing');
  const installDeps = flagBool(flags, 'install-deps');
  const strict = flagBool(flags, 'strict');
  const root = flagString(flags, 'root') ? path.resolve(flagString(flags, 'root')) : (process.env.CTF_WORKSPACE_ROOT || process.env.RE_WORKSPACE_HOME || SCRIPT_ROOT);
  const actions = [];
  const errors = [];
  const warnings = [];
  const hints = [];

  // ---- Node ----
  const nodeVersion = process.versions.node;
  const [nmaj, nmin] = nodeVersion.split('.').map(Number);
  let sqliteAvailable = false;
  let sqliteError = null;
  try { require('node:sqlite'); sqliteAvailable = true; } catch (e) { sqliteError = e.message; }
  const nodeOk = nmaj > 22 || (nmaj === 22 && nmin >= 5);
  if (!nodeOk) warnings.push(`Node ${nodeVersion} 低于推荐的 22.5+：仍可运行（检索回退 JS 扫描），建议升级 Node LTS。`);
  if (!sqliteAvailable) warnings.push('node:sqlite 不可用：检索使用 JS 扫描回退（不影响数据读写）。');

  // ---- app / 依赖 ----
  // 本仓库布局：Electron 应用根 == 仓库根（<root>/electron/main.js）；否则沿用 <root>/app。
  let appDir = flagString(flags, 'app-dir')
    ? path.resolve(flagString(flags, 'app-dir'))
    : (exists(path.join(root, 'electron', 'main.js')) ? root : path.join(root, 'app'));
  if (!exists(path.join(appDir, 'electron', 'main.js'))) {
    if (exists(path.join(SCRIPT_ROOT, 'electron', 'main.js'))) {
      appDir = SCRIPT_ROOT;
      warnings.push('工作区下没有 electron/main.js，使用与 tools/ 同级的仓库根。');
    } else if (exists(path.join(SCRIPT_ROOT, 'app', 'electron', 'main.js'))) {
      appDir = path.join(SCRIPT_ROOT, 'app');
      warnings.push('工作区下没有 app/，使用与 tools/ 同级的 app/。');
    }
  }
  const appPkg = readJson(path.join(appDir, 'package.json'), null);
  const requiredDeps = Object.keys(appPkg?.dependencies || {});
  const missingDeps = requiredDeps.filter((d) => !exists(path.join(appDir, 'node_modules', d)));
  const appOk = !!appPkg && exists(path.join(appDir, 'electron', 'main.js'));
  if (!appOk) errors.push('缺少原项目 app/（app/electron/main.js 或 app/package.json）');
  if (missingDeps.length) warnings.push(`app 依赖缺失：${missingDeps.join(', ')}（安装：cd app && npm install --omit=dev）`);

  // ---- Python ----
  const py = detectPython(process.env);
  const modules = {};
  if (py) {
    const script = "import importlib.util as u, json; print(json.dumps({m: bool(u.find_spec(m)) for m in ['z3','Crypto','capstone','angr','unicorn']}))";
    try {
      const r = spawnSync(py.cmd, pythonArgs(py, ['-c', script]), { encoding: 'utf8', timeout: 20000, windowsHide: true });
      if (r.status === 0) Object.assign(modules, JSON.parse(String(r.stdout).trim().split(/\r?\n/).pop()));
    } catch { /* ignore */ }
  } else {
    warnings.push('未找到 Python 3：需要它的工具（z3_solve/run_python/[VERIFY] 等）不可用。安装 Python 3 后重跑本脚本。');
  }
  if (py && !modules.z3) hints.push('可选 Python 包：python -m pip install z3-solver pycryptodome capstone');

  // ---- 工作区结构 / 技能 / Wiki ----
  // 本仓库技能在 <root>/skills（每个技能一个目录，内含 SKILL.md）。
  const skillDirs = [path.join(root, 'skills')].filter(exists);
  let skills = 0; const badSkills = [];
  const walkSkills = (d, depth = 0) => {
    if (!exists(d) || depth > 5) return;
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (e.isDirectory()) walkSkills(path.join(d, e.name), depth + 1);
      else if (e.name === 'SKILL.md') {
        skills++;
        const text = fs.readFileSync(path.join(d, e.name), 'utf8');
        if (!/^---\r?\n[\s\S]*?\bname:\s*[^\r\n]+\r?\n[\s\S]*?---/.test(text)) badSkills.push(path.relative(root, path.join(d, e.name)));
      }
    }
  };
  for (const d of skillDirs) walkSkills(d);
  if (!skills) warnings.push('未找到技能目录（<root>/skills）。');
  if (badSkills.length) warnings.push(`技能 frontmatter 异常：${badSkills.slice(0, 5).join(', ')}`);
  const wikiDir = path.join(appDir, 'wiki');
  let wikiCount = 0;
  if (exists(wikiDir)) {
    const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (e.name.toLowerCase().endsWith('.md')) wikiCount++; } };
    walk(wikiDir);
  }
  const templatesDir = path.join(root, 'templates');
  const templatesOk = exists(templatesDir) && fs.readdirSync(templatesDir).filter((n) => n.startsWith('writeup-') && n.endsWith('.md')).length >= 6;
  if (!templatesOk) warnings.push('templates/ 缺少题解模板（writeup-*.md，至少 6 个）。');

  // ---- 可移植配置检查 ----
  const configFile = path.join(root, 'config', 'config.json');
  const wsConfig = readJson(configFile, null);
  if (!wsConfig) warnings.push('缺少 config/config.json（运行 node tools/re.mjs init 或 setup --write 生成默认配置）。');
  const cfgProblems = [];
  for (const [k, v] of Object.entries(wsConfig?.paths || {})) {
    if (typeof v === 'string' && v && path.isAbsolute(v)) cfgProblems.push(`config.paths.${k} 是绝对路径（建议相对工作区）：${v}`);
  }
  const runtimeFile = process.env.CTF_USER_DATA ? path.join(process.env.CTF_USER_DATA, 'config.json') : path.join(root, 'runtime-data', 'config.json');
  const rt = readJson(runtimeFile, null);
  const stalePaths = [];
  const absolutePersonal = [];
  if (rt) {
    const checkPath = (label, p) => {
      if (typeof p !== 'string' || !p) return;
      if (path.isAbsolute(p)) {
        if (!isInsideDir(root, p) && /download|runtime|workspace/i.test(label)) absolutePersonal.push(`${label} = ${p}`);
        if (/downloadDir|scriptsDir/.test(label) && !exists(p) && !isInsideDir(root, p)) stalePaths.push({ label, path: p });
      }
    };
    checkPath('platform.downloadDir', rt.platform?.downloadDir);
    checkPath('workspace.scriptsDir', rt.workspace?.scriptsDir);
    for (const [k, v] of Object.entries(rt.tools || {})) {
      if (typeof v === 'string' && v && !exists(v)) stalePaths.push({ label: `tools.${k}`, path: v });
    }
  }

  // ---- 可迁移工具探测 ----
  const discovered = discoverTools();

  // ---- 写入动作 ----
  if (write) {
    try {
      const { initWorkspace } = await import('./lib/backup.mjs');
      initWorkspace(root);
      actions.push(`已初始化工作区目录/默认配置：${root}`);
    } catch (e) { errors.push(`初始化失败：${e.message}`); }
    // 运行配置：修复本机路径（仅缺少/指向工作区外的下载目录），不覆盖已有有效工具路径
    let rtNext = rt ? JSON.parse(JSON.stringify(rt)) : null;
    if (rtNext || discover || write) {
      rtNext = rtNext || { schemaVersion: 1, tools: {} };
      rtNext.tools = rtNext.tools || {};
      rtNext.platform = rtNext.platform || {};
      const dl = rtNext.platform.downloadDir;
      if (!dl || !path.isAbsolute(dl) || !isInsideDir(root, dl)) {
        rtNext.platform.downloadDir = path.join(root, 'runtime-data', 'platform-downloads');
        actions.push(`修复 runtime-data/config.json platform.downloadDir → ${rtNext.platform.downloadDir}`);
      }
      if (pruneMissing) {
        for (const [k, v] of Object.entries(rtNext.tools)) {
          if (typeof v === 'string' && v && !exists(v)) { rtNext.tools[k] = ''; actions.push(`清除不存在的工具路径 tools.${k}（原值 ${v}）`); }
        }
      }
      if (discover) {
        for (const [k, v] of Object.entries(discovered)) {
          if (!rtNext.tools[k]) { rtNext.tools[k] = v; actions.push(`配置发现到的工具 tools.${k} = ${v}`); }
        }
      }
      fs.mkdirSync(path.dirname(runtimeFile), { recursive: true });
      if (rtNext.platform.downloadDir && isInsideDir(root, rtNext.platform.downloadDir)) fs.mkdirSync(rtNext.platform.downloadDir, { recursive: true });
      fs.writeFileSync(runtimeFile, JSON.stringify(rtNext, null, 2) + '\n', 'utf8');
    }
  }
  if (installDeps && appOk && missingDeps.length) {
    const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
    actions.push(`执行 npm install --omit=dev（目录 ${appDir}）…`);
    const r = spawnSync(npm, ['install', '--omit=dev'], { cwd: appDir, encoding: 'utf8', shell: process.platform === 'win32', timeout: 300000 });
    if (r.status === 0) actions.push('依赖安装完成'); else errors.push(`依赖安装失败：${(r.stderr || r.stdout || '').trim().slice(0, 500)}`);
  }

  // ---- 打包卫生提示 ----
  const hygieneItems = [];
  const countFiles = (d) => { try { return fs.readdirSync(d).filter((n) => !n.startsWith('.')).length; } catch { return 0; } };
  if (countFiles(path.join(root, 'cases')) > 0) hygieneItems.push(`cases/（${countFiles(path.join(root, 'cases'))} 个题目档案）`);
  if (countFiles(path.join(root, 'backups')) > 0) hygieneItems.push(`backups/（${countFiles(path.join(root, 'backups'))} 个备份）`);
  if (exists(path.join(root, 'runtime-data', 'experience.md'))) hygieneItems.push('runtime-data/experience.md');
  if (exists(path.join(root, 'scan'))) hygieneItems.push('scan/');
  if (exists(path.join(root, 'misc'))) hygieneItems.push('misc/');
  if (exists(path.join(root, 'preferences'))) hygieneItems.push('preferences/');
  if (exists(path.join(root, 'app', 'cases'))) hygieneItems.push('app/cases/');
  const portableClean = hygieneItems.length === 0;
  if (!portableClean) hints.push('检测到本地/个人数据；对外分享请用 `node tools/package.mjs --zip` 生成干净可移植包（自动排除这些目录）。');

  // ---- 运行边界提示 ----
  if (!exists(path.join(appDir, 'node_modules')) && missingDeps.length) hints.push(`app 依赖未安装：cd "${appDir}" && npm install --omit=dev（或 setup --install-deps）`);
  if (!discovered.ida64 && !discovered.ida) hints.push('IDA/JEB/x64dbg/Frida/adb/Kali 等外部工具为可选项：安装后用 `node tools/bridge.mjs config set tools.<name> "<路径>"` 配置；未配置时对应工具会明确报错。');
  hints.push('首次使用建议：node tools/re.mjs init（若尚未初始化）→ node tools/setup.mjs --write。');
  hints.push('无 GUI 用法：node tools/bridge.mjs list / node tools/re.mjs case new --title <题名> --competition <比赛>。本仓库布局下 app 根即仓库根；userData 复用 Electron 桌面端目录（可用 CTF_USER_DATA 覆盖）。');

  const ok = errors.length === 0;
  const report = {
    ok, root, os: `${process.platform}-${process.arch}`,
    node: { version: nodeVersion, recommended: '>=22.5', ok: nodeOk, sqlite: sqliteAvailable, sqliteError },
    app: { dir: appDir, ok: appOk, deps: { required: requiredDeps, missing: missingDeps } },
    python: { found: !!py, cmd: py?.cmd || null, prefixArgs: py?.prefixArgs || [], version: py?.version || null, source: py?.source || null, modules },
    workspace: { skills, badSkills, wiki: wikiCount, templatesOk, configOk: !!wsConfig, configProblems: cfgProblems, runtimeConfig: exists(runtimeFile) ? runtimeFile : null, stalePaths, personalAbsolutePaths: absolutePersonal },
    discoveredTools: discovered,
    hygiene: { portableClean, items: hygieneItems },
    actions, errors, warnings, hints,
  };
  if (asJson) { process.stdout.write(`${JSON.stringify(report, null, 2)}\n`); }
  else {
    console.log(`环境自检（${report.os}）：${ok ? '可运行' : '有阻塞问题'}`);
    console.log(`Node ${nodeVersion}（node:sqlite=${sqliteAvailable ? '可用' : '不可用'}）  Python ${py ? `${py.cmd} ${py.version}` : '未找到'}`);
    console.log(`app：${appOk ? '存在' : '缺失'}；依赖：${missingDeps.length ? `缺 ${missingDeps.join(', ')}` : '齐全'}`);
    console.log(`技能：${skills} 个${badSkills.length ? `（异常 ${badSkills.length}）` : ''}；Wiki：${wikiCount} 篇；模板：${templatesOk ? '齐全' : '缺失'}`);
    if (Object.keys(discovered).length) console.log(`可探测工具：${Object.entries(discovered).map(([k, v]) => `${k}=${v}`).join('  ')}`);
    for (const e of errors) console.log(`错误：${e}`);
    for (const w of warnings) console.log(`警告：${w}`);
    for (const a of actions) console.log(`已执行：${a}`);
    for (const h of hints) console.log(`提示：${h}`);
  }
  const fail = !ok || (strict && (missingDeps.length > 0 || !py));
  process.exitCode = fail ? 1 : 0;
}

runSetup(process.argv.slice(2)).catch((e) => {
  console.error(`setup 失败：${e.message}`);
  if (process.env.RE_DEBUG) console.error(e.stack);
  process.exitCode = 1;
});

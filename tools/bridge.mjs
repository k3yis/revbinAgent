#!/usr/bin/env node
// DeepSeek Harness 无 GUI 桥接：把原 Electron 主进程的 69 个 AI 工具与 86 个 IPC 能力暴露为 CLI。
// 用法：
//   node tools/bridge.mjs list [--json]
//   node tools/bridge.mjs schema <tool> [--json]
//   node tools/bridge.mjs call <tool> [--args '<json>' | --args-file <file>] [--case <ref>] [--attempt <id>] [--case-dir <dir>] [--workdir <dir>] [--target <file>] [--type PE|ELF]
//   node tools/bridge.mjs ipc list [--json]
//   node tools/bridge.mjs ipc call <channel> [--args-json '[...]'] [args...]
//   node tools/bridge.mjs config get [--json] | config set <key> <value> | config path
//   node tools/bridge.mjs paths
//   node tools/bridge.mjs selftest
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { parseArgs, flagString, flagBool, flagList } from './lib/args.mjs';
import { loadConfig } from './lib/config.mjs';
import { resolveAttemptContext, currentSessionBindings } from './lib/attempts.mjs';
import { isInside } from './lib/io.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
// 工作区根：与 re.mjs / verify.mjs 一致，两个环境变量都接受（任一设置即生效）。
const ROOT = (process.env.CTF_WORKSPACE_ROOT || process.env.RE_WORKSPACE_HOME)
  ? path.resolve(process.env.CTF_WORKSPACE_ROOT || process.env.RE_WORKSPACE_HOME)
  : path.resolve(HERE, '..');
const require = createRequire(import.meta.url);
const { detectPython } = require('./lib/python-detect.cjs');

function printJson(obj) { process.stdout.write(`${JSON.stringify(obj, null, 2)}\n`); }

/** JSON 输出模式下屏蔽原主进程处理器的 console.log 噪声，避免破坏 stdout 的 JSON。 */
async function withSilencedLog(fn) {
  const orig = console.log;
  console.log = () => {};
  try { return await fn(); } finally { console.log = orig; }
}
function formatResult(result) {
  if (typeof result === 'string') return result;
  if (result === undefined || result === null) return '';
  try { return JSON.stringify(result, null, 2); } catch { return String(result); }
}

function loadHeadless() {
  const boot = require('./headless/bootstrap.cjs');
  if (!boot.ready) {
    const e = boot.loadError;
    throw new Error(`无法无头加载原主进程：${e && e.stack ? e.stack : e}`);
  }
  return boot;
}

function resolveContext(flags) {
  const sessionId = flagString(flags, 'session') || process.env.DSH_SESSION_ID || null;
  let caseDir = flagString(flags, 'case-dir') ? path.resolve(flagString(flags, 'case-dir')) : null;
  let caseRef = null;
  let attemptId = null;
  if (!caseDir && flagString(flags, 'case')) {
    caseRef = flagString(flags, 'case');
    const ctx = resolveAttemptContext(ROOT, caseRef, { attemptId: flagString(flags, 'attempt'), sessionId });
    caseDir = ctx.attemptDir;
    caseRef = ctx.caseData.id;
    attemptId = ctx.attemptMeta.id;
  }
  if (!caseDir && sessionId) {
    try {
      const hit = currentSessionBindings(ROOT, sessionId)[0];
      if (hit) { caseDir = hit.attemptDir; caseRef = hit.case.data.id; attemptId = hit.attempt.meta.id; }
    } catch { /* 无绑定则回退到工作区根 */ }
  }
  const workDir = flagString(flags, 'workdir') ? path.resolve(flagString(flags, 'workdir')) : (caseDir || ROOT);
  // 空白尝试隔离：绑定到 blank 尝试的会话只允许在本题共享附件/本尝试目录内显式指定目录
  if (sessionId) {
    const blank = currentSessionBindings(ROOT, sessionId).find((b) => b.attempt.meta.isolation === 'blank');
    if (blank) {
      if (flagString(flags, 'case-dir')) {
        const cd = path.resolve(flagString(flags, 'case-dir'));
        if (cd !== blank.attemptDir) throw new Error('空白评测隔离：处于空白尝试的会话不能把工具上下文指向其他题目/尝试目录。');
      }
      if (flagString(flags, 'workdir') && !(workDir === blank.attemptDir || isInside(blank.attemptDir, workDir))) throw new Error('空白评测隔离：处于空白尝试的会话不能把工作目录指定到本题尝试目录之外。');
    }
  }
  return {
    sessionId,
    caseRef,
    attemptId,
    caseDir,
    workDir,
    targetFile: flagString(flags, 'target') || null,
    targetKind: flagString(flags, 'type') || null,
  };
}

function applyContext(main, flags) {
  const ctx = resolveContext(flags);
  main.setRuntimeState({
    workDir: ctx.workDir,
    caseDir: ctx.caseDir,
    targetFile: ctx.targetFile || undefined,
    targetKind: ctx.targetKind || undefined,
  });
  return ctx;
}

function autoValue(v) {
  if (v === '') return '';
  if (v === 'true') return true;
  if (v === 'false') return false;
  if (v === 'null') return null;
  if (/^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  return v;
}

function readArgsInput(flags, positional) {
  // 1) 最稳的方式（Windows PowerShell 5.1 会吃掉原生参数里的双引号）：
  //    --arg key=value（可重复；同一 key 重复 → 自动组成数组）
  if (flags.arg !== undefined) {
    const entries = Array.isArray(flags.arg) ? flags.arg : [flags.arg];
    const obj = {};
    for (const entry of entries) {
      const s = String(entry);
      const eq = s.indexOf('=');
      if (eq <= 0) throw new Error(`--arg 需要 key=value 形式：${s}`);
      const key = s.slice(0, eq).trim();
      const val = autoValue(s.slice(eq + 1));
      if (key in obj) {
        if (Array.isArray(obj[key])) obj[key].push(val);
        else obj[key] = [obj[key], val];
      } else obj[key] = val;
    }
    return obj;
  }
  // 2) base64 包装的 JSON（无引号问题）
  const b64 = flagString(flags, 'args-b64');
  if (b64 !== undefined) {
    let raw;
    try { raw = Buffer.from(b64, 'base64').toString('utf8'); }
    catch (e) { throw new Error(`--args-b64 不是合法 base64：${e.message}`); }
    return parseJsonObject(raw);
  }
  // 3) JSON 文件 / stdin
  let raw = flagString(flags, 'args') ?? flagString(flags, 'json');
  const file = flagString(flags, 'args-file');
  if (file) {
    raw = file === '-' ? fs.readFileSync(0, 'utf8') : fs.readFileSync(path.resolve(file), 'utf8');
  }
  if (raw === undefined) {
    // 允许把 JSON 作为位置参数传入
    const rest = positional.slice(3);
    if (rest.length) raw = rest.join(' ');
  }
  if (raw === undefined || raw === '') return {};
  return parseJsonObject(raw);
}

function parseJsonObject(raw) {
  let parsed;
  try { parsed = JSON.parse(raw); }
  catch (e) { throw new Error(`参数不是合法 JSON：${e.message}\n收到：${String(raw).slice(0, 300)}\n提示：PowerShell 5.1 会吞掉双引号，请改用 "--arg key=value" 或 "--args-file <json文件>"。`); }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('工具参数必须是 JSON 对象，例如 --arg path=app/README.md 或 --args-file args.json');
  }
  return parsed;
}

function help() {
  console.log(`RevBin 原项目无 GUI 桥接（在 ${ROOT} 运行）

工具：
  node tools/bridge.mjs list [--json]                列出 69 个原 AI 工具
  node tools/bridge.mjs schema <tool>                查看某工具的参数 schema 与说明
  node tools/bridge.mjs call <tool> --arg key=value [--arg key2=value2 ...]   推荐（PowerShell 5.1 安全）
      同一 key 重复会组成数组；数字/true/false 自动识别类型。
      复杂对象/嵌套数组改用：--args-file <json文件|-> 或 --args-b64 <base64(UTF-8 JSON)> 或 --args '<json>'
      [--case <题目ID|标题|比赛/标题>] [--case-dir <目录>] [--workdir <目录>]
      [--target <当前目标文件>] [--type PE|ELF] [--session <会话ID>] [--json]
  说明：相对路径锚定到当前题目的档案目录；未指定题目时锚定到工作区根目录。
      例：node tools/bridge.mjs call read_file --arg path=README.md

IPC（原渲染层使用的后端通道，共 86 个）：
  node tools/bridge.mjs ipc list [--json]
  node tools/bridge.mjs ipc call <channel> <arg1> <arg2> ...   参数逐个传（自动按 JSON 解析，失败按字符串）
      或：--args-json-file <json数组文件|-> / --args-json-b64 <base64> / --args-json '[...]'
      例：node tools/bridge.mjs ipc call detect-file-type package.json

配置（原 config.json，位于 runtime-data/config.json）：
  node tools/bridge.mjs config get [--json]
  node tools/bridge.mjs config set <点分键> <值>   例：config set tools.ida "<IDA 安装目录>\\ida64.exe"
  node tools/bridge.mjs config path
  node tools/bridge.mjs paths                       查看 app 根 / userData / 当前工作区
  node tools/bridge.mjs status [--json]             已登记/已加载/已配置/环境依赖概览
  node tools/bridge.mjs selftest                    无 GUI 自检（纯函数工具）
`);
}

async function selftest(main, shim, asJson) {
  const origLog = console.log;
  if (asJson) console.log = () => {};
  try { return await selftestInner(main, shim, asJson); }
  finally { console.log = origLog; }
}

async function selftestInner(main, shim, asJson) {
  const results = [];
  const run = async (name, fn) => {
    const t0 = Date.now();
    try { const out = await fn(); results.push({ name, ok: true, ms: Date.now() - t0, preview: String(typeof out === 'string' ? out : JSON.stringify(out)).slice(0, 160) }); }
    catch (e) { results.push({ name, ok: false, ms: Date.now() - t0, preview: e.message }); }
  };
  const ctx = { workDir: ROOT, caseDir: null, targetFile: null, targetKind: null };
  main.setRuntimeState(ctx);
  // 探测文件：本仓库布局下 app 根 == ROOT；兼容旧 <root>/app 布局与空工作区。
  const probeFile = [
    path.join(ROOT, 'package.json'), path.join(ROOT, 'app', 'package.json'),
    path.join(ROOT, 'config', 'config.json'), path.join(ROOT, 'README.md'),
  ].find((p) => fs.existsSync(p)) || path.join(ROOT, 'config', 'config.json');
  await run('tools-count', () => { const n = main.getToolDefinitions().length; if (n < 60) throw new Error('工具数量异常: ' + n); return n; });
  await run('ipc-count', () => { const n = shim.__shim.listHandlers().length; if (n < 60) throw new Error('IPC 数量异常: ' + n); return n; });
  await run('list_dir', () => main.executeToolCall('list_dir', { path: ROOT }));
  await run('read_file', () => main.executeToolCall('read_file', { path: probeFile }));
  await run('wiki_search', () => main.executeToolCall('wiki_search', { query: '静态先行', max: 3 }));
  await run('ipc detect-file-type', () => shim.__shim.invoke('detect-file-type', probeFile));
  await run('ipc get-app-paths', () => shim.__shim.invoke('get-app-paths'));
  const ok = results.every((r) => r.ok);
  if (asJson) printJson({ ok, results });
  else {
    console.log(`自检：${ok ? '通过' : '失败'}`);
    for (const r of results) console.log(`  ${r.ok ? '✔' : '✖'} ${r.name}（${r.ms}ms）${r.ok ? '' : ' → ' + r.preview}`);
  }
  return ok;
}

function buildStatus() {
  const boot = loadHeadless();
  const main = boot.main;
  const shim = boot.shim;
  const cfg = main.getConfig();
  const configured = [];
  const walkCfg = (obj, prefix) => {
    for (const [k, v] of Object.entries(obj || {})) {
      if (v && typeof v === 'object' && !Array.isArray(v)) walkCfg(v, prefix ? `${prefix}.${k}` : k);
      else if (typeof v === 'string' && v.trim() && !/apiKey|token|pass|secret/i.test(k)) configured.push({ key: prefix ? `${prefix}.${k}` : k, value: v });
    }
  };
  walkCfg(cfg.tools, 'tools');
  walkCfg(cfg.mcp, 'mcp');
  walkCfg(cfg.kali, 'kali');
  const externalTools = configured.filter((c) => c.key.startsWith('tools.')).map((c) => ({ key: c.key, path: c.value, exists: fs.existsSync(c.value) }));
  const pyInfo = detectPython(process.env);
  const pyCheck = (mod) => {
    if (!pyInfo) return false;
    try {
      const r = spawnSync(pyInfo.cmd, [...(pyInfo.prefixArgs || []), '-c', `import ${mod}`], { encoding: 'utf8', timeout: 15000, windowsHide: true });
      return r.status === 0;
    } catch { return false; }
  };
  const python = { available: !!pyInfo, cmd: pyInfo?.cmd || null, version: pyInfo?.version || null, source: pyInfo?.source || null, packages: {} };
  if (python.available) for (const m of ['z3', 'Crypto', 'capstone', 'angr', 'unicorn']) python.packages[m] = pyCheck(m);
  return {
    workspaceRoot: ROOT,
    appRoot: boot.appRoot,
    userData: shim.__shim.userDataDir,
    configPath: path.join(shim.__shim.userDataDir, 'config.json'),
    loaded: boot.ready,
    registered: { tools: boot.ready ? main.getToolDefinitions().length : 0, ipc: shim.__shim.listHandlers().length },
    nodeModules: fs.existsSync(path.join(boot.appRoot, 'node_modules')),
    configuredTools: externalTools,
    configuredOther: configured.filter((c) => !c.key.startsWith('tools.')),
    externalTools,
    python,
    note: '已登记/已加载=代码与无头加载；configuredTools 为空表示未给外部工具配置路径；configuredOther 可能包含原项目默认值（如本地 MCP 端口），不代表已验证可用；实际跑通情况见 docs/STATUS.md 与 selftest。',
  };
}

async function run(argv) {
  const { positional, flags } = parseArgs(argv);
  const cmd = positional[0] || 'help';
  const asJson = flagBool(flags, 'json');
  if (cmd === 'help' || flags.help) { help(); return; }

  if (cmd === 'paths') {
    const cfg = loadConfig(ROOT);
    const boot = loadHeadless();
    const paths = {
      workspaceRoot: ROOT,
      appRoot: boot.appRoot,
      userData: boot.shim.__shim.userDataDir,
      configPath: path.join(boot.shim.__shim.userDataDir, 'config.json'),
      casesDir: path.join(ROOT, 'cases'),
      knowledgeDir: path.join(ROOT, 'knowledge'),
      wikiDir: path.join(boot.appRoot, 'wiki'),
      skillsDir: path.join(boot.appRoot, 'skills'),
      configPaths: cfg.paths || {},
    };
    if (asJson) printJson(paths); else console.log(JSON.stringify(paths, null, 2));
    return;
  }

  if (cmd === 'status') {
    const s = buildStatus();
    if (asJson) printJson(s);
    else {
      console.log(`已加载：${s.loaded ? '是' : '否'}　已登记：tools=${s.registered.tools} ipc=${s.registered.ipc}`);
      console.log(`app/node_modules：${s.nodeModules ? '已安装' : '缺失'}　Python：${s.python.available ? '可用' : '不可用'}`);
      if (s.python.available) console.log(`Python 包：${Object.entries(s.python.packages).map(([k, v]) => `${k}=${v ? '已装' : '未装'}`).join(' ')}`);
      console.log(`已配置工具路径：${s.configuredTools.length ? s.configuredTools.map((c) => `${c.key}${c.exists ? '✔' : '✘'}`).join(' ') : '（无）'}`);
      console.log(`其他非空配置（可能为默认值）：${s.configuredOther.length ? s.configuredOther.map((c) => c.key).join(', ') : '（无）'}`);
      console.log('提示：外部工具未配置/不存在时对应工具会明确报错；实际跑通清单见 docs/STATUS.md。');
    }
    return;
  }

  const boot = loadHeadless();
  const main = boot.main;
  const shim = boot.shim;

  if (cmd === 'list') {
    const tools = main.getToolDefinitions();
    if (asJson) { printJson(tools); return; }
    for (const t of tools) {
      const first = String(t.description || '').split(/\r?\n/)[0].slice(0, 100);
      console.log(`${t.name.padEnd(26)} ${first}`);
    }
    console.log(`\n共 ${tools.length} 个工具（用 "bridge.mjs schema <name>" 查看参数）`);
    return;
  }

  if (cmd === 'schema') {
    const name = positional[1];
    const tool = main.getToolDefinitions().find((t) => t.name === name);
    if (!tool) throw new Error(`未知工具：${name}。用 "bridge.mjs list" 查看全部工具。`);
    if (asJson) printJson(tool);
    else {
      console.log(`工具：${tool.name}\n说明：\n${tool.description}\n\n参数 Schema：\n${JSON.stringify(tool.input_schema, null, 2)}`);
    }
    return;
  }

  if (cmd === 'call') {
    const name = positional[1];
    if (!name) throw new Error('用法：bridge.mjs call <tool> --args \'<json>\'');
    const tools = main.getToolDefinitions();
    if (!tools.some((t) => t.name === name)) throw new Error(`未知工具：${name}。用 "bridge.mjs list" 查看全部工具。`);
    const input = readArgsInput(flags, positional);
    const ctx = applyContext(main, flags);
    const t0 = Date.now();
    let result;
    try {
      result = asJson ? await withSilencedLog(() => main.executeToolCall(name, input)) : await main.executeToolCall(name, input);
    } catch (e) {
      const msg = `工具调用失败: ${e && e.message ? e.message : e}`;
      if (asJson) printJson({ ok: false, tool: name, error: msg, ms: Date.now() - t0 });
      else console.log(msg);
      process.exitCode = 1;
      return;
    }
    if (asJson) printJson({ ok: true, tool: name, ms: Date.now() - t0, context: { caseDir: ctx.caseDir, workDir: ctx.workDir }, result });
    else { const out = formatResult(result); process.stdout.write(out.endsWith('\n') ? out : `${out}\n`); }
    return;
  }

  if (cmd === 'ipc') {
    const sub = positional[1] || 'list';
    if (sub === 'list') {
      const names = shim.__shim.listHandlers().sort();
      if (asJson) { printJson(names); return; }
      console.log(names.join('\n'));
      console.log(`\n共 ${names.length} 个 IPC 通道`);
      return;
    }
    if (sub === 'call') {
      const channel = positional[2];
      if (!channel) throw new Error('用法：bridge.mjs ipc call <channel> --args-json \'[...]\'');
      if (!shim.__shim.handlers.has(channel)) throw new Error(`未知 IPC 通道：${channel}。用 "bridge.mjs ipc list" 查看。`);
      const ctx = applyContext(main, flags);
      let args = [];
      const aj = flagString(flags, 'args-json');
      const ajFile = flagString(flags, 'args-json-file') || flagString(flags, 'args-file');
      const ajB64 = flagString(flags, 'args-json-b64');
      const loadJsonArray = (raw) => {
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed) ? parsed : [parsed];
      };
      if (ajB64 !== undefined) {
        try { args = loadJsonArray(Buffer.from(ajB64, 'base64').toString('utf8')); }
        catch (e) { throw new Error(`--args-json-b64 解析失败：${e.message}`); }
      } else if (ajFile !== undefined) {
        const raw = ajFile === '-' ? fs.readFileSync(0, 'utf8') : fs.readFileSync(path.resolve(ajFile), 'utf8');
        try { args = loadJsonArray(raw); } catch (e) { throw new Error(`--args-json-file 不是合法 JSON 数组：${e.message}`); }
      } else if (aj !== undefined) {
        try { args = loadJsonArray(aj); } catch (e) { throw new Error(`--args-json 不是合法 JSON：${e.message}`); }
      } else {
        for (const a of positional.slice(3)) {
          if (a.startsWith('@')) { try { args.push(JSON.parse(fs.readFileSync(a.slice(1), 'utf8'))); } catch { args.push(a.slice(1)); } }
          else {
            try { args.push(JSON.parse(a)); } catch { args.push(a); }
          }
        }
      }
      try {
        const result = asJson ? await withSilencedLog(() => shim.__shim.invoke(channel, ...args)) : await shim.__shim.invoke(channel, ...args);
        if (asJson) printJson({ ok: true, channel, context: { caseDir: ctx.caseDir, workDir: ctx.workDir }, result });
        else { const out = formatResult(result); process.stdout.write(out.endsWith('\n') ? out : `${out}\n`); }
      } catch (e) {
        if (asJson) printJson({ ok: false, channel, error: e.message });
        else console.log(`IPC 调用失败: ${e.message}`);
        process.exitCode = 1;
      }
      return;
    }
    throw new Error(`未知 ipc 子命令：${sub}`);
  }

  if (cmd === 'config') {
    const sub = positional[1] || 'get';
    const cfgPath = path.join(shim.__shim.userDataDir, 'config.json');
    if (sub === 'path') { if (asJson) printJson({ path: cfgPath }); else console.log(cfgPath); return; }
    if (sub === 'get') {
      const cfg = main.getConfig();
      if (asJson) printJson(cfg);
      else console.log(JSON.stringify(cfg, null, 2));
      return;
    }
    if (sub === 'set') {
      const dotted = positional[2];
      if (!dotted) throw new Error('用法：bridge.mjs config set <点分键> <值>');
      const raw = positional.slice(3).join(' ');
      const parts = dotted.split('.');
      let value = raw;
      if (/^-?\d+$/.test(raw)) value = Number(raw);
      else if (raw === 'true') value = true;
      else if (raw === 'false') value = false;
      else if (raw.startsWith('{') || raw.startsWith('[')) { try { value = JSON.parse(raw); } catch { /* 保持字符串 */ } }
      const patch = {};
      let cur = patch;
      for (let i = 0; i < parts.length - 1; i++) { cur[parts[i]] = {}; cur = cur[parts[i]]; }
      cur[parts[parts.length - 1]] = value;
      const cfg = main.applyConfig(patch);
      if (asJson) printJson(cfg); else console.log(`已设置 ${dotted} = ${JSON.stringify(value)}\n配置文件：${cfgPath}`);
      return;
    }
    throw new Error(`未知 config 子命令：${sub}`);
  }

  if (cmd === 'selftest') {
    const ok = await selftest(main, shim, asJson);
    if (!ok) process.exitCode = 1;
    return;
  }

  throw new Error(`未知命令：${cmd}。运行 "node tools/bridge.mjs help" 查看用法。`);
}

run(process.argv.slice(2)).catch((e) => {
  console.error(`错误：${e.message}`);
  if (process.env.RE_DEBUG) console.error(e.stack);
  process.exitCode = 1;
});

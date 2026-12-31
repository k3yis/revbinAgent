#!/usr/bin/env node
// 原渲染层「本地验证闭环」的无头版本：解析 [VERIFY] 契约 → 生成并运行 Python 复现脚本 → 提取 [HIT]。
// 用法：
//   node tools/verify.mjs extract --text-file <file|-> [--json]
//   node tools/verify.mjs build --text-file <file|-> [--out <file>]
//   node tools/verify.mjs run --text-file <file|-> [--timeout 300000] [--case <ref>] [--json]
//   （不带 --text-file 时从 stdin 读取）
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import { parseArgs, flagString, flagBool } from './lib/args.mjs';
import { ensureDir } from './lib/io.mjs';
import { resolveAttemptContext } from './lib/attempts.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
// 工作区根：与 re.mjs / bridge.mjs 一致，两个环境变量都接受（任一设置即生效）。
const ROOT = (process.env.CTF_WORKSPACE_ROOT || process.env.RE_WORKSPACE_HOME)
  ? path.resolve(process.env.CTF_WORKSPACE_ROOT || process.env.RE_WORKSPACE_HOME)
  : path.resolve(HERE, '..');
const require = createRequire(import.meta.url);
const core = require('./lib/verify-core.cjs');
const { detectPython, pythonArgs } = require('./lib/python-detect.cjs');

function readTextInput(flags) {
  const file = flagString(flags, 'text-file');
  const b64 = flagString(flags, 'text-b64');
  if (b64 !== undefined) return Buffer.from(b64, 'base64').toString('utf8');
  if (file === '-' || file === undefined) {
    if (process.stdin.isTTY && file === undefined) {
      throw new Error('缺少 --text-file <文件|->（或通过 stdin 传入分析文本）');
    }
    return fs.readFileSync(0, 'utf8');
  }
  return fs.readFileSync(path.resolve(file), 'utf8');
}

function parseHits(output) {
  const hits = [];
  const re = /\[HIT\][^\n]*?flag=([^\r\n]+)/gi;
  let m;
  while ((m = re.exec(output)) !== null) hits.push(m[1].trim());
  return [...new Set(hits)];
}

function main() {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  const cmd = positional[0] || 'help';
  const asJson = flagBool(flags, 'json');
  if (cmd === 'help' || flags.help) {
    console.log(`本地验证闭环（原项目 [VERIFY] 机制的无头版）

用法：
  node tools/verify.mjs extract --text-file <文件|-> [--json]   提取 flags / [VERIFY] 契约 / [HYPOTHESES]
  node tools/verify.mjs build   --text-file <文件|-> [--out <文件>]
  node tools/verify.mjs run     --text-file <文件|-> [--timeout 300000] [--case <题目>] [--attempt <尝试ID>] [--json]
      生成并运行复现脚本；命中会打印 [HIT]；脚本默认保存到 <尝试目录>/scripts/ 或 exports/。
      上下文：--attempt 显式指定；否则按 DSH_SESSION_ID 绑定的尝试；再否则该题默认尝试。
      提示：PowerShell 5.1 下建议把分析文本写进文件或 here-string 管道传入（--text-file -）。
`);
    return;
  }
  if (cmd === 'extract') {
    const text = readTextInput(flags);
    const out = {
      flags: core.extractFlags(text),
      contracts: core.parseVerifyContracts(text),
      hypotheses: core.parseHypotheses(text),
      algos: core.VERIFY_ALGOS,
    };
    if (asJson) console.log(JSON.stringify(out, null, 2));
    else {
      console.log(`候选 flag：${out.flags.length ? out.flags.join('、') : '（无）'}`);
      console.log(`[VERIFY] 契约：${out.contracts.length} 个`);
      out.contracts.forEach((c, i) => console.log(`  ${i + 1}. algo=${c.algo || '?'} expected=${c.expected || '（未给）'}`));
      console.log(`[HYPOTHESES] 候选：${out.hypotheses.length} 组`);
    }
    return;
  }
  if (cmd === 'build') {
    const text = readTextInput(flags);
    const contracts = core.parseVerifyContracts(text);
    if (!contracts.length) throw new Error('文本中没有找到 [VERIFY]{...}[/VERIFY] 契约');
    const script = core.buildSolvePython(contracts);
    const outFile = flagString(flags, 'out');
    if (outFile) { ensureDir(path.dirname(path.resolve(outFile))); fs.writeFileSync(path.resolve(outFile), script, 'utf8'); console.log(path.resolve(outFile)); }
    else process.stdout.write(script);
    return;
  }
  if (cmd === 'run') {
    const text = readTextInput(flags);
    const contracts = core.parseVerifyContracts(text);
    const flagsFound = core.extractFlags(text);
    if (!contracts.length) {
      const out = { ok: false, error: '文本中没有找到 [VERIFY]{...}[/VERIFY] 契约', flags: flagsFound, contracts: 0, hits: [] };
      if (asJson) console.log(JSON.stringify(out, null, 2));
      else console.log(out.error + (flagsFound.length ? `\n候选 flag：${flagsFound.join('、')}` : ''));
      process.exitCode = flagBool(flags, 'fail-if-no-hit') ? 1 : 0;
      return;
    }
    let caseDir = null;
    const caseRef = flagString(flags, 'case');
    if (caseRef) {
      const ctx = resolveAttemptContext(ROOT, caseRef, {
        attemptId: flagString(flags, 'attempt'), sessionId: process.env.DSH_SESSION_ID || null,
      });
      caseDir = ctx.attemptDir;
    }
    const scriptDir = caseDir ? path.join(caseDir, 'scripts') : path.join(ROOT, 'exports');
    ensureDir(scriptDir);
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const scriptPath = path.join(scriptDir, `verify-${stamp}.py`);
    const script = core.buildSolvePython(contracts);
    fs.writeFileSync(scriptPath, script, 'utf8');
    const timeout = Math.max(1000, Number(flagString(flags, 'timeout', '300000')) || 300000);
    const py = detectPython(process.env);
    const run = py
      ? spawnSync(py.cmd, pythonArgs(py, [scriptPath]), {
        cwd: caseDir || ROOT, encoding: 'utf8', timeout, maxBuffer: 64 * 1024 * 1024, windowsHide: true,
      })
      : { status: null, stdout: '', stderr: '未找到 Python 3（python3/python/py -3 或 CTF_PYTHON）；请先安装 Python 3 或运行 node tools/setup.mjs 查看环境。', error: { message: 'python not found' } };
    const output = `${run.stdout || ''}${run.stderr ? `\n${run.stderr}` : ''}`;
    const hits = parseHits(output);
    const result = {
      ok: run.status === 0,
      exitCode: run.status,
      error: run.error ? String(run.error.message || run.error) : null,
      contracts: contracts.length,
      hits,
      flags: flagsFound,
      verified: hits.length > 0,
      note: 'verified 仅表示本地契约复现产生了命中（弱 oracle）；最终仍需程序/平台判定。',
      python: py ? { cmd: py.cmd, version: py.version, source: py.source } : null,
      scriptPath,
      output: output.trim(),
    };
    if (asJson) console.log(JSON.stringify(result, null, 2));
    else {
      console.log(`本地验证：${contracts.length} 个契约，命中 ${hits.length} 个（exit=${run.status}${run.error ? `，${run.error.message || run.error}` : ''}）`);
      if (hits.length) console.log(`HIT：${hits.join('、')}`);
      console.log(`脚本：${scriptPath}`);
      if (result.output) console.log(`--- 输出 ---\n${result.output}`);
    }
    if (!result.ok || (flagBool(flags, 'fail-if-no-hit') && !hits.length)) process.exitCode = 1;
    return;
  }
  throw new Error(`未知命令：${cmd}。运行 "node tools/verify.mjs help" 查看用法。`);
}

try { main(); }
catch (e) { console.error(`错误：${e.message}`); process.exitCode = 1; }

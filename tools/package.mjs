#!/usr/bin/env node
// 生成干净、可移植、可分发的打包目录（可选 zip）：默认排除个人题目/历史/备份/索引/运行时配置。
// 用法：
//   node tools/package.mjs [--out <目录>] [--zip] [--list]
//        [--no-node-modules] [--include-cases] [--include-runtime]
'use strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseArgs, flagString, flagBool } from './lib/args.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const STAMP = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 13);

function exists(p) { try { return fs.existsSync(p); } catch { return false; } }
function stamp() { return STAMP; }

function main() {
  const { flags } = parseArgs(process.argv.slice(2));
  const zip = flagBool(flags, 'zip');
  const listOnly = flagBool(flags, 'list');
  const withModules = !flagBool(flags, 'no-node-modules');
  const includeCases = flagBool(flags, 'include-cases');
  const includeRuntime = flagBool(flags, 'include-runtime');
  const out = flagString(flags, 'out') ? path.resolve(flagString(flags, 'out')) : path.join(ROOT, 'dist', `revbin-portable-${stamp()}`);
  if (out === ROOT || ROOT.startsWith(out + path.sep) || out.startsWith(ROOT + path.sep) && !path.relative(ROOT, out).startsWith('dist')) {
    throw new Error(`输出目录不能是工作区本身，建议放在 dist/ 下：${out}`);
  }

  const excludedTop = new Set(['.git', 'dist', 'node_modules', 'backups', 'exports', 'index', 'scan', 'misc', 'preferences', 'references', 'mcp-harness', 'runtime-data', 'restore', 'private', '.env',
    // 本仓库（仓库根即 app 根）的个人数据，不应进分发包：
    'solved-challenges.json', 'skipped-challenges.json']);
  // 顶层目录内部的个人文件（相对该顶层目录的路径）
  // 本仓库 docs/ 里既有可发布的运行文档，也有个人实战笔记/优化计划；后者不进分发包。
  const DOCS_PERSONAL = /^docs\/(OPTIMIZATION-PLAN|CHALLENGE-LOG|CHANGELOG-ARCHIVE|CONSTRAINT-|CTF2-ARENA|qwb\d|FAILURE-POSTMORTEM|AUTOTEST-REPORT|FINAL-REPORT|JUNK-CODE-AUDIT|PLAN-|PROJECT-FRAMEWORK)/i;
  const skipAny = (rel) => {
    const n = String(rel).replace(/\\/g, '/');
    if (n === 'assets/screenshots/main-ui.png') return true;
    if (DOCS_PERSONAL.test(n)) return true;
    return false;
  };
  const skipTop = (name) => {
    if (excludedTop.has(name)) return true;
    if (name.startsWith('restore-') || name.startsWith('.')) {
      if (name === '.gitignore') return false;
      if (name.startsWith('.')) return true;
    }
    if (name === 'cases' && !includeCases) return true;
    if (name === 'runtime-data' && !includeRuntime) return true;
    if (name === '_last_run.py' || name === '_runs.md' || name === '_history') return true;
    return false;
  };
  const skipApp = (rel) => {
    const n = rel.replace(/\\/g, '/');
    if (n === 'cases' || n.startsWith('cases/')) return true;
    if (n === 'docs' || n.startsWith('docs/')) return true; // 原项目文档含本机示例路径，非运行必需
    if (n === 'dist' || n.startsWith('dist/')) return true;
    if (n === 'node_modules' || n.startsWith('node_modules/')) return !withModules;
    return false;
  };

  const plan = [];
  for (const e of fs.readdirSync(ROOT, { withFileTypes: true })) {
    if (skipTop(e.name)) continue;
    if (e.name === 'app') { plan.push('app/（排除 cases/、docs/、node_modules/）'); continue; }
    if (e.name === 'knowledge') { plan.push('knowledge/（仅 README.md）'); continue; }
    if (e.name === 'config') { plan.push('config/（仅 config.json）'); continue; }
    plan.push(e.isDirectory() ? `${e.name}/` : e.name);
  }
  if (listOnly) {
    console.log(`将打包到：${out}${zip ? ' + .zip' : ''}`);
    console.log('包含：', plan.join('、'));
    console.log('排除：cases、runtime-data、backups、index、exports、scan、misc、preferences、references、mcp-harness、dist、.git、app/cases、app/docs、app/node_modules（如 --no-node-modules）');
    return;
  }
  if (exists(out) && fs.readdirSync(out).length) throw new Error(`输出目录已存在且非空：${out}（请换一个 --out 或先删除）`);
  fs.mkdirSync(out, { recursive: true });

  let files = 0; let bytes = 0;
  const copyFile = (src, dst) => { fs.mkdirSync(path.dirname(dst), { recursive: true }); fs.copyFileSync(src, dst); files++; bytes += fs.statSync(dst).size; };
  const copyTree = (src, dst, filter = () => false, rel = '') => {
    if (!exists(src)) return;
    for (const e of fs.readdirSync(src, { withFileTypes: true })) {
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (filter(r, e)) continue;
      const s = path.join(src, e.name); const d = path.join(dst, e.name);
      if (e.isSymbolicLink()) continue; // 不打包目录联接/符号链接（如 attempts/attachments）
      if (e.isDirectory()) { fs.mkdirSync(d, { recursive: true }); copyTree(s, d, filter, r); }
      else if (e.isFile()) copyFile(s, d);
    }
  };

  for (const e of fs.readdirSync(ROOT, { withFileTypes: true })) {
    if (skipTop(e.name)) continue;
    const s = path.join(ROOT, e.name); const d = path.join(out, e.name);
    if (e.name === 'app') {
      fs.mkdirSync(d, { recursive: true });
      copyTree(s, d, (rel) => skipApp(rel) || skipAny(`${e.name}/${rel}`));
    } else if (e.name === 'knowledge') {
      fs.mkdirSync(d, { recursive: true });
      const readme = path.join(s, 'README.md');
      // 保留默认知识说明，不复制个人知识条目
      if (exists(readme)) copyFile(readme, path.join(d, 'README.md'));
      else fs.writeFileSync(path.join(d, 'README.md'), '# 长期知识库\n\n（初始为空；由用户确认的条目会存放在 knowledge/ 下。）\n', 'utf8');
    } else if (e.name === 'config') {
      fs.mkdirSync(d, { recursive: true });
      const cfg = path.join(s, 'config.json');
      if (exists(cfg)) copyFile(cfg, path.join(d, 'config.json'));
    } else if (e.isDirectory()) {
      // 过滤器收到的是“相对该顶层目录”的路径，这里补上顶层目录名，便于按 docs/xxx、assets/xxx 精确排除
      copyTree(s, d, (rel) => skipAny(`${e.name}/${rel}`));
    } else if (e.isFile()) {
      copyFile(s, d);
    }
  }
  // 可选：为干净包生成一个空的 cases 提示（不复制任何个人档案）
  if (!includeCases) {
    fs.mkdirSync(path.join(out, 'cases'), { recursive: true });
    fs.writeFileSync(path.join(out, 'cases', 'README.md'), '# 题目档案目录\n\n（初始为空；每个题目以 `cases/<比赛>/<题目>/` 存放，尝试见 `attempts/`。由 `re case new` 创建。）\n', 'utf8');
  }
  const manifest = {
    schemaVersion: 1, createdAt: new Date().toISOString(), source: 'revbin',
    portable: true, files, bytes,
    includedTop: plan,
    excluded: {
      top: ['cases', 'runtime-data', 'backups', 'exports', 'index', 'scan', 'misc', 'preferences', 'references', 'mcp-harness', 'dist', '.git'].filter((x) => !(x === 'cases' && includeCases) && !(x === 'runtime-data' && includeRuntime)),
      app: ['app/cases', 'app/docs', ...(withModules ? [] : ['app/node_modules'])],
    },
    note: '不含个人题目、备份、运行日志/经验库、扫描结果、偏好与迁移前旧案例日志；首次使用请运行 node tools/setup.mjs --write（或 --write --discover-tools）。',
  };
  fs.writeFileSync(path.join(out, 'PORTABLE-MANIFEST.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');

  let zipPath = null;
  if (zip) {
    const parent = path.dirname(out);
    const base = path.basename(out);
    const target = `${out}.zip`;
    let r = null;
    if (process.platform === 'win32') {
      r = spawnSync('tar.exe', ['-a', '-c', '-f', target, '-C', parent, base], { encoding: 'utf8', timeout: 300000 });
    }
    if (!r || r.status !== 0) {
      r = spawnSync('zip', ['-r', '-q', target, base], { encoding: 'utf8', cwd: parent, timeout: 300000 });
    }
    if (r && r.status === 0 && exists(target)) zipPath = target;
    else console.log('提示：未生成 zip（缺少 tar/zip 命令）；目录已生成，可手动压缩。');
  }
  console.log(`已生成可移植包目录：${out}`);
  console.log(`文件数 ${files}，约 ${(bytes / 1024 / 1024).toFixed(2)} MB；node_modules：${withModules ? '已排除（首次使用请在包目录执行 npm install --omit=dev）' : '已排除（--no-node-modules）'}`);
  console.log(`已排除：${manifest.excluded.top.join('、')}；app：${manifest.excluded.app.join('、')}`);
  if (zipPath) console.log(`zip：${zipPath}`);
  console.log('下一步（接收方）：打开该目录为工作区 → node tools/setup.mjs --write → 阅读 README.md 与 docs/USAGE.md。');
}
try { main(); } catch (e) { console.error(`打包失败：${e.message}`); process.exitCode = 1; }

// 备份与恢复：整目录复制 + manifest（sha256 校验），恢复默认写入新目录，绝不默认覆盖现有数据。
import fs from 'node:fs';
import path from 'node:path';
import {
  SCHEMA_VERSION, nowIso, ensureDir, safeName, sha256File, readJson, writeJsonAtomic, readText, relPosix, formatBytes,
} from './io.mjs';
import { withLock } from './lock.mjs';
import { ensureConfig, loadConfig } from './config.mjs';
import { ensurePrefs } from './knowledge.mjs';

export const BACKUP_ITEMS = ['cases', 'knowledge', 'references', 'templates', 'preferences', 'config'];

export function backupsDir(root) { return path.join(root, 'backups'); }

function walkFiles(dir, base) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...walkFiles(p, base));
    else if (e.isFile()) out.push(p);
  }
  return out;
}

function stampName() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}

export async function createBackup(root, { label } = {}) {
  return withLock(root, 'backup', async () => {
    ensureDir(backupsDir(root));
    let name = stampName();
    let n = 2;
    while (fs.existsSync(path.join(backupsDir(root), name))) name = `${stampName()}-${n++}`;
    const dest = path.join(backupsDir(root), name);
    ensureDir(dest);
    const cfg = loadConfig(root);
    const items = [...BACKUP_ITEMS];
    const wikiRel = String((cfg.paths && cfg.paths.wikiDir) || 'wiki').replace(/\\/g, '/');
    if (wikiRel && !items.includes(wikiRel) && fs.existsSync(path.join(root, wikiRel))) items.push(wikiRel);
    for (const item of items) {
      const src = path.join(root, item);
      if (fs.existsSync(src)) { const d = path.join(dest, item); ensureDir(path.dirname(d)); fs.cpSync(src, d, { recursive: true }); }
    }
    for (const f of ['index/cases.json', 'index/knowledge-history.jsonl']) {
      const src = path.join(root, f);
      if (fs.existsSync(src)) { const d = path.join(dest, f); ensureDir(path.dirname(d)); fs.copyFileSync(src, d); }
    }
    const files = walkFiles(dest, dest).sort().map((abs) => {
      const rel = relPosix(dest, abs);
      return { path: rel, size: fs.statSync(abs).size, sha256: sha256File(abs) };
    }).filter((f) => f.path !== 'manifest.json');
    const manifest = {
      schemaVersion: SCHEMA_VERSION,
      name,
      label: label || '',
      createdAt: nowIso(),
      workspace: cfg.workspaceName,
      items,
      fileCount: files.length,
      totalSize: files.reduce((a, f) => a + f.size, 0),
      files,
    };
    writeJsonAtomic(path.join(dest, 'manifest.json'), manifest);
    return { name, dir: dest, manifest };
  });
}

export function listBackups(root) {
  const dir = backupsDir(root);
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => {
    const manifest = readJson(path.join(dir, e.name, 'manifest.json'), null);
    return { name: e.name, manifest };
  }).sort((a, b) => String(b.name).localeCompare(String(a.name)));
}

export function verifyBackup(root, name) {
  const dir = path.join(backupsDir(root), name);
  const manifest = readJson(path.join(dir, 'manifest.json'), null);
  if (!manifest) throw new Error(`备份缺少 manifest：${name}`);
  const issues = [];
  for (const f of manifest.files || []) {
    const abs = path.join(dir, f.path);
    if (!fs.existsSync(abs)) { issues.push(`缺失：${f.path}`); continue; }
    if (sha256File(abs) !== f.sha256) issues.push(`内容变化：${f.path}`);
  }
  return { ok: issues.length === 0, issues, manifest };
}

export async function restoreBackup(root, name, { to, force = false } = {}) {
  const v = verifyBackup(root, name);
  if (!v.ok) throw new Error(`备份校验失败：\n${v.issues.slice(0, 10).join('\n')}`);
  const target = to ? path.resolve(to) : path.join(root, `restore-${name}`);
  if (fs.existsSync(target)) {
    const entries = fs.readdirSync(target);
    if (entries.length && !force) throw new Error(`恢复目标非空：${target}。请换一个空目录，或加 --force。`);
  }
  ensureDir(target);
  const srcDir = path.join(backupsDir(root), name);
  const items = Array.isArray(v.manifest.items) ? v.manifest.items : BACKUP_ITEMS;
  for (const item of [...items, 'index']) {
    const src = path.join(srcDir, item);
    if (!fs.existsSync(src)) continue;
    const d = path.join(target, item);
    ensureDir(path.dirname(d));
    fs.cpSync(src, d, { recursive: true, force: !!force });
  }
  return { target, manifest: v.manifest };
}

/** 首次使用/迁移：补齐配置与偏好文件，不触碰已有数据。 */
export function initWorkspace(root) {
  ensureDir(root);
  for (const d of ['cases', 'knowledge', 'references', 'templates', 'index', 'exports', 'backups', 'preferences', 'config']) ensureDir(path.join(root, d));
  ensureConfig(root);
  ensurePrefs(root);
  return { root };
}

export function backupLine(b) {
  const m = b.manifest;
  return m ? `${b.name}  ${m.fileCount} 个文件  ${formatBytes(m.totalSize)}  ${m.createdAt}${m.label ? `  #${m.label}` : ''}` : b.name;
}

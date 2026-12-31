// 跨进程写锁：index/locks/<key>.lock，O_EXCL 创建；死进程或超时自动清理。
import fs from 'node:fs';
import path from 'node:path';
import { ensureDir, randomHex } from './io.mjs';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch { return false; }
}

function lockKey(key) {
  return String(key).replace(/[^A-Za-z0-9_.-]/g, '_').slice(0, 80) || 'global';
}

export function lockDir(root) { return path.join(root, 'index', 'locks'); }

export function listLocks(root) {
  const dir = lockDir(root);
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter((n) => n.endsWith('.lock')).map((name) => {
    const file = path.join(dir, name);
    let info = null;
    try { info = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { /* ignore */ }
    return { file, name, info, stale: !info || !pidAlive(info.pid) };
  });
}

export function cleanStaleLocks(root) {
  const removed = [];
  for (const l of listLocks(root)) {
    if (l.stale) { try { fs.rmSync(l.file, { force: true }); removed.push(l.name); } catch { /* ignore */ } }
  }
  return removed;
}

export async function withLock(root, key, fn, { timeoutMs = 15000, staleMs = 60000 } = {}) {
  const dir = lockDir(root);
  ensureDir(dir);
  const file = path.join(dir, `${lockKey(key)}.lock`);
  const start = Date.now();
  let acquired = false;
  while (Date.now() - start < timeoutMs) {
    try {
      const fd = fs.openSync(file, 'wx');
      try {
        fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, key: String(key), ts: Date.now() }), 'utf8');
      } finally { fs.closeSync(fd); }
      acquired = true;
      break;
    } catch (e) {
      if (e.code !== 'EEXIST') throw new Error(`无法创建写锁：${file}（${e.message}）`);
      try {
        const info = JSON.parse(fs.readFileSync(file, 'utf8'));
        const age = Date.now() - (info.ts || 0);
        if (age > staleMs || !pidAlive(info.pid)) {
          try { fs.rmSync(file, { force: true }); } catch { /* ignore */ }
          continue;
        }
      } catch { /* 对方正在写锁文件，稍后重试 */ }
      await sleep(40 + Math.random() * 60);
    }
  }
  if (!acquired) throw new Error(`等待工作区写锁超时（${key}）。若确认没有其他任务在写，运行 "re doctor --repair" 清理过期锁。`);
  try {
    return await fn();
  } finally {
    try { fs.rmSync(file, { force: true }); } catch { /* ignore */ }
  }
}

/** 生成唯一临时后缀，用于 index 的临时 sqlite。 */
export function tempSuffix() { return `${process.pid}-${randomHex(4)}`; }

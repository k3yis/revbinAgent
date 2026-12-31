// 跨平台 Python 3 探测（Windows / Linux / macOS）。
// 返回 { cmd, prefixArgs, version, source } 或 null；用于 verify.mjs、桥接子进程与 setup.mjs。
'use strict';
const { spawnSync } = require('child_process');

const CACHE = new Map();

function probe(cmd, prefixArgs, env) {
  try {
    const r = spawnSync(cmd, [...prefixArgs, '-c', 'import sys; print(sys.version.split()[0])'], {
      encoding: 'utf8', timeout: 8000, env, windowsHide: true,
    });
    if (r.status !== 0) return null;
    const version = String(r.stdout || '').trim().split(/\r?\n/).pop();
    if (!/^3\.\d+/.test(version)) return null;
    return { cmd, prefixArgs, version };
  } catch { return null; }
}

function detectPython(env = process.env) {
  const explicit = env.CTF_PYTHON || env.RE_PYTHON || env.PYTHON;
  const cacheKey = `${process.platform}|${explicit || ''}|${env.PATH || ''}`;
  if (CACHE.has(cacheKey)) return CACHE.get(cacheKey);
  const candidates = [];
  if (explicit) candidates.push({ cmd: explicit, prefixArgs: [] });
  if (process.platform === 'win32') {
    candidates.push({ cmd: 'python', prefixArgs: [] }, { cmd: 'python3', prefixArgs: [] }, { cmd: 'py', prefixArgs: ['-3'] });
  } else {
    candidates.push({ cmd: 'python3', prefixArgs: [] }, { cmd: 'python', prefixArgs: [] });
  }
  let found = null;
  for (const c of candidates) {
    const hit = probe(c.cmd, c.prefixArgs, env);
    if (hit) { found = { ...hit, source: explicit && c.cmd === explicit ? 'env' : 'path' }; break; }
  }
  CACHE.set(cacheKey, found);
  return found;
}

function pythonArgs(info, args) { return [...(info?.prefixArgs || []), ...(args || [])]; }

module.exports = { detectPython, pythonArgs };

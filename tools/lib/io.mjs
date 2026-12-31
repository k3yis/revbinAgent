// 文件系统、原子写、哈希、YAML Frontmatter（简化子集）与路径清洗。
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export const SCHEMA_VERSION = 1;

export function nowIso() { return new Date().toISOString(); }

export function ensureDir(dir) { fs.mkdirSync(dir, { recursive: true }); }

export function stripBom(text) {
  if (typeof text !== 'string') return text;
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

export function readText(file) {
  return stripBom(fs.readFileSync(file, 'utf8'));
}

export function writeTextAtomic(file, text) {
  ensureDir(path.dirname(file));
  const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  const data = text.endsWith('\n') ? text : `${text}\n`;
  try {
    const fd = fs.openSync(tmp, 'w');
    try {
      fs.writeFileSync(fd, data, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, file);
  } catch (e) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* ignore */ }
    throw new Error(`写入失败：${file}（${e.message}）`);
  }
}

export function readJson(file, fallback = undefined) {
  try {
    const text = readText(file);
    if (!text.trim()) return fallback;
    return JSON.parse(text);
  } catch (e) {
    if (e.code === 'ENOENT') return fallback;
    throw new Error(`无法读取 JSON：${file}（${e.message}）`);
  }
}

export function writeJsonAtomic(file, value) {
  writeTextAtomic(file, JSON.stringify(value, null, 2));
}

export function appendJsonl(file, obj) {
  ensureDir(path.dirname(file));
  const line = `${JSON.stringify(obj)}\n`;
  const fd = fs.openSync(file, 'a');
  try {
    fs.writeSync(fd, line, null, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

export function readJsonl(file, { strict = false } = {}) {
  if (!fs.existsSync(file)) return [];
  const text = readText(file);
  const out = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    try { out.push(JSON.parse(line)); }
    catch (e) {
      if (strict) throw new Error(`JSONL 第 ${i + 1} 行损坏：${file}（${e.message}）`);
      // 崩溃恢复：跳过被截断的尾部行，doctor 会报告
    }
  }
  return out;
}

export function sha256File(file) {
  const h = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.allocUnsafe(1024 * 1024);
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) h.update(buf.subarray(0, n));
  } finally { fs.closeSync(fd); }
  return h.digest('hex');
}

export function sha256Text(text) {
  return crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
}

export function randomHex(bytes = 3) {
  return crypto.randomBytes(bytes).toString('hex');
}

const RESERVED_WIN = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;

/** 清洗成 Windows/中文安全的名字（用于目录、附件名）。 */
export function safeName(input, maxLen = 80) {
  let s = String(input ?? '').normalize('NFC');
  s = s.replace(/[<>:"/\\|?*\u0000-\u001f\u007f]/g, '_');
  s = s.replace(/\s+/g, ' ').trim();
  s = s.replace(/[. ]+$/g, '');
  if (!s) s = '未命名';
  if (RESERVED_WIN.test(s)) s = `_${s}`;
  const cps = Array.from(s);
  if (cps.length > maxLen) s = cps.slice(0, maxLen).join('').replace(/[. ]+$/g, '');
  return s || '未命名';
}

/** 保留扩展名的附件文件名清洗。 */
export function safeFileName(input, maxLen = 90) {
  const base = path.basename(String(input ?? '未命名'));
  const ext = path.extname(base);
  const stemRaw = ext ? base.slice(0, -ext.length) : base;
  const safeExt = ext.replace(/[^A-Za-z0-9.]/g, '').slice(0, 16);
  const stem = safeName(stemRaw, Math.max(8, maxLen - safeExt.length));
  return `${stem}${safeExt}`;
}

/** 判断 child 是否位于 parent 之内（防目录穿越）。 */
export function isInside(parent, child) {
  const rel = path.relative(path.resolve(parent), path.resolve(child));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

export function relPosix(root, file) {
  return path.relative(root, file).split(path.sep).join('/');
}

// ---------- 简化 YAML frontmatter（仅支持本工作区自己写的标量/数组） ----------

function parseYamlScalar(v) {
  const s = v.trim();
  if (s === '') return '';
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (s === 'null' || s === '~') return null;
  if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
  if (s.startsWith('[') || s.startsWith('{') || s.startsWith('"')) {
    try { return JSON.parse(s); } catch { /* fallthrough */ }
  }
  if (s.startsWith("'") && s.endsWith("'")) return s.slice(1, -1).replace(/''/g, "'");
  return s;
}

export function parseSimpleYaml(block) {
  const out = {};
  for (const line of String(block).split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    const m = line.match(/^([A-Za-z0-9_.-]+):\s*(.*)$/);
    if (!m) continue;
    out[m[1]] = parseYamlScalar(m[2]);
  }
  return out;
}

export function yamlScalar(v) {
  if (typeof v === 'string') return JSON.stringify(v);
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  if (Array.isArray(v) || (v && typeof v === 'object')) return JSON.stringify(v);
  return '""';
}

export function serializeFrontmatter(meta, body = '') {
  const lines = ['---'];
  for (const [k, v] of Object.entries(meta || {})) {
    if (v === undefined || v === null) continue;
    lines.push(`${k}: ${yamlScalar(v)}`);
  }
  lines.push('---', '');
  const b = String(body ?? '');
  return `${lines.join('\n')}${b.startsWith('\n') ? '' : '\n'}${b}`;
}

export function splitFrontmatter(text) {
  const t = stripBom(String(text ?? ''));
  if (!t.startsWith('---')) return { meta: null, body: t };
  const m = t.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?/);
  if (!m) return { meta: null, body: t };
  return { meta: parseSimpleYaml(m[1]), body: t.slice(m[0].length) };
}

/** 把本机绝对路径替换成占位符，避免迁移时泄露机器信息。 */
export function redactLocalPaths(text) {
  return String(text ?? '')
    .replace(/([A-Za-z]):\\(?:[^\s`"'<>|]*)/g, '<本地路径>')
    .replace(/\/(?:Users|home)\/[^\s`"'<>|]+/g, '<本地路径>');
}

export function formatBytes(n) {
  if (!Number.isFinite(n)) return '?';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function shortTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  const pad = (x) => String(x).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

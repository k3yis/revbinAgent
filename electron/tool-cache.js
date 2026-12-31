'use strict';
// 工具结果缓存（借鉴 hexstrike-ai 的 HexStrikeCache / AdvancedCache，只取"同一输入 → 同一输出"这一半）。
//
// 为什么值得缓存：本仓的确定性分析工具（file_digest / scan_crypto / elf_anomaly / junk_scan …）
// 是纯函数式的——同一文件同一参数必然得到同一份文本，但一次重跑要几十秒（DIE 指纹、指令解码、
// 常量扫描）。而 microcompact 会清掉早前的 tool_result，模型随后常常"重新取一遍"；
// 同一次求解里同一份摘要被反复计算，纯属白烧墙钟预算。
//
// 三条安全阀（都是硬性的）：
//  ① 只缓存白名单里「只读、结果只取决于文件字节 + 参数」的工具，且**只在该次调用确实成功**时才写入；
//  ② 键里含文件指纹（真实路径 + size + mtimeMs）——文件被脚本改写过，指纹变了就自动不命中；
//  ③ 带 dir / refresh 这类「目录内容或缓存状态会变」的参数一律不缓存（指纹看不出来）。
// 回滚：环境变量 CTF_TOOL_CACHE=off（0/false/no 同义）→ keyFor 直接返回 null，等于关掉本模块。
//
// 纯 Node（只用 fs），无 Electron 依赖 → 可直接单测（tests/test_tool_cache.js）。

const fs = require('fs');
const crypto = require('crypto');

// 白名单：只读、纯确定性、按文件路径取输入的分析工具。
// ⚠️ 不要往里加会写文件的（smc_dump / junk_patch / junk_repair / extract_payload）、
//    会联网的（browser_* / remote_exec）、或结果取决于运行时状态的（run_python / ida_* 调试类）。
const CACHEABLE_TOOLS = new Set([
  'file_digest', 'scan_crypto', 'analyze_structure', 'elf_anomaly',
  'diec_scan', 'junk_scan', 'func_probe', 'riscv_probe',
]);

// 出现这些参数 → 不缓存（目录里的新文件 / 强制刷新，文件指纹看不出来）。
const NO_CACHE_ARGS = ['dir', 'refresh', 'force', 'nocache'];

// 参与指纹的"路径类"参数名（不同工具叫法不一样，宁多勿少）。
const PATH_ARGS = ['path', 'paths', 'file', 'file_path', 'binary', 'bin', 'target', 'source'];

function cacheEnabled(env) {
  const src = env || process.env;
  const v = src && src.CTF_TOOL_CACHE;
  if (v == null || v === '') return true;          // 默认开
  return !/^(0|off|false|no)$/i.test(String(v));
}

// 稳定序列化：对象键排序，避免 {a,b} 与 {b,a} 得到两个键。
function stableStringify(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v === undefined ? null : v);
  if (Array.isArray(v)) return '[' + v.map(stableStringify).join(',') + ']';
  const keys = Object.keys(v).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + stableStringify(v[k])).join(',') + '}';
}

function pathArgsOf(input) {
  const out = [];
  if (!input || typeof input !== 'object') return out;
  for (const k of PATH_ARGS) {
    const v = input[k];
    if (typeof v === 'string' && v.trim()) out.push(v.trim());
    else if (Array.isArray(v)) {
      for (const e of v) if (typeof e === 'string' && e.trim()) out.push(e.trim());
    }
  }
  return out;
}

// 文件指纹：真实路径 + size + mtimeMs。取不到（不存在/无权限）→ null（不缓存，绝不猜）。
function fingerprint(p) {
  try {
    const st = fs.statSync(p);
    if (!st.isFile()) return null;
    let real = p;
    try { real = fs.realpathSync(p); } catch (e) { /* 用原路径即可 */ }
    return `${real}|${st.size}|${Math.round(st.mtimeMs)}`;
  } catch (e) { return null; }
}

/**
 * 计算缓存键。不可缓存 → null。
 * @param {string} toolName
 * @param {object} input 工具入参
 * @returns {string|null}
 */
function keyFor(toolName, input) {
  if (!cacheEnabled()) return null;
  if (!CACHEABLE_TOOLS.has(String(toolName || ''))) return null;
  if (!input || typeof input !== 'object') return null;
  for (const k of NO_CACHE_ARGS) {
    const v = input[k];
    if (v !== undefined && v !== null && v !== false && v !== '') return null;
  }
  const paths = pathArgsOf(input);
  if (!paths.length) return null;                  // 没有文件可指纹 → 不缓存
  const fps = [];
  for (const p of paths) {
    const fp = fingerprint(p);
    if (!fp) return null;                          // 有一个取不到指纹就整体不缓存
    fps.push(fp);
  }
  const argsHash = crypto.createHash('sha1').update(stableStringify(input)).digest('hex').slice(0, 16);
  return `${toolName}|${argsHash}|${fps.join(';')}`;
}

class ToolResultCache {
  constructor(opts = {}) {
    this.ttlMs = Number(opts.ttlMs) > 0 ? Number(opts.ttlMs) : 15 * 60 * 1000;
    this.max = Number(opts.max) > 0 ? Number(opts.max) : 64;
    this.now = typeof opts.now === 'function' ? opts.now : Date.now;
    this.map = new Map();
    this.hits = 0;
    this.misses = 0;
    this.stores = 0;
  }

  keyFor(toolName, input) { return keyFor(toolName, input); }

  /** 命中返回 { text, ts, age }，否则 null（过期项就地删除）。 */
  get(key) {
    if (!key) { this.misses++; return null; }
    const e = this.map.get(key);
    if (!e) { this.misses++; return null; }
    const age = this.now() - e.ts;
    if (age > this.ttlMs) { this.map.delete(key); this.misses++; return null; }
    this.hits++;
    this.map.delete(key);        // LRU：命中后挪到队尾
    this.map.set(key, e);
    return { text: e.text, ts: e.ts, age };
  }

  /** 写入（空文本不写：空结果多半是失败/无输出，缓存它会把一次偶发故障钉死）。 */
  set(key, text) {
    if (!key) return false;
    if (typeof text !== 'string' || !text) return false;
    if (this.map.has(key)) this.map.delete(key);
    this.map.set(key, { text, ts: this.now() });
    while (this.map.size > this.max) {
      const oldest = this.map.keys().next().value;
      this.map.delete(oldest);
    }
    this.stores++;
    return true;
  }

  size() { return this.map.size; }
  clear() { this.map.clear(); }
  stats() { return { hits: this.hits, misses: this.misses, stores: this.stores, size: this.map.size }; }
}

module.exports = {
  ToolResultCache, keyFor, cacheEnabled, stableStringify, fingerprint, pathArgsOf,
  CACHEABLE_TOOLS, NO_CACHE_ARGS, PATH_ARGS,
};

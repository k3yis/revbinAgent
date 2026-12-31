// Agent 运行时支撑模块（借鉴 openclaude v0.33.0 的上下文/可靠性设计）
//
// 四块能力，全部与 Electron 解耦，便于单测：
//   A1 persistToolResult   大工具输出落盘 + 60/40 头尾预览
//   A2 microcompact        旧 tool_result 清理（零模型调用）
//   B1/B2 DoomLoopGuard    连续相同调用 / 按错误类别的跨轮失败环
//   D1 SessionLog          追加式 JSONL 会话日志 + 恢复时清洗
//
// 参数均对照 openclaude 源码标定：
//   · 头尾比例 0.6 / 0.4，省略标记 "… N bytes omitted …"      （toolResultStorage.ts）
//   · 清理占位串 "[Old tool result content cleared]"          （microCompact.ts）
//   · doom loop 阈值 3、sha256(完整入参)                      （doomLoop.ts）
//   · 失败环阈值 3、第 2 次 advisory、成功写操作重置           （toolFailureLoopGuard.ts）
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const OMITTED_MARK = (n) => `\n… ${n} bytes omitted …\n`;
// 清理占位串：必须**告诉模型这不是"工具没输出"**，并给出取回方式。
// 旧文案是一句英文 '[Old tool result content cleared]' —— 模型读到后无法判断
// 是"结果为空"还是"被清理"，就按"没数据"重跑同一工具，白烧一轮。
const CLEARED = '[早前工具结果已清理以节省上下文：这不是"无输出"。需要其中的数值请重新调用该工具；'
  + '若被去重闸拦下，说明理由或换参数再取。]';
const PERSISTED_OPEN = (file, chars) => `<persisted-output file="${file}" chars="${chars}">`;
const PERSISTED_CLOSE = '</persisted-output>';

// ---------- A1：大输出落盘 + 头尾预览 ----------

// 按字符数生成头尾预览（openclaude 是字节；这里用字符，避免中文被切断）
function headTailPreview(text, maxChars) {
  const s = String(text == null ? '' : text);
  if (s.length <= maxChars) return s;
  const marker = OMITTED_MARK(s.length);
  const avail = Math.max(0, maxChars - marker.length);
  let headEnd = Math.floor(avail * 0.6);
  // 断行对齐：优先切在行尾，但保留量不能少于目标的 50%（否则退回硬切）
  const nl = s.lastIndexOf('\n', headEnd);
  if (nl > 0 && nl + 1 >= headEnd * 0.5) headEnd = nl + 1;
  let tailStart = s.length - (avail - headEnd);
  const nl2 = s.indexOf('\n', tailStart);
  if (nl2 !== -1 && s.length - nl2 >= (avail - headEnd) * 0.5) tailStart = nl2 + 1;
  return s.slice(0, headEnd) + marker + s.slice(tailStart);
}

// 超过阈值 → 写盘，返回"预览 + 文件路径 + 如何读回"。
// 为什么不只截断：错误堆栈/最终 flag 常在尾部，只截头会丢掉关键信息。
function persistToolResult(text, opts = {}) {
  const s = String(text == null ? '' : text);
  const maxChars = opts.maxChars || 24000;
  if (s.length <= maxChars) return s;
  const dir = opts.dir;
  if (!dir) return headTailPreview(s, maxChars);
  try {
    fs.mkdirSync(dir, { recursive: true });
    const name = String(opts.id || crypto.randomUUID()).replace(/[^\w.-]/g, '_') + '.txt';
    const file = path.join(dir, name);
    fs.writeFileSync(file, s, 'utf8');
    return PERSISTED_OPEN(file, s.length) + '\n'
      + headTailPreview(s, maxChars)
      + '\n' + PERSISTED_CLOSE
      + '\n（完整内容已落盘。需要细节时用 read_file 读取上面的路径，可按行 offset/limit 分段读。）';
  } catch (e) {
    return headTailPreview(s, maxChars);
  }
}

// ---------- A2：旧工具结果微压缩 ----------

// 只清理"内容可重取"的工具；不动 is_error（错误信息是模型纠错的依据），
// 不动最近 keepRecent 条（模型当前推理的现场）。
//
// ⚠️ ida_list_functions 必须**不在**白名单里：它的输出是判断"IDA 到底加载了哪个文件"
// 的关键证据（实测跨题串台时，正是一模一样的函数列表暴露了问题）。
// 重新获取代价虽低，但一旦被清掉，"上一题的库被当成本题证据"就再也无法回溯。
//
// ⚠️ remote_exec 必须**在**白名单里：它是调用量第二大的工具（实测 383/885 次），
// 输出多为命令回显与目录列表，体积极大。漏登记意味着它那条 40KB+ 的 tool_result
// 从不清、每轮原样重发（会话历史里 tool_result 占 42.5% 字符，大头就是它）。
const COMPACTABLE_TOOLS = new Set([
  'read_file', 'bash', 'run_python', 'run_command', 'grep', 'glob', 'list_dir',
  'scan_crypto', 'extract_payload', 'analyze_structure',
  'ida_decompile', 'ida_get_bytes', 'ida_xrefs',
  'gen_block_cipher_solver', 'gen_sm4_solver', 'bash_output',
  'remote_exec',
]);

function toolResultSlots(history) {
  const slots = [];
  history.forEach((m, i) => {
    if (!m || m.role !== 'user' || !Array.isArray(m.content)) return;
    m.content.forEach((b, j) => {
      if (b && b.type === 'tool_result') slots.push({ i, j, block: b });
    });
  });
  return slots;
}

function microcompact(history, keepRecent = 6, toolNameById) {
  const slots = toolResultSlots(history);
  const drop = slots.slice(0, Math.max(0, slots.length - keepRecent));
  let cleared = 0;
  for (const { block } of drop) {
    if (block.is_error) continue;
    // 白名单过滤：只清"内容可重取"的工具。此前完全没有检查白名单，
    // 12 条 ida_find_strings 结果被清掉 8 条（其注释明确写着"永不清"）。
    if (toolNameById && typeof toolNameById.get === 'function') {
      const name = toolNameById.get(block.tool_use_id);
      if (name && !COMPACTABLE_TOOLS.has(name)) continue;
    }
    const body = typeof block.content === 'string' ? block.content
      : JSON.stringify(block.content);
    if (body && body.includes(CLEARED)) continue;
    block.content = CLEARED;
    cleared++;
  }
  return { cleared, total: slots.length, kept: slots.length - cleared };
}

// 从历史里建 tool_use_id → 工具名 映射，供 microcompact 按白名单过滤。
function buildToolNameMap(history) {
  const map = new Map();
  if (!Array.isArray(history)) return map;
  for (const m of history) {
    if (!m || m.role !== 'assistant' || !Array.isArray(m.content)) continue;
    for (const b of m.content) {
      if (b && b.type === 'tool_use' && b.id) map.set(b.id, b.name);
    }
  }
  return map;
}

// ---------- B1/B2：重复调用与失败环 ----------

function sha256(v) {
  return crypto.createHash('sha256').update(v == null ? '' : String(v)).digest('hex');
}

function signatureOf(toolName, input) {
  let serialized;
  try { serialized = JSON.stringify(input == null ? {} : input); }
  catch (e) { serialized = String(input); }
  // 哈希完整入参（不做前缀截断——否则"同文件不同尾部内容的两次写"会被误判相同）
  return `${toolName}::${sha256(serialized)}`;
}

// 错误类别归一化：让"同一类失败"能跨不同错误文案累计
const ERROR_PATTERNS = [
  [/no such file|not found|cannot find|文件不存在|找不到/i, 'NotFound'],
  [/permission denied|access is denied|拒绝访问/i, 'Permission'],
  [/timeout|timed out|超时/i, 'Timeout'],
  [/no such function|function not found|未找到函数|NoSymbol/i, 'NoSymbol'],
  [/arch|architecture|架构|32-bit|64-bit/i, 'WrongArch'],
  [/syntaxerror|indentationerror|traceback|脚本|script error/i, 'ScriptError'],
  [/invalid|missing|required|参数|schema/i, 'InputValidation'],
];
function normalizeErrorCategory(text) {
  const s = String(text || '');
  for (const [re, cat] of ERROR_PATTERNS) if (re.test(s)) return cat;
  return 'ToolCrash';
}

// 连续相同调用（openclaude: 阈值 3，签名变化即重置）
class DoomLoopGuard {
  constructor(threshold = 3) {
    this.threshold = threshold;
    this.lastSig = null;
    this.consecutive = 0;
    this.blocked = false;
  }

  check(toolName, input) {
    const sig = signatureOf(toolName, input);
    if (sig === this.lastSig) this.consecutive++;
    else { this.lastSig = sig; this.consecutive = 1; this.blocked = false; }
    if (this.consecutive >= this.threshold && !this.blocked) {
      this.blocked = true;
      return { blocked: true, count: this.consecutive, threshold: this.threshold };
    }
    return { blocked: this.blocked, count: this.consecutive, threshold: this.threshold };
  }

  reset() { this.lastSig = null; this.consecutive = 0; this.blocked = false; }
}

// 跨轮失败环：按 (工具, 错误类别) / 错误类别 / 路径 三键累计。
// 第 threshold-1 次给 advisory，第 threshold 次 trip（要求换路线）。
class FailureLoopGuard {
  constructor(threshold = 3) {
    this.threshold = threshold;
    this.byToolCategory = new Map();
    this.byCategory = new Map();
    this.byPath = new Map();
    this.advisories = [];
  }

  _bump(map, key) {
    const n = (map.get(key) || 0) + 1;
    map.set(key, n);
    return n;
  }

  recordFailure(toolName, errorText, filePath) {
    const category = normalizeErrorCategory(errorText);
    const nTool = this._bump(this.byToolCategory, `${toolName}\0${category}`);
    const nCat = this._bump(this.byCategory, category);
    let nPath = 0;
    if (filePath) nPath = this._bump(this.byPath, String(filePath));

    const message = `${toolName} 连续同类失败（${category}）`;
    const worst = Math.max(nTool, nCat, nPath);
    if (worst >= this.threshold) {
      return { tripped: true, category, count: worst, tool: toolName, message };
    }
    if (worst === this.threshold - 1) {
      const advisory = `${message} 已 ${worst}/${this.threshold} 次。请换工具或换假设，不要用同样方式重试。`
        + (category === 'NoSymbol' ? '（IDA 找不到函数时，改试候选名 main/_main/WinMain/_WinMainCRTStartup/start，或先 strings/xrefs 定位）' : '')
        + (category === 'ScriptError' ? '（脚本连续报错：检查 import idaapi/idc、是否用了 Py2 语法）' : '')
        + (category === 'WrongArch' ? '（先确认 x86/x64/ARM，再换对应 IDA 实例）' : '');
      this.advisories.push(advisory);
      return { tripped: false, advisory, category, count: worst, tool: toolName };
    }
    return { tripped: false, category, count: worst, tool: toolName };
  }

  // 成功的"写操作"重置该路径与对应工具计数（状态已改变，旧失败不再代表当前状态）
  recordSuccess(toolName, filePath) {
    this.byToolCategory.forEach((_, k) => {
      if (k.startsWith(toolName + '\0')) this.byToolCategory.set(k, 0);
    });
    this.byCategory.clear();
    if (filePath) this.byPath.delete(String(filePath));
  }

  takeAdvisories() {
    const out = this.advisories.slice();
    this.advisories.length = 0;
    return out;
  }

  reset() {
    this.byToolCategory.clear();
    this.byCategory.clear();
    this.byPath.clear();
    this.advisories.length = 0;
  }
}

// ---------- 上下文预算 ----------

// 粗略 token 估算：中文≈1 字符/token，英文≈4 字符/token。
// 取保守值，宁可早压缩。openclaude 也有同类 roughTokenCountEstimation。
function estimateTokens(history) {
  let chars = 0;
  for (const m of history || []) {
    if (!m || m.content == null) continue;
    if (typeof m.content === 'string') { chars += m.content.length; continue; }
    if (Array.isArray(m.content)) {
      for (const b of m.content) {
        if (!b) continue;
        if (typeof b.text === 'string') chars += b.text.length;
        else if (typeof b.thinking === 'string') chars += b.thinking.length;   // 思考块正文也占上下文
        else if (typeof b.data === 'string') chars += b.data.length;           // redacted_thinking 载荷
        else if (typeof b.content === 'string') chars += b.content.length;
        else if (b.input) chars += JSON.stringify(b.input).length;
      }
    }
  }
  return Math.ceil(chars / 2.5);
}

// ---------- D1：会话日志 ----------

class SessionLog {
  constructor(dir, sessionId) {
    this.dir = dir;
    this.sessionId = sessionId || new Date().toISOString().replace(/[:.]/g, '-');
    this.file = path.join(dir, `${this.sessionId}.jsonl`);
  }

  append(role, content, extra = {}) {
    try {
      fs.mkdirSync(this.dir, { recursive: true });
      const rec = { ts: Date.now(), role, content, ...extra };
      fs.appendFileSync(this.file, JSON.stringify(rec) + '\n', 'utf8');
      return true;
    } catch (e) { return false; }
  }

  static list(dir) {
    try {
      return fs.readdirSync(dir)
        .filter((f) => f.endsWith('.jsonl'))
        .map((f) => {
          const full = path.join(dir, f);
          const st = fs.statSync(full);
          return { id: f.replace(/\.jsonl$/, ''), path: full, size: st.size, mtime: st.mtimeMs };
        })
        .sort((a, b) => b.mtime - a.mtime);
    } catch (e) { return []; }
  }

  static load(file) {
    try {
      const raw = fs.readFileSync(file, 'utf8');
      return raw.split('\n').filter(Boolean).map((l) => {
        try { return JSON.parse(l); } catch (e) { return null; }
      }).filter(Boolean);
    } catch (e) { return []; }
  }
}

// 恢复清洗：剥离未完成的 tool_use / 孤立 tool_result（否则 API 直接 400）
function sanitizeHistoryForResume(records) {
  const msgs = records.map((r) => ({ role: r.role, content: r.content }));
  const out = [];
  for (let i = 0; i < msgs.length; i++) {
    const m = msgs[i];
    if (m.role === 'assistant' && Array.isArray(m.content)) {
      const uses = m.content.filter((b) => b && b.type === 'tool_use');
      if (uses.length) {
        const next = msgs[i + 1];
        const results = (next && next.role === 'user' && Array.isArray(next.content))
          ? next.content.filter((b) => b && b.type === 'tool_result') : [];
        const answered = new Set(results.map((r) => r.tool_use_id));
        const kept = m.content.filter((b) => b.type !== 'tool_use' || answered.has(b.id));
        // 一个 tool_use 都没被回答 → 整条 assistant 消息丢弃（否则留下悬空 tool_use）
        const keptUses = kept.filter((b) => b && b.type === 'tool_use');
        if (uses.length && keptUses.length === 0) continue;
        if (kept.length) out.push({ role: 'assistant', content: kept });
        continue;
      }
    }
    if (m.role === 'user' && Array.isArray(m.content)) {
      const results = m.content.filter((b) => b && b.type === 'tool_result');
      if (results.length) {
        // 只有存在对应 tool_use 的结果才保留
        const prev = out[out.length - 1];
        const uses = (prev && prev.role === 'assistant' && Array.isArray(prev.content))
          ? prev.content.filter((b) => b && b.type === 'tool_use').map((b) => b.id) : [];
        const keep = m.content.filter((b) => b.type !== 'tool_result' || uses.includes(b.tool_use_id));
        if (!keep.length) continue;
        out.push({ role: 'user', content: keep });
        continue;
      }
    }
    // 纯文本消息原样保留（跳过空内容）
    if (typeof m.content === 'string' && !m.content.trim()) continue;
    out.push(m);
  }
  // 末尾是 user（无 assistant 回应）→ 注入续跑指令
  const last = out[out.length - 1];
  if (last && last.role === 'user') {
    out.push({ role: 'user', content: [{ type: 'text', text: 'Continue from where you left off.（从上次中断处继续，不要重复已完成的步骤。）' }] });
  }
  return out;
}

// ---------- C1：结构化经验检索 ----------
// 经验库两种格式并存（向后兼容）：
//   旧：`- [2026-10-17] SM4 变体 → 先看 CK 差分 → 直接读题目表`
//   新：`- [technique] applies_to=SM4,AES | Rule: ... | Why: ... | How: ...`
// 检索：按当前题特征词（骨架/文件类型/S 盒关系…）打分，命中标签优先，
// 输出截断到 maxChars（默认 600）——只注入 top 几条，不把整个经验库塞进提示词。
function parseExperienceLine(line) {
  const s = String(line || '').trim();
  if (!s) return null;
  const m = s.match(/^-\s*\[(\w+)\]\s*(.*)$/);
  if (m && /^(technique|pitfall|layout|tool-usage|fact)$/i.test(m[1])) {
    const body = m[2];
    const tags = [];
    const tagMatch = body.match(/applies_to\s*=\s*([^|]+)/i);
    if (tagMatch) tagMatch[1].split(/[,，\s]+/).forEach((t) => { if (t) tags.push(t.trim()); });
    const rule = (body.match(/Rule:\s*(.+?)(?=\||$)/i) || [])[1] || body;
    const why = (body.match(/Why:\s*(.+?)(?=\||$)/i) || [])[1] || '';
    const how = (body.match(/How:\s*(.+?)(?=\||$)/i) || [])[1] || '';
    return { kind: m[1].toLowerCase(), tags, rule: rule.trim(), why: why.trim(), how: how.trim(), raw: s };
  }
  // 旧自由文本：整行就是规则
  return { kind: 'legacy', tags: [], rule: s.replace(/^-\s*(\[[^\]]+\]\s*)?/, ''), why: '', how: '', raw: s };
}

// 说明（为什么这样写）：
//   · 必须先**命中关键词**才有资格被注入；结构化条目的 +0.5 只作为同分时的排序加成
//     （早期实现把它加进 score 再判断 >0，导致零命中的结构化条目永远被注入）。
//   · 稀有词加权（IDF 思路）：大量条目都含的"大白词"（ELF/IDA/常量表）只给 1 分，
//     只有少数条目含的区分性词（csky/sm4/帧头…）给 3 分，避免大白词把真正相关的条目挤下去。
//   · 旧实现 "used + text.length > maxChars → break" 在真实数据上是负优化：单条经验常在
//     300~450 字（旧式攻击链），600 字预算实际只容得下 1 条，第 2 条起全被丢；
//     现在改为**分段装填**——放不下就压缩该条（保首段 + 命中段 + 尾段"坑"），再继续装下一条。
//   · 渲染层 src/js/app.js 的 localRankExperience 是同一算法的副本（渲染层不能 require 主进程
//     模块），两边由 tests/test_agent_runtime.js + tests/test_experience_memory.js 的同组断言守住一致。
function rankExperience(expText, keywords, opts = {}) {
  const limit = opts.limit || 6;
  const maxChars = opts.maxChars || 600;
  const minSnippet = 80;                 // 剩余预算不足 80 字就不再硬塞残句
  const kws = (keywords || []).map((k) => String(k).toLowerCase()).filter(Boolean);
  const asc = (c) => c >= 'a' && c <= 'z';
  // 短 ASCII 关键词（≤3 字符，如 PE/VM/so）要求词首边界：避免 "so" 命中 "also"/"resolve"
  // 这类假命中；中文/长词仍用子串匹配（"VMProtect" 以 VM 开头，仍算命中）。
  const kwHit = (k, hay) => {
    if (k.length > 3 || /[^a-z0-9]/.test(k)) return hay.includes(k);
    let i = hay.indexOf(k);
    while (i >= 0) {
      if (!(i > 0 && asc(hay[i - 1]))) return true;
      i = hay.indexOf(k, i + 1);
    }
    return false;
  };
  const lines = String(expText || '').split('\n').filter((l) => /^\s*-/.test(l));
  const entries = [];
  lines.forEach((l, i) => {
    const e = parseExperienceLine(l);
    if (!e) return;
    const hay = (e.raw + ' ' + e.tags.join(' ')).toLowerCase();
    const matched = kws.filter((k) => kwHit(k, hay));
    if (!matched.length) return;           // 零命中不注入（否则等于把经验库全塞进提示词）
    entries.push({ e, matched, idx: i });
  });
  if (!entries.length) return '';

  const K = lines.length || 1;
  const df = {};
  for (const it of entries) for (const k of it.matched) df[k] = (df[k] || 0) + 1;
  const weightOf = (k) => { const d = df[k] || 0; return (d * 3 <= K) ? 3 : ((d * 3 <= K * 2) ? 2 : 1); };
  const scored = entries.map((it) => ({
    e: it.e,
    matched: it.matched,
    idx: it.idx,
    hits: it.matched.length,
    score: it.matched.reduce((n, k) => n + weightOf(k), 0) + (it.e.kind !== 'legacy' ? 0.5 : 0),
  }));
  scored.sort((a, b) => (b.score - a.score) || (b.hits - a.hits) || (b.idx - a.idx));
  const picked = scored.slice(0, limit);
  if (!picked.length) return '';

  const formatEntry = (e) => {
    if (e.kind === 'legacy') return '- ' + e.rule;
    let t = `- [${e.kind}] ${e.rule}`;
    if (e.why) t += `\n  为什么：${e.why}`;
    if (e.how) t += `\n  怎么做：${e.how}`;
    return t;
  };
  // 头尾截断：保留开头（特征/结论）与结尾（多为「坑」），中段用 … 省略
  const headTail = (s, max) => {
    if (s.length <= max) return s;
    if (max <= 12) return s.slice(0, Math.max(0, max));
    const tail = Math.max(10, Math.floor(max * 0.4));
    return s.slice(0, max - tail - 3) + ' … ' + s.slice(s.length - tail);
  };
  const compactEntry = (e, room, matchedKws) => {
    const ruleSegs = String(e.rule).split(/\s*▶\s*/).map((s) => s.trim()).filter(Boolean);
    if (e.kind !== 'legacy') {
      const head = `- [${e.kind}] `;
      if (room <= head.length + 8) return '';
      // rule 先占预算，但条目有 why/how 时给它们留位并由剩余 why/how 均分剩余预算
      // （旧实现 rule 吃满预算 / why 吃满剩余 → 三段只剩一段）；
      // 追加 why/how 的开销精确计为 '\n' + 两空格 + label（旧实现少扣 3 字，会把多行结构切乱）。
      const extras = [['为什么：', e.why], ['怎么做：', e.how]].filter(([, v]) => v);
      const hasExtra = extras.length > 0;
      const ruleMax = Math.max(12, Math.floor((room - head.length) * (hasExtra ? 0.55 : 1)));
      let t = head + headTail(ruleSegs.join(' ▶ ') || e.rule, ruleMax);
      for (let xi = 0; xi < extras.length; xi++) {
        const [label, val] = extras[xi];
        const left = extras.length - xi;                    // 剩余 why/how 数，预算均分
        const remain = Math.floor((room - t.length) / left) - 3 - label.length;
        if (remain < 20) break;
        t += `\n  ${label}${headTail(val, remain)}`;
      }
      return t.length <= room ? t : headTail(t, room);
    }
    if (ruleSegs.length <= 1) {
      const t = '- ' + headTail(e.rule, Math.max(0, room - 2));
      return t.length <= room ? t : t.slice(0, room);
    }
    // 旧式链式条目：分段装填，优先级 = 首段（题型特征）→ 命中关键词的段 → 尾段（坑/结论）→ 其余按原序
    const budget = room - 2;
    const kept = new Array(ruleSegs.length).fill(false);
    let used = 0, count = 0;
    const tryAdd = (i) => {
      if (i < 0 || i >= ruleSegs.length || kept[i]) return false;
      const c = ruleSegs[i].length + (count ? 3 : 0);  // ' ▶ '
      if (used + c > budget) return false;
      kept[i] = true; used += c; count++;
      return true;
    };
    tryAdd(0);
    for (let i = 0; i < ruleSegs.length; i++) {
      const low = ruleSegs[i].toLowerCase();
      if ((matchedKws || []).some((k) => low.includes(k))) tryAdd(i);
    }
    tryAdd(ruleSegs.length - 1);
    for (let i = 0; i < ruleSegs.length; i++) tryAdd(i);
    if (!count) return '- ' + headTail(e.rule, Math.max(0, room - 2));
    const parts = [];
    let gap = false;
    for (let i = 0; i < ruleSegs.length; i++) {
      if (kept[i]) { if (gap && parts.length) parts.push('…'); parts.push(ruleSegs[i]); gap = false; }
      else gap = true;
    }
    const body = parts.join(' ▶ ');
    const t = '- ' + body;
    return t.length <= room ? t : '- ' + headTail(body, Math.max(0, room - 2));
  };

  const out = [];
  let used = 0;
  for (const it of picked) {
    const room = maxChars - used;
    if (room < minSnippet) break;
    const full = formatEntry(it.e);
    let text = full.length <= room ? full : compactEntry(it.e, room, it.matched);
    if (!text) continue;                    // 这条实在塞不下 → 试下一条更短的（不再 break 连带丢掉后续条目）
    if (text.length > room) text = headTail(text, room);
    out.push(text);
    used += text.length + 1;                // '\n' 分隔符
  }
  return out.join('\n');
}

// 目录保留策略：只保留最近 keep 个文件（按修改时间），避免长期使用后磁盘无限增长。
// 注意：只删**超过保留数**的旧文件；当前会话刚写的文件 mtime 最新，不会被删。
function pruneDir(dir, keep, ext) {
  try {
    if (!fs.existsSync(dir)) return 0;
    const files = fs.readdirSync(dir)
      .filter((f) => !ext || f.endsWith(ext))
      .map((f) => {
        const full = path.join(dir, f);
        try { return { full, mtime: fs.statSync(full).mtimeMs }; }
        catch (e) { return null; }
      })
      .filter(Boolean)
      .sort((a, b) => b.mtime - a.mtime);
    let removed = 0;
    for (const f of files.slice(Math.max(0, keep))) {
      try { fs.unlinkSync(f.full); removed++; } catch (e) { /* 被占用则跳过 */ }
    }
    return removed;
  } catch (e) { return 0; }
}

module.exports = {
  headTailPreview,
  persistToolResult,
  microcompact,
  buildToolNameMap,
  signatureOf,
  normalizeErrorCategory,
  DoomLoopGuard,
  FailureLoopGuard,
  estimateTokens,
  SessionLog,
  sanitizeHistoryForResume,
  parseExperienceLine,
  rankExperience,
  compactHistoryDeterministic,
  collectProgressFacts,
  collectUnverifiedClaims,
  countToolUsage,
  buildHandoffSummary,
  pruneDir,
  CLEARED,
  COMPACTABLE_TOOLS,
};

// ---------- A3：确定性压缩（供主循环使用）----------
// 用规则抽取"硬事实"而不是再调一次模型摘要：CTF 场景里偏移/常量/已排除路线
// 才是必须保留的，原文细节可以丢；这样压缩不花 token、不会失败。
const FACT_PATTERNS = [
  /0x[0-9a-f]{3,}/i,
  /S\s*盒|SBOX|CK|FK|Rcon|非线性度/,
  /骨架|SM4|AES|DES|Blowfish|Base64|Base91|TEA|RC4/,
  /key\s*[=:：]|密钥|口令/,
  /flag\{|xmctf\{|\[FLAG\]/i,
  /已排除|不要再试|失败原因/,
  /stage\d|内嵌|载荷|loader/i,
];

function isFactLine(line) {
  const s = String(line || '');
  if (!s || s.length > 400) return false;
  return FACT_PATTERNS.some((re) => re.test(s));
}

function compactHistoryDeterministic(history, keepRecent = 10) {
  if (!Array.isArray(history) || history.length <= keepRecent + 2) return null;
  const head = history.slice(0, 1);

  // ⚠️ 截断点必须落在"安全的轮次边界"上：如果 recent 段的第一条是 user
  // 且内容里有 tool_result，说明它对应的 assistant/tool_use 被切掉了 →
  // API 会因"找不到对应的 tool_use"直接 400。向前多保留到配对完整为止。
  let start = history.length - keepRecent;
  if (start <= 1) return null;
  start = alignToToolPair(history, start);
  const recent = history.slice(start);
  const middle = history.slice(1, start);
  if (!recent.length || !middle.length) return null;

  const facts = [];
  const seen = new Set();
  for (const m of middle) {
    const blocks = Array.isArray(m.content)
      ? m.content
      : [{ type: 'text', text: String(m.content || '') }];
    for (const b of blocks) {
      if (!b) continue;
      // 工具输出也要抽事实：偏移/常量/密钥这些硬数据几乎只出现在 tool_result 里。旧实现整块
      // 跳过 → 压缩后模型手里只剩"程序先做 A 再做 B"的描述，只能凭印象把结论再编一遍。
      // 体积控制：每条 tool_result 只看头部 4000 字符、最多取 6 条事实，总量仍封顶 60 条。
      if (b.type === 'tool_result') {
        const raw = typeof b.content === 'string' ? b.content : JSON.stringify(b.content || '');
        let taken = 0;
        for (const line of String(raw).slice(0, 4000).split(/\r?\n/)) {
          if (taken >= 6 || facts.length >= 60) break;
          if (!isFactLine(line)) continue;
          const key = line.trim().slice(0, 120);
          if (seen.has(key)) continue;
          seen.add(key);
          facts.push(line.trim());
          taken++;
        }
        if (facts.length >= 60) break;
        continue;
      }
      const text = b.text || '';
      for (const line of String(text).split('\n')) {
        if (!isFactLine(line)) continue;
        const key = line.trim().slice(0, 120);
        if (seen.has(key)) continue;
        seen.add(key);
        facts.push(line.trim());
        if (facts.length >= 60) break;
      }
      if (facts.length >= 60) break;
    }
    if (facts.length >= 60) break;
  }

  const summary = {
    role: 'user',
    content: [{
      type: 'text',
      text: '【上下文已压缩】以下是此前对话中提取的**关键事实**（原文细节已省略）：\n'
        + (facts.length ? facts.map((f) => '- ' + f).join('\n') : '（无）')
        + '\n\n请基于这些事实继续；如需原始数据，重新调用相应工具获取。',
    }],
  };
  return [...head, summary, ...recent];
}

// 把切分点向前调整，直到它不是一条"带 tool_result 的 user 消息"的开头
// （即保证 recent 段从 assistant 的 tool_use 或普通文本消息开始）。
function alignToToolPair(history, start) {
  let s = start;
  while (s > 1) {
    const m = history[s];
    const hasToolResult = m && m.role === 'user' && Array.isArray(m.content)
      && m.content.some((b) => b && b.type === 'tool_result');
    if (!hasToolResult) break;
    s--;
  }
  return s;
}

// ---------- A4：轮次耗尽时的"交接单"（跨轮续跑的进度存档）----------
// 为什么要有：一轮跑到工具上限/墙钟到点时，工具循环此前只把"累计正文"原样回传 ——
// 既没有"到此为止"的标记，也没有"已经做到哪一步"。用户看到的就是一段没头没尾的分析，
// 敲一句「继续」，模型只能把整题从零再查一遍（实测 强网杯 license：第二句「继续」后
// 重新列目录 / 查壳 / 反编译）。这里用纯规则（零模型调用）从本轮历史里抽一份交接单：
// 跑了几轮 / 用过哪些工具 / 已确认的硬事实 / 最后一段正文 —— 既是给用户看的收尾，
// 也是下一轮「继续」的起点。
const HANDOFF_FACT_CAP = 8;
const HANDOFF_TOOL_CAP = 6;
const HANDOFF_TAIL_CHARS = 280;

// 否定/禁令式断言（"已排除 / 不要再试 / 不存在 / 别浪费时间"）：上一轮没找到 ≠ 这条路不存在。
// 旧实现把它们和硬数据一起抽进交接单、标题还写"已确认硬事实" → 下一轮直接照禁令牌走，
// 真路线被自己封死（RE1-app-debug：一句"无 mprotect/无 text 写入 = 没有 inline hook"关掉
// GOT/函数指针这条路 3 轮，直到用户提醒 Dobby 才翻转）。现在单列一栏、写清"不得当禁令"，
// 并且**不**混进硬数据栏。
const NEGATED_CLAIM_RE = /已排除|排除法|不要再|不再试|别浪费|不用再|不必再|不存在|不可能|结论固定|都是浪费|没有[^，。；\n]{0,16}(?:hook|inline|mprotect|钩子|反调试|加密|校验)|无[^，。；\n]{0,10}(?:mprotect|text\s*写入|代码段写入|RWX)/i;

// 从历史里抽"硬数据"（偏移/常量/密钥…，判据与确定性压缩共用 isFactLine）。
// why 逐条截断而不是整段截断：一条 4000 字符的反汇编会把交接单顶爆，而 8 条 ≤160 字的
// 事实加起来不到 1.3k 字符，下一轮开场上下文无压力。
function collectProgressFacts(history, cap = HANDOFF_FACT_CAP) {
  const facts = [];
  const seen = new Set();
  if (!Array.isArray(history)) return facts;
  for (const m of history) {
    const blocks = Array.isArray(m && m.content)
      ? m.content
      : [{ type: 'text', text: String((m && m.content) || '') }];
    for (const b of blocks) {
      if (!b) continue;
      // tool_result 只看头部 2000 字符（硬数据几乎都只在工具输出里）；
      // thinking 块不参与 —— 思考正文不上屏、也不该进交接单。
      const raw = b.type === 'tool_result'
        ? (typeof b.content === 'string' ? b.content : JSON.stringify(b.content || ''))
        : (b.text || '');
      for (const line of String(raw || '').slice(0, 2000).split(/\r?\n/)) {
        if (facts.length >= cap) return facts;
        if (!isFactLine(line)) continue;
        if (NEGATED_CLAIM_RE.test(line)) continue;   // 否定断言走 collectUnverifiedClaims，不当硬数据
        const s = line.trim().slice(0, 160);
        const key = s.slice(0, 120);
        if (seen.has(key)) continue;
        seen.add(key);
        facts.push(s);
      }
    }
  }
  return facts;
}

// 抽"未证实的否定断言"（单列一栏进交接单）。
function collectUnverifiedClaims(history, cap = 4) {
  const claims = [];
  const seen = new Set();
  if (!Array.isArray(history)) return claims;
  for (const m of history) {
    const blocks = Array.isArray(m && m.content)
      ? m.content
      : [{ type: 'text', text: String((m && m.content) || '') }];
    for (const b of blocks) {
      if (!b || b.type === 'thinking') continue;
      const raw = b.type === 'tool_result'
        ? (typeof b.content === 'string' ? b.content : JSON.stringify(b.content || ''))
        : (b.text || '');
      for (const line of String(raw || '').slice(0, 2000).split(/\r?\n/)) {
        if (claims.length >= cap) return claims;
        if (!NEGATED_CLAIM_RE.test(line)) continue;
        const s = line.trim().slice(0, 160);
        const key = s.slice(0, 120);
        if (seen.has(key)) continue;
        seen.add(key);
        claims.push(s);
      }
    }
  }
  return claims;
}

// 统计本轮用过的工具（按次数降序，取前 cap 个）：让下一轮一眼看出"IDA 反编译跑了 12 次"
// 而不是"好像读了几张表"。
function countToolUsage(history, cap = HANDOFF_TOOL_CAP) {
  const counts = new Map();
  if (!Array.isArray(history)) return [];
  for (const m of history) {
    if (!m || !Array.isArray(m.content)) continue;
    for (const b of m.content) {
      if (b && b.type === 'tool_use' && b.name) counts.set(b.name, (counts.get(b.name) || 0) + 1);
    }
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, cap);
}

// 拼交接单正文（确定性字符串：同样的历史必得同样的输出，便于单测与留档）。
function buildHandoffSummary(history, meta = {}) {
  const rounds = Number(meta.roundsUsed) || 0;
  const budget = Number(meta.budgetTotal) || 0;
  const facts = collectProgressFacts(history);
  const claims = collectUnverifiedClaims(history);
  const tools = countToolUsage(history);
  const tail = String(meta.lastText || '').replace(/\s+/g, ' ').trim().slice(-HANDOFF_TAIL_CHARS);
  const lines = [];
  lines.push('⏸ **本轮工具预算已用尽，先挂起在这里**（不是做完了）：已跑 '
    + rounds + (budget ? ' / ' + budget : '') + ' 轮。'
    + '以下是系统按本轮记录自动汇总的进度（**原文摘录，未经复核；不是结论**）：');
  lines.push('· 硬数据 ' + facts.length + ' 条（工具输出/正文原文，只作线索，不是结论）：'
    + (facts.length ? facts.join(' | ') : '（无）'));
  if (claims.length) {
    lines.push('· 未证实的否定断言 ' + claims.length + ' 条（上一轮自己写的"没有/已排除/别浪费时间"，'
      + '**不得当禁令**：据此排除任何方向之前先用一条命令复核）：' + claims.join(' | '));
  }
  lines.push('· 已调用的工具：' + (tools.length ? tools.map(([n, c]) => n + '×' + c).join('、') : '（无）'));
  if (tail) lines.push('· 最后一段结论：' + tail);
  lines.push('回复「继续」= 带着以上进度接着做（重新列目录 / 查壳 / 反编译等于白跑一轮）；要换路就直接说换哪条。');
  return lines.join('\n');
}

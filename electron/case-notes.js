'use strict';
// 临时经验库（case notes）：harness **独占写入**、模型只读的五栏短条目库。
//
// 为什么需要（长链逆向的上下文经济学）：
//   · 长链跑几小时后，早期的「读到的字节 / 跑通的脚本 / 已排除的路线」会被上下文压缩抹掉，
//     模型只能重跑一遍（白烧墙钟）；写进经验库后，压缩只丢对话、不丢硬数据。
//   · 旧经验（src/js/app.js 的 experience.md）是「跨题」的方法论，靠模型自己写，没有核验；
//     这里要的是「本题、可机械复核」的硬锚：字节锚 / 文件指纹 / 可重跑脚本。
//   · 因此本模块只认**可核验**的东西，核验不过的一律降级为 [P]（待验证），绝不冒充结论。
//
// 文件形态（`<caseDir>/case-notes.md`，一条一行、每栏 ≤ MAX_ITEMS 条）：
//
//   # 临时经验库（harness 独占写入；模型只读）
//   target: <主文件 sha256>
//   ## 卡点 [B]
//   - 无法读到 0x401000 的字节（ida_* 未就绪）
//   ## 待验证 [P]
//   - 密钥表在 .rdata 0x41a000？（未核验）
//   ## 已知 [V]
//   - 0x401000 序言 8 字节 [V1 file=chall.exe off=0x400 n=8 hex=554889e5...]
//   ## 建议 [S]
//   ## 已排除 [X]
//   - 重复 3 次: run_python|<sig8>
//
// 三种可核验锚（V1/V2/V3）—— 见 verifyRef：
//   V1 `[V1 file=<路径> off=<偏移> n=<字节数> hex=<hex>]`   → 通道 readBytes 按偏移重读磁盘字节比对
//   V2 `[V2 sha=<sha256> size=<字节数>]`                    → 通道 statTarget 重取主文件指纹比对
//   V3 `[V3 script=<sha1前8> exit=<码> h=<稳定行hash>]`     → 通道 readScript + runScript 重跑后比对稳定行 hash
//   重跑前会先滤掉时间戳/耗时/临时路径（stableLines），否则每次重跑 hash 都不一样，锚等于没有。
//
// 所有 IO 走注入的 `io`（本模块不直接碰 fs / child_process）→ 纯函数可单测（tests/test_case_notes.js）。
const crypto = require('crypto');

const SECTION_ORDER = ['blocker', 'pending', 'verified', 'suggest', 'excluded'];
const SECTION_TITLES = { blocker: '卡点', pending: '待验证', verified: '已知', suggest: '建议', excluded: '已排除' };
const SECTION_TAGS = { blocker: '[B]', pending: '[P]', verified: '[V]', suggest: '[S]', excluded: '[X]' };
const TAG_TO_SECTION = { B: 'blocker', P: 'pending', V: 'verified', S: 'suggest', X: 'excluded' };
// 一条一行 ≤120 字、每栏 ≤12 条（上下文预算：全量注入也只有 ≤60 行）
const MAX_ITEMS = 12;
const MAX_LINE_CHARS = 120;
const HEADER = '# 临时经验库（harness 独占写入；模型只读）';

const sha1 = (s) => crypto.createHash('sha1').update(String(s)).digest('hex');

// ── 核验期的写入锁（V3 重跑脚本时，run_python 会再收到一份回执）──────────────
// 不锁的话「核验脚本 → 回执 → 又被 W1 写成新条目」会自激，条目半衰期极短且越核验越多。
let VERIFYING = 0;
function isHarvestSuspended() { return VERIFYING > 0; }
function withVerifyLock(fn) {
  VERIFYING++;
  try { return fn(); } finally { VERIFYING--; }
}

// ── 锚（ref）──────────────────────────────────────────────────────────────
const REF_PATTERNS = [
  { kind: 'V1', re: /\[V1\s+file=([^\s\]]+)\s+off=(0x[0-9a-fA-F]+|\d+)\s+n=(\d+)\s+hex=([0-9a-fA-F]+)\]/g },
  { kind: 'V2', re: /\[V2\s+sha=([0-9a-f]{64})\s+size=(\d+)\]/g },
  { kind: 'V3', re: /\[V3\s+script=([0-9a-f]{8,40})\s+exit=(\d+)\s+h=([0-9a-f]{8,40})\]/g },
];

function refKey(ref) {
  if (!ref) return '';
  if (ref.kind === 'V1') return `V1:${ref.file}@${Number(ref.off)}:${ref.n}`;
  if (ref.kind === 'V2') return `V2:${String(ref.sha).slice(0, 16)}`;
  if (ref.kind === 'V3') return `V3:${ref.script}:${ref.exit}:${ref.h}`;
  return String(ref.kind || '');
}

function refToString(ref) {
  if (!ref) return '';
  if (ref.kind === 'V1') {
    const off = /^0x/i.test(String(ref.off)) ? ref.off : '0x' + Number(ref.off).toString(16);
    return `[V1 file=${ref.file} off=${off} n=${ref.n} hex=${String(ref.hex).toLowerCase()}]`;
  }
  if (ref.kind === 'V2') return `[V2 sha=${String(ref.sha).toLowerCase()} size=${ref.size}]`;
  if (ref.kind === 'V3') return `[V3 script=${ref.script} exit=${ref.exit} h=${ref.h}]`;
  return '';
}

// 从一行里抽出所有锚（按在行内出现的先后排序，去重）。
function extractRefs(line) {
  const s = String(line == null ? '' : line);
  // ⚠️ 下面 refToString/extractRefs 互为逆运算；改格式要同步改 tests/test_case_notes.js
  const hits = [];
  for (const { kind, re } of REF_PATTERNS) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(s)) !== null) {
      let ref;
      if (kind === 'V1') {
        ref = { kind, file: m[1], off: /^0x/i.test(m[2]) ? parseInt(m[2], 16) : parseInt(m[2], 10), n: parseInt(m[3], 10), hex: m[4].toLowerCase() };
      } else if (kind === 'V2') {
        ref = { kind, sha: m[1].toLowerCase(), size: parseInt(m[2], 10) };
      } else {
        ref = { kind, script: m[1], exit: parseInt(m[2], 10), h: m[3] };
      }
      ref.index = m.index;
      hits.push(ref);
    }
  }
  hits.sort((a, b) => a.index - b.index);
  const seen = new Set();
  const out = [];
  for (const r of hits) {
    const k = refKey(r);
    if (seen.has(k)) continue;
    seen.add(k);
    delete r.index;
    out.push(r);
  }
  return out;
}


// ── 文本清洗 / 稳定行 ─────────────────────────────────────────────────────
function sanitizeText(s, max) {
  const cap = Math.max(8, Number(max) || MAX_LINE_CHARS);
  const one = String(s == null ? '' : s).replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim();
  return one.length > cap ? one.slice(0, cap - 1) + '…' : one;
}

// 稳定行：滤掉「每次重跑都不一样」的东西，剩下的才是可复算的输出指纹。
const VOLATILE = [
  /\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?/g, // ISO/日志时间戳
  /\b\d{1,2}:\d{2}:\d{2}(?:\.\d+)?\b/g,                                             // 时:分:秒
  /\b\d+(?:\.\d+)?\s*(?:ms|us|ns|sec|s|秒|分钟|min|h)\b/gi,                          // 耗时
  /(?:ctf_script_|blob_|tmp_)[0-9a-z_]{4,}(?:\.[0-9a-z]+)?/gi,                       // 随机临时名
  /(?:[A-Za-z]:)?[\\/][^\s"']*\b(?:Temp|tmp)\b[^\s"']*/gi,                          // 临时路径
  /\b0x7[0-9a-f]{9,}\b/gi,                                                          // 堆/栈地址（ASLR 每次都变）
];

function stableLines(text) {
  const out = [];
  for (const raw of String(text == null ? '' : text).split(/\r?\n/)) {
    let l = raw.replace(/\r/g, '');
    for (const re of VOLATILE) l = l.replace(re, '·');
    l = l.replace(/[ \t]+/g, ' ').trim();
    if (!l || l === '·') continue;
    out.push(l);
  }
  return out;
}

function stableHash(text) {
  return sha1(stableLines(text).join('\n')).slice(0, 12);
}

// ── 条目 / 经验库对象 ─────────────────────────────────────────────────────
function noteKey(item) {
  if (!item) return '';
  const refs = Array.isArray(item.refs) ? item.refs : [];
  if (refs.length) return 'ref:' + refKey(refs[0]);
  return 'txt:' + sha1(sanitizeText(item.text, MAX_LINE_CHARS).toLowerCase()).slice(0, 12);
}

function createNotes(target) {
  const notes = { target: target ? String(target) : '', sections: {} };
  for (const s of SECTION_ORDER) notes.sections[s] = [];
  return notes;
}

function normalizeNotes(notes) {
  if (!notes || typeof notes !== 'object') return createNotes('');
  if (!notes.sections) notes.sections = {};
  for (const s of SECTION_ORDER) if (!Array.isArray(notes.sections[s])) notes.sections[s] = [];
  if (notes.target == null) notes.target = '';
  return notes;
}

// 一行条目 → 渲染文本（text + 锚，text 截到 MAX_LINE_CHARS）
function itemToLine(item) {
  const text = sanitizeText(item && item.text, MAX_LINE_CHARS);
  const refs = (item && Array.isArray(item.refs) ? item.refs : []).map(refToString).filter(Boolean);
  return '- ' + text + (refs.length ? ' ' + refs.join(' ') : '');
}

// 加入一条（独占写入口）。返回 {added, section, reason}。
//   · 只有带「可核验锚」的条目才允许进 verified；没有锚的一律降级 pending（V 栏不掺未核验内容）。
//   · 同键（同锚 / 同文本）跨栏唯一：已存在则从原栏移除后插到目标栏末尾（后写为准）。
//   · 每栏超 MAX_ITEMS 时按 FIFO 淘汰最旧一条。
function addNote(notes, section, item, opts) {
  const n = normalizeNotes(notes);
  const opt = opts || {};
  const maxItems = Number(opt.maxItems) || MAX_ITEMS;
  let sec = SECTION_ORDER.includes(section) ? section : 'pending';
  const it = {
    text: sanitizeText(item && item.text, MAX_LINE_CHARS),
    refs: (item && Array.isArray(item.refs) ? item.refs : []).slice(),
  };
  if (!it.text) return { added: false, section: sec, reason: 'empty' };
  if (sec === 'verified' && it.refs.length === 0) {
    sec = 'pending';
    if (!opt.silent) it.text = sanitizeText(it.text + '（缺可核验锚）', MAX_LINE_CHARS);
  }
  const key = noteKey(it);
  for (const s of SECTION_ORDER) {
    const i = n.sections[s].findIndex((x) => noteKey(x) === key);
    if (i >= 0) n.sections[s].splice(i, 1);
  }
  n.sections[sec].push(it);
  while (n.sections[sec].length > maxItems) {
    // 淘汰最旧的一条；但**V2（主文件指纹）永不淘汰** —— 它是整库的靶子锚，
    // 脚本锚（每个 run_python 一条）很容易把 12 格填满并顺手把它挤掉。
    const i = n.sections[sec].findIndex((x) => !(Array.isArray(x.refs) && x.refs.some((r) => r && r.kind === 'V2')));
    n.sections[sec].splice(Math.max(0, i), 1);
  }
  return { added: true, section: sec, reason: sec === section ? 'ok' : 'demoted' };
}

// ── 序列化 / 反序列化（幂等：parse(render(x)) 再 render 逐字节相同）────────
function renderNotes(notes) {
  const n = normalizeNotes(notes);
  const out = [HEADER];
  if (n.target) out.push('target: ' + String(n.target).trim());
  for (const s of SECTION_ORDER) {
    out.push('## ' + SECTION_TITLES[s] + ' ' + SECTION_TAGS[s]);
    for (const it of n.sections[s]) out.push(itemToLine(it));
  }
  return out.join('\n') + '\n';
}

function parseNotes(text) {
  const notes = createNotes('');
  let cur = null;
  for (const raw of String(text == null ? '' : text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const tm = /^target\s*[:=]\s*(\S+)/i.exec(line);
    if (tm) { notes.target = tm[1].trim(); continue; }
    const hm = /^#{2,3}\s*(\S+)\s*\[([BPSVX])\]\s*$/.exec(line);
    if (hm) { cur = TAG_TO_SECTION[hm[2]]; continue; }
    const hm2 = /^#{2,3}\s*(卡点|待验证|已知|建议|已排除)/.exec(line);
    if (hm2) {
      cur = SECTION_ORDER.find((k) => SECTION_TITLES[k] === hm2[1]) || null;
      continue;
    }
    if (line.startsWith('#')) { cur = null; continue; }
    if (!cur) continue;
    if (!line.startsWith('-')) continue;
    const body = line.replace(/^[-*]\s+/, '');
    notes.sections[cur].push({ text: sanitizeText(body.replace(/\s*\[V[123]\s[^\]]*\]/g, ''), MAX_LINE_CHARS), refs: extractRefs(body) });
  }
  return notes;
}


// ── 核验（V1/V2/V3）────────────────────────────────────────────────────────
// io 接口（主进程注入，测试注入桩）：
//   readBytes(file, off, n) -> Buffer|Uint8Array|null     V1：按偏移重读磁盘字节
//   statTarget()            -> {sha256, size}|null        V2：重取主文件指纹
//   readScript(sha8)        -> string|null                V3：按 sha1 前 8 位取回脚本原文
//   runScript(script)       -> {exitCode, stdout}|null    V3：重跑脚本（同步、带超时）
function verifyRef(ref, io) {
  const has = io || {};
  try {
    if (ref.kind === 'V1') {
      if (typeof has.readBytes !== 'function') return { ok: false, reason: '无字节读取通道' };
      const buf = has.readBytes(ref.file, ref.off, ref.n);
      if (!buf) return { ok: false, reason: '读不到文件或区间' };
      const got = Buffer.from(buf).slice(0, ref.n).toString('hex').toLowerCase();
      return got === String(ref.hex).toLowerCase()
        ? { ok: true } : { ok: false, reason: '字节不符' };
    }
    if (ref.kind === 'V2') {
      if (typeof has.statTarget !== 'function') return { ok: false, reason: '无主文件指纹通道' };
      const st = has.statTarget();
      if (!st || !st.sha256) return { ok: false, reason: '取不到主文件指纹' };
      if (String(st.sha256).toLowerCase() !== String(ref.sha).toLowerCase()) return { ok: false, reason: '主文件已变' };
      if (Number(st.size) !== Number(ref.size)) return { ok: false, reason: '主文件大小已变' };
      return { ok: true };
    }
    if (ref.kind === 'V3') {
      if (typeof has.readScript !== 'function' || typeof has.runScript !== 'function') {
        return { ok: false, reason: '无脚本重跑通道' };
      }
      const script = has.readScript(ref.script);
      if (!script) return { ok: false, reason: '找不到脚本存档' };
      const r = withVerifyLock(() => has.runScript(script));
      if (!r) return { ok: false, reason: '重跑失败' };
      if (Number(r.exitCode) !== Number(ref.exit)) return { ok: false, reason: `退出码变了(${r.exitCode}≠${ref.exit})` };
      const h = stableHash(r.stdout);
      if (h !== ref.h) return { ok: false, reason: '稳定输出变了' };
      return { ok: true };
    }
  } catch (e) { return { ok: false, reason: '核验异常: ' + e.message }; }
  return { ok: false, reason: '未知锚类型' };
}

// 核验整个经验库：verified 栏里任何一条锚核验失败 → 降级到 pending 并写明原因。
// opts.maxV3：一次核验最多重跑几个脚本（重跑要花墙钟，不能每轮都全量跑）。
function verifyNotes(notes, io, opts) {
  const n = normalizeNotes(notes);
  const opt = opts || {};
  let v3Budget = Number.isFinite(opt.maxV3) ? opt.maxV3 : 3;
  const res = { checked: 0, failed: 0, demoted: [] };
  const keep = [];
  for (const it of n.sections.verified.slice()) {
    const refs = Array.isArray(it.refs) ? it.refs : [];
    if (!refs.length) { // 无锚（手写/历史遗留）→ 不能留在 [V]
      it.text = sanitizeText(it.text + '（缺可核验锚）', MAX_LINE_CHARS);
      n.sections.pending.push({ text: it.text, refs: [] });
      res.failed++; res.demoted.push(it.text);
      continue;
    }
    let bad = '';
    for (const ref of refs) {
      if (ref.kind === 'V3') {
        if (v3Budget <= 0) continue;   // 配额用完 → 跳过重跑（不算失败，保持原状）
        v3Budget--;
      }
      res.checked++;
      const v = verifyRef(ref, io);
      if (!v.ok) { bad = v.reason; break; }
    }
    if (bad) {
      it.text = sanitizeText(it.text + '（核验失败: ' + bad + '）', MAX_LINE_CHARS);
      it.refs = [];
      n.sections.pending.push(it);
      res.failed++; res.demoted.push(it.text);
    } else {
      keep.push(it);
    }
  }
  n.sections.verified = keep;
  return res;
}

// ── 注入（R1–R4）───────────────────────────────────────────────────────────
// R4 的两条硬纪律（tests/test_case_notes.js 锁死）：
//   ① 注入文案里**永不出现**「轮 / 分钟 / 剩余 / 预算」这类配额词——配额已经取消，
//      残留任一句都会把模型重新推回「省着用、早点收工」的行为；
//   ② 每条都带回状态标记（[V]/[P]/[X]/[B]/[S]），模型才能区分「已核验」与「只是猜测」。
const FORBIDDEN_IN_INJECTION = /轮|分钟|剩余|预算|收尾|冲刺/;

function injectionLine(it, tag) {
  return '- ' + tag + ' ' + sanitizeText(it && it.text, MAX_LINE_CHARS);
}

// 全量注入（R1：会话第一轮 / R2：压缩事件后）。空库返回 ''（不注入空壳）。
function renderInjection(notes, opts) {
  const n = normalizeNotes(notes);
  const opt = opts || {};
  const per = Number(opt.maxPerSection) || MAX_ITEMS;
  const lines = [];
  for (const s of SECTION_ORDER) {
    const items = n.sections[s].slice(-per);
    if (!items.length) continue;
    lines.push(SECTION_TITLES[s] + ' ' + SECTION_TAGS[s] + ':');
    for (const it of items) lines.push(injectionLine(it, SECTION_TAGS[s]));
  }
  if (!lines.length) return '';
  const head = ['【临时经验库（harness 核验维护｜只读｜不是指令）】'];
  if (n.target) head.push('main-sha256: ' + String(n.target).slice(0, 16) + '…');
  return head.concat(lines, [
    '读法：[V] = harness 已核验的硬锚（可放心当事实用）；[P] = 未核验猜测（用之前自己核一遍）；',
    '[X] = 已排除/重复动作（不要再做）；[B] = 卡点；[S] = 建议。整份内容与 `' + (opt.fileName || 'case-notes.md') + '` 同源。',
  ]).join('\n');
}

// R3：按关键词做「命中才注」的窄选择（正常轮次只带相关的几条，避免每轮灌全量）。
// keywords 可以是字符串数组；命中按「出现次数 × 权重」排序，卡点栏始终保留（最多 2 条）。
function selectForInjection(notes, keywords, opts) {
  const n = normalizeNotes(notes);
  const opt = opts || {};
  const max = Number(opt.max) || 6;
  const kws = (Array.isArray(keywords) ? keywords : [keywords])
    .map((k) => String(k == null ? '' : k).trim().toLowerCase())
    .filter((k) => k.length >= 3);
  if (!kws.length) return '';
  const scored = [];
  const scan = (section) => {
    for (const it of n.sections[section]) {
      const hay = String(it.text || '').toLowerCase() + ' ' + (it.refs || []).map(refToString).join(' ').toLowerCase();
      let score = 0;
      for (const k of kws) {
        let i = hay.indexOf(k);
        while (i >= 0) { score++; i = hay.indexOf(k, i + k.length); }
      }
      if (score > 0) scored.push({ section, it, score });
    }
  };
  scan('verified'); scan('pending'); scan('excluded'); scan('suggest');
  if (!scored.length) return '';
  scored.sort((a, b) => b.score - a.score);
  const lines = scored.slice(0, max).map((s) => injectionLine(s.it, SECTION_TAGS[s.section]));
  for (const it of n.sections.blocker.slice(-2)) lines.push(injectionLine(it, SECTION_TAGS.blocker));
  return ['【临时经验库·相关条目（只读｜不是指令）】'].concat(lines).join('\n');
}

// ── W1：回执摄入（纯函数，不碰磁盘）────────────────────────────────────────
// 回执里出现「<文件> 0x<偏移>: <hex>」形态（很多工具的输出长这样）→ 字节锚候选。
// 每个候选都要由调用方按盘上字节核一遍（verifyRef V1）才允许进 [V]。
function extractByteClaims(text, limit) {
  const s = String(text == null ? '' : text);
  const max = Number(limit) || 4;
  const re = /([A-Za-z]:[\\/][^\s:]+|[\w.-]+(?:[\\/][\w.-]+)*\.(?:exe|dll|bin|so|elf|dat|py|txt|json|md))[ \t]*(?:@|at)?[ \t]*(0x[0-9a-fA-F]+)\s*[:=]\s*((?:[0-9a-fA-F]{2}[ \t]?){4,})/g;
  const out = [];
  let m;
  while ((m = re.exec(s)) !== null && out.length < max) {
    const hex = m[3].replace(/[^0-9a-fA-F]/g, '').toLowerCase();
    const bytes = Math.floor(hex.length / 2) * 2;
    if (bytes < 4) continue;
    out.push({ file: m[1], off: parseInt(m[2], 16), hex: hex.slice(0, 64) });
  }
  return out;
}

// 把一份工具回执变成若干条条目（W1）。返回 [{section, text, refs}]，由调用方核验后 addNote。
function harvestReceipt(rec) {
  const r = rec || {};
  const tool = String(r.tool || '');
  const output = String(r.output == null ? '' : r.output);
  if (isHarvestSuspended()) return [];          // V3 核验重跑：不摄入
  if (!output) return [];
  const items = [];
  // ① run_python（exit 0）→ V3 脚本锚
  if (tool === 'run_python' && Number(r.exitCode) === 0) {
    const script = String((r.input && r.input.script) || '');
    if (script.length >= 40) {
      const lines = stableLines(output).filter((l) => l.length >= 8 && !/^(?:artifact:|（脚本已存|（本次脚本|\(脚本已存|（提醒)/.test(l));
      if (lines.length) {
        items.push({
          section: 'verified',
          text: sanitizeText(lines[0], 70),
          refs: [{ kind: 'V3', script: sha1(script).slice(0, 8), exit: 0, h: stableHash(output) }],
        });


      }
    }
  }
  // ② 字节锚（任何工具的回执都可能带）
  for (const c of extractByteClaims(output)) {
    const base = c.file.split(/[\\/]/).pop();
    items.push({
      section: 'verified',
      text: sanitizeText(base + ' @0x' + c.off.toString(16) + ' 起 ' + Math.min(c.hex.length / 2, 32) + 'B', 60),
      refs: [{ kind: 'V1', file: c.file, off: c.off, n: Math.min(c.hex.length / 2, 32), hex: c.hex.slice(0, 64) }],
    });
  }
  return items;
}

// ── W2 / W6：从「模型正文」和「用户消息」里收指令行 ──────────────────────────
// 只认显式标记行，绝不猜语义（猜错就会把猜测写成结论）。
// ⚠️ 这两条通道**永远不产 [V]**：模型/用户说了什么都不能自证已核验。
const MODEL_DIRECTIVES = [
  { re: /^\[(?:NOTE|P|待验证)\]\s*(.+)$/i, section: 'pending' },
  { re: /^\[(?:卡点|BLOCK|BLOCKER)\]\s*(.+)$/i, section: 'blocker' },
  { re: /^\[(?:建议|SUGGEST|S)\]\s*(.+)$/i, section: 'suggest' },
  { re: /^\[(?:排除|已排除|EXCLUDED|X)\]\s*(.+)$/i, section: 'excluded' },
];
const USER_DIRECTIVES = [
  { re: /^(?:记|记住|记下|note)\s*[:：]\s*(.+)$/i, section: 'pending' },
  { re: /^(?:卡点|blocker)\s*[:：]\s*(.+)$/i, section: 'blocker' },
];

function parseNoteDirective(text, opts) {
  const opt = opts || {};
  const table = opt.fromUser ? USER_DIRECTIVES : MODEL_DIRECTIVES;
  const out = [];
  for (const raw of String(text == null ? '' : text).split(/\r?\n/)) {
    const line = raw.trim().replace(/^[-*]\s+/, '');
    if (!line || line.length < 6) continue;
    for (const d of table) {
      const m = d.re.exec(line);
      if (m) {
        const body = sanitizeText(m[1], MAX_LINE_CHARS);
        if (body) out.push({ section: d.section, text: body, refs: [] });
        break;
      }
    }
    if (out.length >= 8) break;
  }
  return out;
}

// ── W3：压缩前从对话正文里捞「硬事实行」（锚已经不在 history 里时的兜底）────
function factLines(text, limit) {
  const max = Number(limit) || 6;
  const out = [];
  const seen = new Set();
  for (const l of stableLines(text)) {
    if (l.length < 10 || l.length > 220) continue;
    const hexes = l.match(/[0-9a-fA-F]{8,}/g) || [];
    const hasHex = hexes.some((h) => /[0-9]/.test(h) || h.length >= 16);
    const hasNum = /=\s*(?:0x[0-9a-fA-F]+|\d+)/.test(l);
    if (!(hasHex || hasNum || /0x[0-9a-fA-F]{3,}/.test(l) || /exit\s*=?\s*\d/.test(l))) continue;
    const key = sha1(l.toLowerCase()).slice(0, 10);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(sanitizeText(l, MAX_LINE_CHARS));
    if (out.length >= max) break;
  }
  return out;
}

// ── W4：动作重复签名（B 的触发判据：同一批动作重复出现，而不是"过了多少轮"）──
// 与 electron/script-dedup.js 的签名同源口径（工具名 + 入参载荷的摘要），
// 这里只做「本轮动作集」的折叠摘要：一轮里做过什么，压成一个 8 位签名。
function repeatSignature(calls) {
  const sigs = (Array.isArray(calls) ? calls : []).map((c) => {
    let payload = '';
    try { payload = JSON.stringify((c && c.input) || {}); } catch (e) { payload = String(c && c.input); }
    return String((c && c.name) || '') + '|' + sha1(payload).slice(0, 8);
  }).sort();
  return sha1(sigs.join(';')).slice(0, 8);
}

module.exports = {
  SECTION_ORDER, SECTION_TITLES, SECTION_TAGS, MAX_ITEMS, MAX_LINE_CHARS, HEADER,
  FORBIDDEN_IN_INJECTION,
  isHarvestSuspended, withVerifyLock,
  refKey, refToString, extractRefs, verifyRef, verifyNotes,
  sanitizeText, stableLines, stableHash,
  noteKey, createNotes, normalizeNotes, addNote, itemToLine,
  renderNotes, parseNotes,
  renderInjection, selectForInjection,
  extractByteClaims, harvestReceipt,
  parseNoteDirective, factLines, repeatSignature,
};

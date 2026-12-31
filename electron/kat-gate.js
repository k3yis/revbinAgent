'use strict';
// 自洽陷阱闸（KAT gate）：盯 run_python 里"自己写正/逆函数、再用 dec(enc(x))==x 自证"的密码脚本。
//
// 实测（RE1-app-debug）：模型手写 AES 的 enc/dec，用
//     if dec(enc(bytes(range(16)))) != bytes(range(16)): continue
// 当"正确性自检"，再扫几十组参数、按"可打印比例"排序，得出 24 个候选后卡死。
// 病根不是算力，是**自证**：enc 与 dec 共用同一张手抄表（某一行的 4 个下标被镜像成两两对换），
// 自检两边同源 → 一起错、自检照样通过。可逆性对一张抄错的表同样成立。
// 自检只能证明"你的表对你自己的表自洽"，证不了"表抄对了"。要证伪必须锚在外部：真实实现 / 已知输入输出对（KAT）。
//
// 两条判据（纯函数、无 Electron 依赖 → 测试可直跑）：
//   ① 自洽陷阱：脚本自己定义了正/逆变换 + 用交叉调用自检 + 没有任何外部锚
//      → 指出"这不叫验证"，并点名可用的外部锚；
//   ② 手抄表体检：脚本里手写的下标置换（平行元组赋值 / bytes((s[0],s[5],...)) / 顺序赋值链）
//      → 算出环结构（环长 + 整组阶）直接打印，让它对回反编译的赋值链；
//      并标记"同一 mod 4 同余类的 4 个下标被拆成两个 2-循环"这种典型镜像抄错。
//      判据 ② 只在脚本**没有外部锚**时给（有 oracle 的脚本自己会发现抄错，不必打扰）。
//
// 接线与 handroll-guard.js 完全一致：并进同一条 tool_result（不另造 tool_use_id）、
// 只对 run_python 成功分支、同一提示键一次求解只提醒一次（seen Set）。

// 正/逆变换的名字判据（只看名字，不看内容；宁窄不宽）
const ENC_NAME_RE = /^(?:enc(?:_?\w+)?|encode|encrypt|fwd|forward|e)$/i;
const DEC_NAME_RE = /^(?:dec(?:_?\w+)?|decode|decrypt|inv(?:_?\w+)?|inverse|un(?:_?\w+)?|ish|d|i)$/i;

// 密码学语汇的函数名：用来判"这脚本在实现密码原语"（否则不当成自证）
const CIPHER_NAME_RE = /^(?:enc|encode|encrypt|dec|decode|decrypt|enc_?\w*|dec_?\w*|inv(?:_?\w+)?|un_?\w*|sh|ish|sr|isr|shift_?\w*|inv_?shift_?\w*|sub|sub_?\w*|inv_?sub_?\w*|mix_?\w*|key_?expand\w*|key_?sched\w*|s_?box|ark|add_?round_?key|mc|imc|xt|mul|round_?\w*|perm\w*|rot\w*|build)$/i;

// 外部锚：脚本里出现这些才算"锚到了真实实现"（不是自证）
const ORACLE_RE = /emu_run\.py|\bemu_trace\b|\bida_dbg(?:_mem)?\b|\bida_apply_trace\b|\bx64dbg\b|\bfunc_probe\b|\bfrida_hook\b|\bctypes\b|\bCDLL\b|\bcdll\b|\bwindll\b/;

/** 脚本里定义/命名的函数（def + lambda 赋值），保序去重 */
function definedNames(src) {
  const out = [];
  const seen = new Set();
  const push = (n) => { if (!seen.has(n)) { seen.add(n); out.push(n); } };
  let m;
  const reDef = /\bdef\s+([A-Za-z_]\w*)\s*\(/g;
  while ((m = reDef.exec(src))) push(m[1]);
  const reLam = /\b([A-Za-z_]\w*)\s*=\s*lambda\b/g;
  while ((m = reLam.exec(src))) push(m[1]);
  return out;
}

/** 嵌套调用对 [outer, inner]：outer( ... inner( ... —— 用于识别 dec(enc(x)) 这种交叉自检 */
function nestedCalls(src) {
  const out = [];
  const re = /\b([A-Za-z_]\w*)\s*\(([^\n]{0,160}?)\b([A-Za-z_]\w*)\s*\(/g;
  let m;
  while ((m = re.exec(src))) out.push([m[1], m[3]]);
  return out;
}

/** 判据 ①：自洽陷阱 */
function detectSelfConsistency(script) {
  const s = String(script == null ? '' : script);
  const defs = definedNames(s);
  // "在实现密码原语"：有正/逆方向名，或者至少两个密码语汇名（避免 build/round 这种泛名单独触发）
  const hasCipher = defs.some(n => ENC_NAME_RE.test(n) || DEC_NAME_RE.test(n))
    || defs.filter(n => CIPHER_NAME_RE.test(n)).length >= 2;
  const cross = nestedCalls(s).some(([a, b]) =>
    (DEC_NAME_RE.test(a) && ENC_NAME_RE.test(b)) || (ENC_NAME_RE.test(a) && DEC_NAME_RE.test(b)));
  const wordy = /round_?trip|自检|自洽|self[_ ]?test/i.test(s);
  const hasSelfTest = cross || (wordy && /==/.test(s));
  const hasOracle = ORACLE_RE.test(s);
  return { hit: hasCipher && hasSelfTest && !hasOracle, hasCipher, hasSelfTest, hasOracle, defs };
}

// ── 判据 ②：手写置换表的环结构 ──────────────────────────────────────────

/** "o[1],o[5],o[9],o[13]" 或 "s[5],s[9],s[13],s[1]" → { name, idx[] }；不是纯下标列表 → null */
function parseIndexList(text) {
  const items = String(text == null ? '' : text).split(',').map(x => x.trim()).filter(Boolean);
  if (items.length < 2 || items.length > 64) return null;
  let name = null;
  const idx = [];
  for (const it of items) {
    const m = /^([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]$/.exec(it);
    if (!m) return null;
    if (name === null) name = m[1];
    else if (name !== m[1]) return null;
    idx.push(parseInt(m[2], 10));
  }
  return { name, idx };
}

/** 赋值号 '=' 的位置（跳过 == != <= >= += -= *= /= ** //） */
function findAssignEq(stmt) {
  for (let i = 0; i < stmt.length; i++) {
    if (stmt[i] !== '=') continue;
    const prev = i > 0 ? stmt[i - 1] : '';
    const next = stmt[i + 1] || '';
    if (next === '=') { i++; continue; }              // ==
    if ('!<>+-*/%&|^'.includes(prev)) continue;       // 复合运算符 / 比较
    return i;
  }
  return -1;
}

function addGroup(groups, pairs) {
  if (!pairs.length || pairs.length > 64) return;
  const sig = pairs.map(p => p[0] + '>' + p[1]).sort().join(',');
  if (groups.has(sig)) return;
  const map = new Map(pairs);
  groups.set(sig, { sig, pairs, cycles: cyclesOf(map) });
}

/** dest→src 映射的环结构（假设双射；不合法时退化成截断的链，依然可打印） */
function cyclesOf(map) {
  const keys = [...new Set([...map.keys(), ...map.values()])].sort((a, b) => a - b);
  const seen = new Set();
  const cycles = [];
  for (const k of keys) {
    if (seen.has(k)) continue;
    const cyc = [];
    let cur = k;
    let guard = 0;
    while (cur !== undefined && !seen.has(cur) && guard++ < 64) {
      seen.add(cur);
      cyc.push(cur);
      cur = map.get(cur);
    }
    if (cyc.length > 1) cycles.push(cyc);
  }
  return cycles;
}

/**
 * 从脚本里抽出所有手写下标置换（dest→src 方向）。
 * 三种写法：平行元组赋值、bytes((s[0], s[5], ...)) 全表、顺序赋值链（含别名 t=x[a]）。
 * @returns {Map<string,{sig:string,pairs:number[][],cycles:number[][]}>}
 */
function permGroups(script) {
  const src = String(script == null ? '' : script);
  const groups = new Map();
  const aliases = new Map();      // t → { name, idx }
  const seqs = new Map();         // destVar → Map(dest → src)

  for (const raw of src.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '');
    for (const piece of line.split(';')) {
      const stmt = piece.trim();
      if (!stmt) continue;

      // a) 别名：t = x[3]
      let m = /^([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]$/.exec(stmt);
      if (m) { aliases.set(m[1], { name: m[2], idx: parseInt(m[3], 10) }); continue; }

      // b) 顺序赋值：x[3] = x[15] 或 x[7] = t（t 是上面记过的别名）
      m = /^([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]\s*=\s*(?:([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]|([A-Za-z_]\w*))$/.exec(stmt);
      if (m) {
        const dstVar = m[1], dstIdx = parseInt(m[2], 10);
        let srcIdx = null;
        if (m[3] !== undefined && m[3] === dstVar) srcIdx = parseInt(m[4], 10);
        else if (m[5] !== undefined && aliases.has(m[5]) && aliases.get(m[5]).name === dstVar) srcIdx = aliases.get(m[5]).idx;
        if (srcIdx !== null) {
          if (!seqs.has(dstVar)) seqs.set(dstVar, new Map());
          seqs.get(dstVar).set(dstIdx, srcIdx);
        }
        continue;
      }

      // c) 平行元组赋值：o[1],o[5],o[9],o[13] = s[5],s[9],s[13],s[1]
      const eq = findAssignEq(stmt);
      if (eq > 0) {
        const L = parseIndexList(stmt.slice(0, eq));
        const R = parseIndexList(stmt.slice(eq + 1));
        if (L && R && L.idx.length === R.idx.length) {
          addGroup(groups, L.idx.map((d, i) => [d, R.idx[i]]));
          continue;
        }
      }
    }
  }

  // d) 顺序赋值链合并成一组（按 destVar）
  for (const map of seqs.values()) {
    if (map.size >= 2) addGroup(groups, [...map.entries()].map(([d, s]) => [d, s]));
  }

  // e) 全表形式：bytes((s[0], s[5], s[10], s[15], ...))（可跨行）
  const reTup = /\bbytes\s*\(\s*\(?([\s\S]{0,400}?)\)?\s*\)/g;
  let mt;
  while ((mt = reTup.exec(src))) {
    const flat = mt[1].replace(/\s+/g, ' ');
    const T = parseIndexList(flat.trim().replace(/^\(|\)$/g, ''));
    if (!T || T.idx.length < 4) continue;
    const n = T.idx.length;
    const sorted = [...T.idx].sort((a, b) => a - b);
    if (!sorted.every((v, i) => v === i)) continue;   // 必须是 0..n-1 的一个排列
    addGroup(groups, T.idx.map((s, d) => [d, s]));
  }

  return groups;
}

/**
 * "同一 mod 4 同余类的 4 个下标被拆成两个 2-循环" —— 镜像抄错的典型形状。
 * 例外：两个 2-循环都是"跨度 8（两半对换）"= 移位 2，是合法形状，不报。
 */
function mirrorSuspects(groups) {
  const pairs = [];                                   // 所有 2-循环（跨组收集）
  for (const g of groups.values()) {
    for (const c of g.cycles) {
      if (c.length !== 2) continue;
      const s = [...c].sort((x, y) => x - y);
      pairs.push({ a: s[0], b: s[1], span: s[1] - s[0] });
    }
  }
  const out = [];
  for (let i = 0; i < pairs.length; i++) {
    for (let j = i + 1; j < pairs.length; j++) {
      const p = pairs[i], q = pairs[j];
      if (p.a === q.a || p.a === q.b || p.b === q.a || p.b === q.b) continue;
      const u = [p.a, p.b, q.a, q.b].sort((x, y) => x - y);
      const r = u[0] % 4;
      if (!u.every(x => x % 4 === r)) continue;
      if (!(u[1] === u[0] + 4 && u[2] === u[0] + 8 && u[3] === u[0] + 12)) continue;
      if (p.span === 8 && q.span === 8) continue;       // 移位 2（两半对换）：合法形状
      out.push({ a: [p.a, p.b], b: [q.a, q.b], lane: u });
    }
  }
  return out;
}

const gcd = (a, b) => (b ? gcd(b, a % b) : a);
const lcm = (a, b) => (a / gcd(a, b)) * b;
/** 整组阶 = lcm(各环长)（顺序赋值链的"轮数"就是这个） */
function groupOrder(g) {
  return g.cycles.reduce((acc, c) => lcm(acc, c.length), 1);
}

// ── 提示文案 ──────────────────────────────────────────────────────────────

const SELF_CONSISTENT_TEXT = '[KAT 提示] 你在脚本里自己写了正/逆变换，又用 dec(enc(x)) == x 这类**自证**当验证 —— '
  + '自证只能证明「你的表对你自己的表自洽」：两边共用同一套手抄表/常量时，抄错会一起错、自检照样通过'
  + '（一张抄错的表照样可逆）。要证伪必须锚在外部：\n'
  + '  · 用 ctypes 直接 CDLL 载入真库，或跑 tools/mobile/emu_run.py 取真值；\n'
  + '  · 回到工具拿一组 输入→输出：emu_trace / ida_dbg / x64dbg / func_probe；\n'
  + '  · 拿到 1 组真实 KAT 后，把判据从「dec(enc(x)) == x」换成「与真实 KAT 相等」，再跑枚举。\n'
  + '在拿到外部锚之前，枚举只是在放大同一个错误。';

function mirrorText(sus) {
  return '⚠ 疑似镜像抄错：' + sus.map(s => '{' + s.a.join(',') + '} 与 {' + s.b.join(',') + '} 同属一行（mod 4 同余类 '
      + (s.lane[0] % 4) + '），4 个下标 ' + s.lane.join('/') + ' 被拆成两个 2-循环').join('；')
    + ' —— 若这四个下标本来构成一个 4-循环，那这两个 2-循环就是镜像抄错的结果（阶从 4 掉到 2）；'
    + '若原算法就是"两半各自对换"（移位 2），则它们是对的 —— 回反编译确认一下即可，别猜。';
}

function permText(groups, sus) {
  const lines = groups.map(g => '- ' + g.pairs.map(p => p[0] + '→' + p[1]).join(' ')
    + '  |  环 ' + g.cycles.map(c => '(' + c.join(' ') + ')').join(' ')
    + '  |  阶 ' + groupOrder(g));
  let out = '[手抄表体检] 脚本里手写的下标置换（dest→src）环结构：\n' + lines.join('\n') + '\n'
    + '反编译里若是一串顺序赋值（t=x[a]; x[a]=x[b]; …; x[d]=t），它就是一个环：环长 = 赋值链条数，'
    + '整组阶 = lcm(各环长)。手抄成平行元组时最容易把环镜像成两两对换 —— 阶会从 4 掉到 2，'
    + '而 dec(enc()) 自检两边同源、照样通过。请把上面的环结构逐组对回反编译的赋值链；对不上就是抄错，别在错表上继续枚举。';
  if (sus && sus.length) out += '\n' + mirrorText(sus);
  return out;
}

/**
 * 给模型看的提示（无命中 / 已提示过 → ''）。
 * 判据 ①（自洽陷阱）与判据 ②（手抄表体检）都在"脚本里没有外部锚"时才给。
 * @param {string} script run_python 的脚本正文
 * @param {{seen?:Set<string>}} [opts] seen：本题内已提示过的键（一次求解去重，不刷屏）
 */
function katGateHint(script, opts) {
  const s = String(script == null ? '' : script);
  if (s.length < 80) return '';
  const seen = (opts && opts.seen && typeof opts.seen.has === 'function') ? opts.seen : null;
  const parts = [];
  const sc = detectSelfConsistency(s);

  if (sc.hit && (!seen || !seen.has('self-consistent'))) {
    if (seen) seen.add('self-consistent');
    parts.push(SELF_CONSISTENT_TEXT);
  }

  if (!sc.hasOracle) {
    const groups = permGroups(s);
    const all = [...groups.values()];
    if (all.length) {
      const fresh = all.filter(g => !seen || !seen.has('perm:' + g.sig));
      const sus = mirrorSuspects(groups);
      const susFresh = () => (!seen || !seen.has('perm-mirror'));
      if (fresh.length) {
        all.forEach(g => { if (seen) seen.add('perm:' + g.sig); });
        const showSus = susFresh() ? sus : [];
        parts.push(permText(all, showSus));
        if (showSus.length && seen) seen.add('perm-mirror');
      } else if (sus.length && susFresh()) {
        parts.push(mirrorText(sus));
        if (seen) seen.add('perm-mirror');
      }
    }
  }
  return parts.join('\n\n');
}

module.exports = {
  katGateHint, detectSelfConsistency, permGroups, mirrorSuspects, groupOrder,
  ORACLE_RE, SELF_CONSISTENT_TEXT,
};

'use strict';
// 全灭归因闸（miss attribution）：连续「扫参枚举 → 0 命中」时，把方向从"扩搜索"扭回"查共享依赖"。
//
// 实测（RE1-app-debug）：模型连跑好几轮「枚举 S 盒序 / MC 位置 / 加不加 ARK / 用不用末轮 MC」，
// 每轮打印 `candidates: 24` 然后按"可打印比例 >= 20"过滤，命中数恒为 0，下一轮继续加维度。
// 命中数已经是 0 时，问题几乎不可能在"搜索空间不够大"——而是**所有候选共用的那一两处**抄错了
// （那张手抄的置换表，或者字节序/IV/密文起点）。枚举只会把同一个错误放大 N 份。
//
// 本模块两条纯函数判据（无 Electron 依赖，测试可直跑）：
//   · detectSweep(script)：脚本是不是在"扫参枚举"（≥2 层对字面量元组的 for，或 itertools.product）；
//   · missHint(state)：同一求解里"扫参枚举 + 输出无命中"连续 ≥2 次 → 给一次"共享依赖扰动"清单。
// 有命中（flag / HIT / 命中数>0）→ 计数清零。
//
// 接线与 handroll-guard.js / kat-gate.js 一致：并进同一条 tool_result、只对 run_python 成功分支、
// 一次求解只提醒一次。

const DEFAULT_SWEEP_THRESHOLD = 2;

// 命中特征：真 flag、[HIT]/FOUND 标记、命中数 > 0
const FLAG_RE = /[A-Za-z0-9_]{2,16}\{[^}\n]{4,}\}/;
const HIT_MARK_RE = /\b(?:HIT|FOUND)\b|\[(?:命中|成功)\]|命中数?\s*[:：=]\s*[1-9]|命中\s*[1-9]\d*/;

/** 输出里有没有"命中"迹象 */
function hasHit(output) {
  const s = String(output == null ? '' : output);
  return FLAG_RE.test(s) || HIT_MARK_RE.test(s);
}

/** 扫参枚举的强特征：对字面量元组/列表的 for 循环层数 */
function literalLoopCount(src) {
  let n = 0;
  for (const line of String(src == null ? '' : src).split(/\r?\n/)) {
    const m = /\bfor\s+[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*\s+in\s*\(([^()]{2,200})\)\s*:/.exec(line);
    if (m && m[1].includes(',')) n++;
  }
  return n;
}

/** 脚本是不是在扫参枚举 */
function detectSweep(script) {
  const s = String(script == null ? '' : script);
  if (/itertools\s*\.\s*product|from\s+itertools\s+import\s+[^\n]*product/.test(s)) return true;
  return literalLoopCount(s) >= 2;
}

/** 输出里报的候选数（`candidates: 24` / `候选 24`）；没有 → null */
function candidateCount(output) {
  const m = /(?:candidates?|候选(?:数)?)\D{0,4}?(\d+)/i.exec(String(output == null ? '' : output));
  return m ? parseInt(m[1], 10) : null;
}

function createMissState() {
  return { sweeps: 0, lastCandidates: null, hinted: false, cleared: 0 };
}

/**
 * 用一次 run_python 的（脚本, 输出）更新状态（就地改）。
 * 空输出（脚本还没跑完 / 报错）不动计数。
 */
function updateMissState(state, script, output) {
  const st = (state && typeof state === 'object') ? state : createMissState();
  const out = String(output == null ? '' : output);
  if (hasHit(out)) { st.sweeps = 0; st.cleared++; st.lastCandidates = null; return st; }
  if (detectSweep(script)) {
    st.sweeps += 1;
    const c = candidateCount(out);
    if (c !== null) st.lastCandidates = c;
  }
  return st;
}

// 共享依赖扰动清单：所有候选都用得到的那几处，"每次只动一处、动完立刻重跑同一枚举"。
const SHARED_DEPS = [
  { id: 'table', label: '查表 / 置换（S 盒、移位行、位序）',
    how: '先体检：双射性、环结构、整组阶；能现算就别手抄，能从二进制里读出来就别凭记忆写' },
  { id: 'endian', label: '字节序 / 布局',
    how: 'hex 的大小端、块内行主序还是列主序、按 4 字节一组还是 1 字节一组——反一处就全错' },
  { id: 'iv', label: 'IV / nonce / counter',
    how: '从哪来（文件头？固定 0？密钥派生？）、按什么端序写、每块怎么递增' },
  { id: 'slice', label: '密文切片起点',
    how: '有没有跳过文件头（版本/长度/IV/校验）、每块对齐与填充、总长是否被截断' },
  { id: 'key', label: '密钥来源',
    how: 'raw 还是 hex 解码后、要不要哈希 / 补零 / 截断到算法要求的字节数' },
];

/** 无命中提示（不够阈值 / 已提示 → ''）。状态会被就地标记 hinted。 */
function missHint(state) {
  const st = state;
  if (!st || typeof st !== 'object') return '';
  if (st.hinted) return '';
  if ((st.sweeps || 0) < DEFAULT_SWEEP_THRESHOLD) return '';
  st.hinted = true;
  const cand = (st.lastCandidates === null || st.lastCandidates === undefined)
    ? '' : '（上一轮候选 ' + st.lastCandidates + ' 个，全部不过判据）';
  const lines = SHARED_DEPS.map((d, i) => (i + 1) + '. 【' + d.label + '】' + d.how);
  return '[全灭归因] 你已经连续 ' + st.sweeps + ' 次「扫参枚举 → 0 命中」' + cand + '。\n'
    + '命中数恒为 0 时，问题不在搜索空间不够，而在于**所有候选共用的那一两处**抄错了 —— '
    + '再加枚举维度只会把同一个错误放大 N 份。\n'
    + '请先停下来逐项证伪（每次只动一处，动完立刻重跑同一枚举，看命中数有没有离开 0）：\n'
    + lines.join('\n') + '\n'
    + '顺带检查判据本身：若某一步"全部候选都过"或"全部候选都不过"，说明阈值/过滤条件没有区分度'
    + '（例如"可打印比例"对随机输出也会有几个勉强达标的），这时先修判据，而不是继续枚举。';
}

module.exports = {
  DEFAULT_SWEEP_THRESHOLD, SHARED_DEPS,
  hasHit, detectSweep, candidateCount,
  createMissState, updateMissState, missHint,
};

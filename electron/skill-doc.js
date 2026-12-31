// 技能文档（SKILL.md）的分段读取。
//
// 为什么需要它：read_skill 曾经硬编码 `content.length > 8000 ? slice(0,8000) : content`。
// 17 个技能里有 8 个超过 8000 字符（最长 17281），被砍掉的恰好是文末的
// 「输出契约 / VERIFY / 负对照」——技能写得越完整，模型越读不到最关键的部分。
// 而技能无法通过别的路径补读：技能索引里只有 name+description，没有路径，
// 模型不知道可以 read_file 去读 skills/<dir>/SKILL.md。
//
// 设计要点：
//   · 上限 23000，比 persistToolResult 的默认阈值 24000 低，留出余量给包裹标记
//     （formatSkillDoc 的区间/续读标记约 150 字符，实测单条返回 < 24000）。
//     否则单条 tool_result 超过 24000 会被 persistToolResult 落盘 + 头尾预览，
//     正文中段被抽掉，模型反而更读不全。
//   · 真实最长技能 ctf-reverse-binary 已长到 21587 字符：上限 22000 只剩 413 字符余量
//     （test_x64dbg_wiring 要求 ≥500），再增补一段就会掉进两段续读。抬到 23000，
//     单次 read_skill 仍能读完（23000+标记 < 24000），同时把余量还给正文增补。
//   · 一次能读完 → 原样返回，不加任何包裹（与旧行为一致，不破坏既有提示词/回归）。
//   · 读不完 → 正文 + 续读标记（已返回的字符区间 / 全文总长 / 下一次的 offset），
//     模型照着标记再调一次即可，不依赖 read_file（它没有 offset/limit 分页）。
'use strict';

const SKILL_DOC_MAX_CHARS = 23000;

function clampInt(v, lo, hi, dft) {
  const n = Number(v);
  if (!Number.isFinite(n)) return dft;
  return Math.min(hi, Math.max(lo, Math.floor(n)));
}

// 纯切片：返回 { text, offset, end, total, hasMore }
function sliceSkillDoc(content, opts) {
  const s = String(content == null ? '' : content);
  const total = s.length;
  const o = opts || {};
  const offset = clampInt(o.offset, 0, total, 0);
  // limit 缺失 / 非数字 / ≤0 一律回落默认（而不是夹成 1 —— 那会退化成一次只给 1 个字符）
  const rawLimit = Number(o.limit);
  const limit = (Number.isFinite(rawLimit) && rawLimit >= 1)
    ? Math.min(SKILL_DOC_MAX_CHARS, Math.floor(rawLimit))
    : SKILL_DOC_MAX_CHARS;
  const end = Math.min(total, offset + limit);
  return { text: s.slice(offset, end), offset, end, total, hasMore: end < total };
}

// 生成给模型看的文本（read_skill 的返回值）
function formatSkillDoc(name, content, opts) {
  const s = String(content == null ? '' : content);
  const total = s.length;
  const o = opts || {};
  const title = String(name || '?');
  const rawOffset = Number(o.offset);
  if (total > 0 && Number.isFinite(rawOffset) && rawOffset >= total) {
    return `[技能 ${title} 已到末尾：共 ${total} 字符，offset=${Math.floor(rawOffset)} 超出范围（有效范围 0–${total - 1}）。]`;
  }
  const r = sliceSkillDoc(s, o);
  // 一次读完：原样返回（与旧行为一致）
  if (r.offset === 0 && !r.hasMore) return s;

  const parts = [];
  if (r.offset > 0) {
    parts.push(`[技能 ${title} 续读：第 ${r.offset + 1}–${r.end} 字符 / 共 ${r.total} 字符]`);
  }
  parts.push(r.text);
  if (r.hasMore) {
    parts.push(`...[技能 ${title} 未读完：本次返回第 ${r.offset + 1}–${r.end} 字符 / 共 ${r.total} 字符，`
      + `还剩 ${r.total - r.end} 字符。继续读请再调 read_skill(name="${title}", offset=${r.end})]`);
  } else {
    parts.push(`...[技能 ${title} 已读完：第 ${r.offset + 1}–${r.end} 字符 / 共 ${r.total} 字符]`);
  }
  return parts.join('\n');
}

module.exports = { SKILL_DOC_MAX_CHARS, sliceSkillDoc, formatSkillDoc };

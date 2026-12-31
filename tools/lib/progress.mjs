// 进度摘要 + 只追加时间线。progress.md 由结构化数据渲染，避免多份状态漂移。
import fs from 'node:fs';
import path from 'node:path';
import {
  SCHEMA_VERSION, nowIso, readJson, writeJsonAtomic, writeTextAtomic,
  appendJsonl, readJsonl, readText, splitFrontmatter, serializeFrontmatter, relPosix, shortTime,
} from './io.mjs';

export function progressFile(caseDir) { return path.join(caseDir, 'progress.json'); }
export function progressMdFile(caseDir) { return path.join(caseDir, 'progress.md'); }
export function timelineFile(caseDir) { return path.join(caseDir, 'timeline.jsonl'); }
export function sessionsFile(caseDir) { return path.join(caseDir, 'sessions.json'); }
export function findingsFile(caseDir) { return path.join(caseDir, 'findings.json'); }

export function defaultProgress(caseId) {
  return {
    schemaVersion: SCHEMA_VERSION,
    caseId,
    updatedAt: nowIso(),
    summary: '',
    currentFocus: '',
    completed: [],
    resources: [],
    openQuestions: [],
    lastInterruption: null,
    lastSessionId: null,
    updatedBy: null,
  };
}

export function loadProgress(caseDir, caseId) {
  return readJson(progressFile(caseDir), defaultProgress(caseId));
}

export function saveProgress(caseDir, progress) {
  progress.schemaVersion = SCHEMA_VERSION;
  progress.updatedAt = nowIso();
  writeJsonAtomic(progressFile(caseDir), progress);
}

export function appendTimelineEvent(caseDir, caseId, { type, summary, actor = 'ai', sessionId = null, refs = [], scope = null }) {
  const evt = {
    ts: nowIso(),
    type: String(type || 'note'),
    actor,
    sessionId: sessionId || process.env.DSH_SESSION_ID || null,
    summary: String(summary ?? ''),
    refs,
    ...(scope ? { scope } : {}),
  };
  appendJsonl(timelineFile(caseDir), evt);
  return evt;
}

export function listTimeline(caseDir) { return readJsonl(timelineFile(caseDir)); }

export function loadFindings(caseDir, caseId) {
  return readJson(findingsFile(caseDir), { schemaVersion: SCHEMA_VERSION, caseId, updatedAt: null, records: [] });
}

export function loadSessions(caseDir, caseId) {
  return readJson(sessionsFile(caseDir), { schemaVersion: SCHEMA_VERSION, caseId, updatedAt: null, primary: null, sessions: [] });
}

/** 分支记录在合并前不进入主视图（进度、冲突检测、题解）。 */
export function isMainScoped(rec) {
  return !rec.branch || rec.merged === true;
}

export function conflictGroups(records) {
  const map = new Map();
  for (const r of records) {
    if (!isMainScoped(r)) continue;
    if (r.type !== 'Fact' && r.type !== 'Conclusion' && r.type !== 'Hypothesis') continue;
    if (r.status === 'rejected' || r.status === 'superseded') continue;
    if (!r.key) continue;
    const k = String(r.key);
    if (!map.has(k)) map.set(k, []);
    map.get(k).push(r);
  }
  const groups = [];
  for (const [key, list] of map) {
    const distinct = new Set(list.map((r) => normalizeStatement(r.statement)));
    if (distinct.size > 1) groups.push({ key, records: list });
  }
  // 显式 conflictsWith 未带 key 的情况（同一 key 组内已展示的不再重复）
  const byId = new Map(records.map((r) => [r.id, r]));
  const keyPairs = new Set();
  for (const g of groups) for (const r of g.records) keyPairs.add(r.id);
  const explicit = [];
  const seen = new Set();
  for (const r of records) {
    if (!isMainScoped(r) || !Array.isArray(r.conflictsWith)) continue;
    for (const cid of r.conflictsWith) {
      const other = byId.get(cid);
      if (!other || !isMainScoped(other)) continue;
      if (keyPairs.has(r.id) && keyPairs.has(other.id) && String(r.key) === String(other.key)) continue;
      const k = [r.id, other.id].sort().join('|');
      if (seen.has(k)) continue;
      seen.add(k);
      explicit.push([r, other]);
    }
  }
  return { keyGroups: groups, explicit };
}

export function normalizeStatement(s) {
  return String(s ?? '').toLowerCase().replace(/\s+/g, ' ').trim();
}

function sectionList(items, empty = '（暂无）') {
  if (!items || !items.length) return `- ${empty}`;
  return items.map((x) => `- ${x}`).join('\n');
}

export function branchSessionIds(sessions) {
  return new Set((sessions?.sessions || []).filter((s) => s.role === 'branch').map((s) => s.sessionId));
}

// 主会话可见的时间线：分支会话里产生的记录类事件在合并前不进入主摘要/题解。
// 合并(finding.merged)、分支关联(branch.linked)、题目级事件始终可见。
const BRANCH_RECORD_EVENT = /^(finding\.(added|updated|rejected|confirmed)|evidence\.added|note\.added|correction\.recorded|progress\.updated)$/;
export function mainScopeTimeline(events, sessions) {
  const branches = branchSessionIds(sessions);
  return (events || []).filter((e) => {
    if (!e) return false;
    if (e.scope === 'branch') return false;
    if (e.sessionId && branches.has(e.sessionId) && BRANCH_RECORD_EVENT.test(String(e.type || ''))) return false;
    return true;
  });
}

export function renderProgressMarkdown(root, caseDir, caseData, attemptMeta = null) {
  const progress = loadProgress(caseDir, caseData.id);
  const findings = loadFindings(caseDir, caseData.id);
  const sessions = loadSessions(caseDir, caseData.id);
  const allTimeline = listTimeline(caseDir);
  const timeline = mainScopeTimeline(allTimeline, sessions);
  const recs = findings.records || [];
  const main = recs.filter(isMainScoped);

  const needsReview = main.filter((r) => r.needsReview === true && r.status !== 'rejected');
  const confirmed = main.filter((r) => (r.type === 'Fact' || r.type === 'Conclusion' || r.type === 'Hypothesis') && r.status === 'confirmed' && !r.needsReview);
  const open = main.filter((r) => r.type === 'Hypothesis' && r.status !== 'confirmed' && r.status !== 'rejected' && !r.needsReview);
  const rejected = main.filter((r) => r.status === 'rejected' || r.type === 'UserCorrection' || r.type === 'Rejected');
  const conflicts = conflictGroups(recs);

  const factLine = (r) => {
    const ev = (r.evidenceIds || []).length ? `（证据：${r.evidenceIds.join('、')}）` : '';
    return `**${r.id}** [${r.type}] ${r.statement}${ev}`;
  };
  const rejectedLine = (r) => {
    const extra = [];
    if (r.supersedes) extra.push(`否定 ${r.supersedes}`);
    if (r.reason) extra.push(`原因：${r.reason}`);
    return `**${r.id}** [${r.type}] ${r.statement}${extra.length ? `（${extra.join('；')}）` : ''}`;
  };

  const conflictsText = [];
  for (const g of conflicts.keyGroups) {
    conflictsText.push(`冲突 [${g.key}]：` + g.records.map((r) => `${r.id}「${r.statement}」`).join(' vs '));
  }
  for (const [a, b] of conflicts.explicit) conflictsText.push(`冲突：${a.id} ↔ ${b.id}`);

  const resources = [];
  for (const a of caseData.attachments || []) resources.push(`附件 ${a.id}：${a.file}（${a.name}）`);
  for (const r of main.filter((x) => x.type === 'Evidence')) {
    resources.push(`证据 ${r.id}：${r.sources?.[0]?.file || r.file || '（未关联文件）'}`);
  }
  const mainNotes = (attemptMeta?.notes || caseData.notes || []).filter((n) => !n.branch || n.merged);
  if (mainNotes.length) resources.push(`笔记：notes/（${mainNotes.length} 篇，主范围）`);
  resources.push('进度：progress.md；题解：writeup.md');
  for (const extra of progress.resources || []) resources.push(extra);

  const sessionLines = (sessions.sessions || []).slice().sort((a, b) => String(b.lastActiveAt || b.createdAt).localeCompare(String(a.lastActiveAt || a.createdAt)))
    .map((s) => `${s.sessionId}${s.role === 'branch' ? `（分支：${s.label || s.topic || '未命名'}${s.parentSessionId ? `，父会话 ${s.parentSessionId}` : ''}）` : s.role === 'main' ? '（主会话）' : '（会话）'}`);

  const interruption = progress.lastInterruption
    ? `${shortTime(progress.lastInterruption.at)} · ${progress.lastInterruption.reason || '未记录原因'}${progress.lastInterruption.sessionId ? `（会话 ${progress.lastInterruption.sessionId}）` : ''}`
    : (progress.lastInterruption || '');

  const meta = {
    title: caseData.title,
    competition: caseData.competition,
    case_id: caseData.id,
    attempt_id: attemptMeta ? attemptMeta.id : null,
    status: caseData.status,
    attempt_status: attemptMeta ? attemptMeta.status : null,
    updatedAt: progress.updatedAt,
    generated: true,
    generator: 're progress render',
    do_not_edit: true,
    sources: ['progress.json', 'findings.json', 'timeline.jsonl', 'sessions.json'],
  };

  const attemptLine = attemptMeta
    ? `\n- 尝试：${attemptMeta.id}「${attemptMeta.label || ''}」（mode=${attemptMeta.mode || 'main'}，isolation=${attemptMeta.isolation || 'normal'}）　尝试状态：${attemptMeta.status}`
    : '';
  const body = `# 进度摘要 · ${caseData.title}${attemptMeta ? ` · ${attemptMeta.id}` : ''}

- 题目：${caseData.title}
- 比赛：${caseData.competition}
- 题目 ID：${caseData.id}
- 题目状态：${caseData.status}${attemptLine}
- 当前焦点：${progress.currentFocus || '（未设置）'}
- 最后更新：${shortTime(progress.updatedAt)}
- 最近一次中断：${interruption || '（无记录）'}
- 关联会话：${sessionLines.length ? sessionLines.join('；') : '（尚未关联）'}

## 题目基本信息
${(progress.summary || '（暂无摘要）')}

${caseData.tags?.length ? `标签：${caseData.tags.join('、')}\n` : ''}创建：${shortTime(caseData.createdAt)}　最近事件：${timeline.length ? shortTime(timeline[timeline.length - 1].ts) : '（无）'}

## 已经完成的事项
${sectionList(progress.completed)}

## 已确认的事实
${sectionList(confirmed.map(factLine))}

## 待复核（上游依据已变化）
${sectionList(needsReview.map((r) => `**${r.id}** [${r.type}] ${r.statement}${(r.needsReviewReasons || []).length ? `（原因：${r.needsReviewReasons.join('；')}）` : ''}`), '（暂无）')}

## 尚未确认的判断
${sectionList(open.map(factLine))}

## 已经否定的内容
${sectionList(rejected.map(rejectedLine))}

## 尚未解决的冲突
${sectionList(conflictsText, '（暂无）')}

## 相关资料位置
${sectionList(resources)}

## 当前遗留问题
${sectionList(progress.openQuestions)}

## 最近事件（最多 8 条）
${sectionList(timeline.slice(-8).map((e) => `${shortTime(e.ts)} [${e.type}] ${e.summary}${e.sessionId ? `（${e.sessionId}）` : ''}`), '（暂无）')}
`;

  return serializeFrontmatter(meta, body);
}

/** 简洁进度摘要（给 chat 默认展示；详细内容用 progressPlain / progress.md）。 */
export function progressBrief(root, caseDir, caseData, attemptMeta = null) {
  const progress = loadProgress(caseDir, caseData.id);
  const findings = loadFindings(caseDir, caseData.id);
  const sessions = loadSessions(caseDir, caseData.id);
  const timeline = mainScopeTimeline(listTimeline(caseDir), sessions);
  const recs = findings.records || [];
  const main = recs.filter(isMainScoped);
  const confirmed = main.filter((r) => (r.type === 'Fact' || r.type === 'Conclusion' || r.type === 'Hypothesis') && r.status === 'confirmed' && !r.needsReview).length;
  const openHyp = main.filter((r) => r.type === 'Hypothesis' && r.status !== 'confirmed' && r.status !== 'rejected' && !r.needsReview).length;
  const rejected = main.filter((r) => r.status === 'rejected').length;
  const needsReview = main.filter((r) => r.needsReview === true && r.status !== 'rejected').length;
  const conflicts = conflictGroups(recs);
  const conflictCount = conflicts.keyGroups.length + conflicts.explicit.length;
  const interruption = progress.lastInterruption
    ? `${shortTime(progress.lastInterruption.at)} · ${progress.lastInterruption.reason || '未记录原因'}`
    : '（无记录）';
  const q = (progress.openQuestions || []).slice(0, 3);
  const last = timeline.length ? timeline[timeline.length - 1] : null;
  const lines = [
    `【题目】${caseData.title}　比赛：${caseData.competition}　ID：${caseData.id}　题目状态：${caseData.status}`,
    `【尝试】${attemptMeta ? `${attemptMeta.id}「${attemptMeta.label || ''}」 mode=${attemptMeta.mode || 'main'} isolation=${attemptMeta.isolation || 'normal'} 状态=${attemptMeta.status}` : '（未指定）'}`,
    `摘要：${progress.summary || '（暂无摘要）'}`,
    `焦点：${progress.currentFocus || '（未设置）'}`,
    `计数：已确认 ${confirmed} · 待确认 ${openHyp} · 待复核 ${needsReview} · 已否定 ${rejected} · 冲突 ${conflictCount}`,
    `最近中断：${interruption}`,
    `遗留问题：${q.length ? q.map((x) => String(x).slice(0, 80)).join('；') : '（无）'}`,
    `最近活动：${last ? `${shortTime(last.ts)} ${last.type} ${String(last.summary).slice(0, 80)}` : '（无）'}`,
    `资料：附件 ${(caseData.attachments || []).length}（共享） · 证据 ${main.filter((r) => r.type === 'Evidence').length}（主范围） · 笔记 ${(attemptMeta?.notes || caseData.notes || []).filter((n) => !n.branch || n.merged).length}（主范围） · 会话 ${(sessions.sessions || []).length}`,
  ];
  return lines.join('\n');
}

export function refreshProgress(root, caseDir, caseData, attemptMeta = null) {
  const md = renderProgressMarkdown(root, caseDir, caseData, attemptMeta);
  writeTextAtomic(progressMdFile(caseDir), md);
  return md;
}

/** 不含 frontmatter 的进度文本，供控制台/模型读取。 */
export function progressPlain(root, caseDir, caseData, attemptMeta = null) {
  const md = renderProgressMarkdown(root, caseDir, caseData, attemptMeta);
  const { body } = splitFrontmatter(md);
  return body.trim();
}

export function progressDisplayPath(root, caseDir) {
  return relPosix(root, progressMdFile(caseDir));
}

export function readProgressMd(caseDir) {
  const file = progressMdFile(caseDir);
  if (!fs.existsSync(file)) return '';
  return readText(file);
}

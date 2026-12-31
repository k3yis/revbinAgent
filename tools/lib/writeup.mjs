// 按需题解：按尝试隔离；草稿只读当前尝试主范围数据；默认导出为自包含且已隔离的档案。
import fs from 'node:fs';
import path from 'node:path';
import {
  nowIso, ensureDir, safeName, readText, writeTextAtomic, writeJsonAtomic, splitFrontmatter, formatBytes, shortTime, isInside, relPosix,
} from './io.mjs';
import { withLock } from './lock.mjs';
import { resolveCase } from './cases.mjs';
import {
  ensureAttemptsLayoutLocked, resolveAttemptContext, listAttempts, findAttempt, touchAttempt,
} from './attempts.mjs';
import {
  loadProgress, loadFindings, loadSessions, isMainScoped, listTimeline, mainScopeTimeline,
  refreshProgress, appendTimelineEvent,
} from './progress.mjs';
import { scanDocs } from './knowledge.mjs';
import { loadConfig } from './config.mjs';

export const STYLES = {
  short: '简短个人记录', detailed: '详细学习笔记', contest: '比赛题解',
  review: '过程复盘', knowledge: '知识点总结', handoff: '未完成事项交接',
};

function link(file, label) { return `[${label || file}](${file})`; }
function section(items, empty = '- （暂无）') { return items.length ? items.join('\n') : empty; }
function mermaidEscape(text) {
  return String(text || '').replace(/\r?\n/g, ' ').replace(/:/g, '：').replace(/;/g, '，').replace(/#/g, '').slice(0, 140);
}

export function buildContext(root, attemptDir, caseData, attemptMeta = null) {
  const progress = loadProgress(attemptDir, caseData.id);
  const findings = loadFindings(attemptDir, caseData.id);
  const sessions = loadSessions(attemptDir, caseData.id);
  const timeline = mainScopeTimeline(listTimeline(attemptDir), sessions);
  const recs = findings.records || [];
  const main = recs.filter(isMainScoped);

  const needsReview = main.filter((r) => r.needsReview === true && r.status !== 'rejected');
  const confirmed = main.filter((r) => (r.type === 'Fact' || r.type === 'Conclusion' || r.type === 'Hypothesis') && r.status === 'confirmed' && !r.needsReview);
  const evidence = main.filter((r) => r.type === 'Evidence');
  const rejected = main.filter((r) => r.status === 'rejected' || r.type === 'UserCorrection' || r.type === 'Rejected');
  const openHyp = main.filter((r) => r.type === 'Hypothesis' && r.status !== 'confirmed' && r.status !== 'rejected' && !r.needsReview);

  const facts = confirmed.map((r) => {
    const ev = (r.evidenceIds || []).join('、');
    return `- **${r.id}** [${r.type}] ${r.statement}${ev ? `（证据：${ev}）` : ''}`;
  });
  const evidenceLines = evidence.map((r) => {
    const src = r.sources?.[0];
    const where = src?.file ? `${link(src.file, src.file)}${src.location ? `（${src.location}）` : ''}${r.independent === false ? '（AI 摘要，非独立证据）' : ''}` : '（无来源文件）';
    return `- **${r.id}** ${r.statement} — ${where}`;
  });
  const attachments = (caseData.attachments || []).map((a) => `- **${a.id}** ${link(a.file, a.name)}（${formatBytes(a.size)}，sha256 ${a.sha256.slice(0, 12)}…）`);
  const rejectedLines = rejected.map((r) => `- **${r.id}** [${r.type}] ${r.statement}${r.supersedes ? `（针对 ${r.supersedes}）` : ''}${r.reason ? `：${r.reason}` : ''}`);
  const conflicts = [];
  for (const r of main) {
    if (!r.key || r.status === 'rejected') continue;
    if (!['Fact', 'Conclusion', 'Hypothesis'].includes(r.type)) continue;
    const peers = main.filter((x) => x.id !== r.id && x.key === r.key && x.status !== 'rejected' && x.statement !== r.statement);
    if (peers.length) conflicts.push(`- 冲突 [${r.key}]：${r.id}「${r.statement}」↔ ${peers.map((p) => p.id).join('、')}`);
  }
  const openLines = [
    ...openHyp.map((r) => `- 待确认 **${r.id}** ${r.statement}`),
    ...needsReview.map((r) => `- 待复核 **${r.id}** ${r.statement}${(r.needsReviewReasons || []).length ? `（${r.needsReviewReasons.join('；')}）` : ''}`),
    ...conflicts,
    ...(progress.openQuestions || []).map((q) => `- 问题：${q}`),
  ];
  const timelineLines = timeline.slice(-30).map((e) => `| ${shortTime(e.ts)} | ${e.type} | ${String(e.summary).replace(/\|/g, '\\|')} |`);
  const timelineBlock = timelineLines.length ? `| 时间 | 类型 | 摘要 |\n|---|---|---|\n${timelineLines.join('\n')}` : '- （暂无事件）';
  const resources = [
    ...(progress.resources || []).map((r) => `- ${r}`),
    '- 进度摘要：' + link('progress.md', 'progress.md'),
    '- 原始记录：' + link('findings.json', 'findings.json'),
    '- 时间线：' + link('timeline.jsonl', 'timeline.jsonl'),
  ];
  // 空白评测：不引用与题目绑定的历史经验/知识（数据层过滤）
  const related = attemptMeta && attemptMeta.isolation === 'blank'
    ? []
    : scanDocs(root, 'knowledge').filter((d) => (d.caseRefs || []).includes(caseData.id));
  const relatedLinks = related.map((d) => `- [[${d.title}]]（${d.id}）`);
  const mermaid = timeline.slice(-12).map((e) => {
    const d = new Date(e.ts);
    const date = Number.isNaN(d.getTime()) ? '' : `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
    return `  ${date} : ${mermaidEscape(e.summary)}`;
  });
  const mermaidTimeline = mermaid.length ? `timeline\n  title ${mermaidEscape(caseData.title)}\n${mermaid.join('\n')}` : 'timeline\n  title 暂无事件';
  const date = new Date();
  const dateStr = `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
  return {
    title: caseData.title, competition: caseData.competition, caseId: caseData.id,
    attemptId: attemptMeta ? attemptMeta.id : '', date: dateStr, status: caseData.status,
    attemptStatus: attemptMeta ? attemptMeta.status : '',
    tagsYaml: JSON.stringify(caseData.tags || []),
    summary: progress.summary || '（暂无摘要）',
    completed: section((progress.completed || []).map((c) => `- ${c}`)),
    facts: section(facts), evidence: section(evidenceLines), attachments: section(attachments),
    rejectedSection: section(rejectedLines), openSection: section(openLines),
    openQuestions: section([...(progress.openQuestions || []).map((q) => `- ${q}`), ...conflicts, ...needsReview.map((r) => `- 待复核 ${r.id}：${r.statement}`)]),
    timeline: timelineBlock, resources: section(resources), relatedNoteLinks: section(relatedLinks), mermaidTimeline,
  };
}

function templatePath(root, style) { return path.join(root, 'templates', `writeup-${style}.md`); }

function writeAttemptContext(root, hit, opts) {
  let cur = resolveCase(root, hit.data.id);
  cur = ensureAttemptsLayoutLocked(root, cur).caseHit;
  const ctx = resolveAttemptContext(root, cur.data.id, { attemptId: opts.attemptId, sessionId: opts.sessionId });
  return { cur, ctx };
}

function freshAttempt(root, caseId, attemptId) {
  const freshCase = resolveCase(root, caseId);
  const attempts = listAttempts(root, freshCase);
  const attempt = findAttempt(attempts, attemptId) || attempts[0];
  refreshProgress(root, attempt.dir, freshCase.data, attempt.meta);
  return { case: freshCase, attempt, attemptDir: attempt.dir, attemptMeta: attempt.meta };
}

export async function draftWriteup(root, ref, { style, force = false, sessionId, attemptId } = {}) {
  const cfg = loadConfig(root);
  const st = style || cfg.writeup.defaultStyle || 'short';
  if (!STYLES[st]) throw new Error(`未知题解风格：${st}（可选：${Object.keys(STYLES).join(', ')}）`);
  const tplFile = templatePath(root, st);
  if (!fs.existsSync(tplFile)) throw new Error(`缺少模板：${tplFile}`);
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    const { cur, ctx } = writeAttemptContext(root, hit, { attemptId, sessionId });
    const target = path.join(ctx.attemptDir, 'writeup.md');
    if (fs.existsSync(target) && !force) {
      const { meta } = splitFrontmatter(readText(target));
      if (meta && meta.status && meta.status !== 'placeholder') throw new Error('writeup.md 已存在（非占位）。如需覆盖，请加 --force，或手动编辑 writeup.md。');
    }
    const c = buildContext(root, ctx.attemptDir, cur.data, ctx.attemptMeta);
    let body = readText(tplFile);
    for (const [k, v] of Object.entries(c)) body = body.split(`{{${k}}}`).join(String(v ?? ''));
    const meta = {
      title: cur.data.title, competition: cur.data.competition, case_id: cur.data.id,
      attempt_id: ctx.attemptMeta.id, date: c.date, tags: cur.data.tags || [], style: st,
      status: 'draft', generatedAt: nowIso(),
    };
    const metaLines = ['---'];
    for (const [k, v] of Object.entries(meta)) metaLines.push(`${k}: ${JSON.stringify(v)}`);
    metaLines.push('---', '');
    const content = `${metaLines.join('\n')}\n${body.trim()}\n`;
    writeTextAtomic(target, content);
    appendTimelineEvent(ctx.attemptDir, cur.data.id, { type: 'writeup.drafted', summary: `生成题解草稿（${STYLES[st]}）`, actor: 'ai', sessionId });
    touchAttempt(root, ctx.caseDir, ctx.attemptDir);
    const f = freshAttempt(root, cur.data.id, ctx.attemptMeta.id);
    return { case: f.case, attempt: f.attemptMeta, style: st, file: target, content };
  });
}

export function checkLinksInText(text, baseDir) {
  const issues = [];
  for (const m of String(text || '').matchAll(/\]\(([^)\s]+)\)/g)) {
    let target = m[1];
    if (/^(https?:|mailto:|#)/i.test(target)) continue;
    target = target.split('#')[0];
    try { target = decodeURI(target); } catch { /* ignore */ }
    if (!target) continue;
    if (!fs.existsSync(path.resolve(baseDir, target))) issues.push(`相对链接指向不存在的文件：${target}`);
  }
  return issues;
}
export function checkLinksInFile(mdFile, baseDir) {
  if (!fs.existsSync(mdFile)) return [`文件不存在：${mdFile}`];
  return checkLinksInText(readText(mdFile), baseDir);
}

function listLocalLinks(text) {
  const out = [];
  for (const m of String(text || '').matchAll(/\]\(([^)\s]+)\)/g)) {
    let t = m[1];
    if (/^(https?:|mailto:|#)/i.test(t)) continue;
    t = t.split('#')[0];
    try { t = decodeURI(t); } catch { /* ignore */ }
    if (t) out.push(t.replace(/\\/g, '/'));
  }
  return [...new Set(out)];
}

function walkFiles(dir, base = dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...walkFiles(p, base));
    else if (e.isFile()) out.push(relPosix(base, p));
  }
  return out;
}

export async function exportWriteup(root, ref, { to, name, copyEvidence = false, force = false, sessionId, attemptId } = {}) {
  if (!to) throw new Error('导出必须显式指定 --to <目录>（不会自动写入个人笔记库）');
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    let cur = resolveCase(root, hit.data.id);
    cur = ensureAttemptsLayoutLocked(root, cur).caseHit;
    const ctx = resolveAttemptContext(root, cur.data.id, { attemptId, sessionId });
    const src = path.join(ctx.attemptDir, 'writeup.md');
    if (!fs.existsSync(src)) throw new Error('尚未生成 writeup.md，请先 "re writeup draft" 或手动撰写');
    const { meta } = splitFrontmatter(readText(src));
    if (meta && meta.status === 'placeholder') throw new Error('writeup.md 还是占位内容，请先整理题解');
    const targetRoot = path.resolve(to);
    ensureDir(targetRoot);
    const baseName = safeName(name || `${cur.data.title}_${ctx.attemptMeta.id}`, 80);
    const destDir = path.join(targetRoot, baseName);
    if (isInside(ctx.caseDir, destDir)) throw new Error(`导出目录不能位于题目档案目录内：${destDir}`);
    if (fs.existsSync(destDir)) {
      const entries = fs.readdirSync(destDir);
      if (entries.length && !force) throw new Error(`目标已存在且非空：${destDir}（加 --force 覆盖）`);
    }
    ensureDir(destDir);

    // ---- 只导出当前尝试的主范围数据（不含其他尝试、未合并分支、历史会话）----
    const findings = loadFindings(ctx.attemptDir, cur.data.id);
    const mainRecords = (findings.records || []).filter(isMainScoped);
    const sessions = loadSessions(ctx.attemptDir, cur.data.id);
    const mainSessions = { ...sessions, sessions: (sessions.sessions || []).filter((s) => s.role !== 'branch') };
    const timeline = listTimeline(ctx.attemptDir);
    const mainTimeline = mainScopeTimeline(timeline, sessions);
    const writeupText = readText(src);
    const destFile = path.join(destDir, `${baseName}.md`);
    writeTextAtomic(destFile, writeupText);

    // 原始/生成数据（主范围）
    const sanitizedFindings = {
      schemaVersion: findings.schemaVersion || 1, caseId: cur.data.id, attemptId: ctx.attemptMeta.id,
      exportedAt: nowIso(), exportedScope: 'main-scope-only', updatedAt: findings.updatedAt || null,
      records: mainRecords,
    };
    writeJsonAtomic(path.join(destDir, 'findings.json'), sanitizedFindings);
    writeTextAtomic(path.join(destDir, 'timeline.jsonl'), mainTimeline.map((e) => JSON.stringify(e)).join('\n') + (mainTimeline.length ? '\n' : ''));
    writeJsonAtomic(path.join(destDir, 'sessions.json'), mainSessions);
    const progressJson = path.join(ctx.attemptDir, 'progress.json');
    if (fs.existsSync(progressJson)) fs.copyFileSync(progressJson, path.join(destDir, 'progress.json'));
    const progressMd = path.join(ctx.attemptDir, 'progress.md');
    if (fs.existsSync(progressMd)) fs.copyFileSync(progressMd, path.join(destDir, 'progress.md'));
    // 题目元数据（仅保留当前尝试，避免暴露其他尝试）
    const caseSanitized = { ...cur.data, attempts: [ctx.attemptMeta.id], defaultAttemptId: ctx.attemptMeta.id };
    writeJsonAtomic(path.join(destDir, 'case.json'), caseSanitized);
    writeJsonAtomic(path.join(destDir, 'attempt.json'), {
      ...ctx.attemptMeta, notes: (ctx.attemptMeta.notes || []).filter((n) => !n.branch || n.merged),
    });
    // 主范围笔记
    for (const n of ctx.attemptMeta.notes || []) {
      if (n.branch && !n.merged) continue;
      const s = path.join(ctx.attemptDir, n.file);
      const d = path.join(destDir, n.file);
      if (fs.existsSync(s)) { ensureDir(path.dirname(d)); fs.copyFileSync(s, d); }
    }
    // 主范围 findings/evidence 引用的来源文件 + 题解里出现的本地相对链接目标
    const wanted = new Set(listLocalLinks(writeupText));
    for (const r of mainRecords) {
      for (const srcItem of r.sources || []) if (srcItem && srcItem.file) wanted.add(String(srcItem.file).replace(/\\/g, '/'));
    }
    for (const a of cur.data.attachments || []) if (a.file) wanted.add(String(a.file).replace(/\\/g, '/'));
    const copied = [];
    for (const rel of wanted) {
      if (rel.startsWith('/') || rel.includes('..')) continue;
      const dst = path.join(destDir, rel);
      if (fs.existsSync(dst)) continue;
      const candAttempt = path.resolve(ctx.attemptDir, rel);
      const candCase = path.resolve(ctx.caseDir, rel);
      let srcPath = null;
      if (isInside(ctx.attemptDir, candAttempt) && fs.existsSync(candAttempt)) srcPath = candAttempt;
      else if (isInside(ctx.caseDir, candCase) && fs.existsSync(candCase)) srcPath = candCase;
      if (!srcPath) continue;
      ensureDir(path.dirname(dst));
      fs.cpSync(srcPath, dst, { recursive: true, force: true });
      copied.push(rel);
    }
    const manifest = {
      schemaVersion: 1, exportedAt: nowIso(), caseId: cur.data.id, caseTitle: cur.data.title,
      attemptId: ctx.attemptMeta.id, attemptLabel: ctx.attemptMeta.label, mode: ctx.attemptMeta.mode,
      isolation: ctx.attemptMeta.isolation, scope: 'current-attempt-main-only',
      excludes: ['other-attempts', 'unmerged-branch-records', 'branch-sessions', 'branch-notes', 'branch-evidence', 'scripts(unless linked)'],
      copyEvidence: !!copyEvidence, files: walkFiles(destDir).sort(),
    };
    writeJsonAtomic(path.join(destDir, 'export-manifest.json'), manifest);
    const linkIssues = checkLinksInFile(destFile, destDir);
    appendTimelineEvent(ctx.attemptDir, cur.data.id, {
      type: 'writeup.exported',
      summary: `题解导出到 ${destFile}（尝试 ${ctx.attemptMeta.id}；主范围自包含；链接检查${linkIssues.length ? `有 ${linkIssues.length} 处问题` : '通过'}）`,
      actor: 'user', sessionId,
    });
    touchAttempt(root, ctx.caseDir, ctx.attemptDir);
    const f = freshAttempt(root, cur.data.id, ctx.attemptMeta.id);
    return {
      case: f.case, attempt: f.attemptMeta, destFile, destDir,
      linkCheck: { ok: linkIssues.length === 0, issues: linkIssues },
      copied, manifest: path.join(destDir, 'export-manifest.json'),
      filtered: { otherAttempts: true, unmergedBranch: true, branchSessions: true },
    };
  });
}

export function checkWriteup(root, ref, { attemptId, sessionId } = {}) {
  const ctx = resolveAttemptContext(root, ref, { attemptId, sessionId });
  const file = path.join(ctx.attemptDir, 'writeup.md');
  const issues = [];
  if (!fs.existsSync(file)) return { case: ctx.case, attempt: ctx.attemptMeta, issues: ['尚未生成 writeup.md'], ok: false };
  const text = readText(file);
  const { meta } = splitFrontmatter(text);
  if (meta && meta.status === 'placeholder') issues.push('writeup.md 仍是占位内容');
  const findings = loadFindings(ctx.attemptDir, ctx.caseData.id).records || [];
  const ids = new Set(findings.map((r) => r.id));
  const mentioned = new Set([...text.matchAll(/\b([FE]-\d{4})\b/g)].map((m) => m[1]));
  for (const id of mentioned) if (!ids.has(id)) issues.push(`引用了不存在的记录：${id}`);
  issues.push(...checkLinksInText(text, ctx.attemptDir));
  return { case: ctx.case, attempt: ctx.attemptMeta, issues, ok: issues.length === 0 };
}

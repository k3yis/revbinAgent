// 单次运行（run）生命周期记录：按尝试隔离，存放于 <attempt>/runs/。
// 结束原因必须明确区分；无依据/未提供的原因一律记为 unknown。
import fs from 'node:fs';
import path from 'node:path';
import {
  nowIso, ensureDir, readJson, writeJsonAtomic, relPosix, isInside,
} from './io.mjs';
import { withLock } from './lock.mjs';
import { resolveCase } from './cases.mjs';
import {
  ensureAttemptsLayoutLocked, resolveAttemptContext, listAttempts, findAttempt, touchAttempt,
} from './attempts.mjs';
import {
  listTimeline, loadProgress, loadFindings, loadSessions, refreshProgress, appendTimelineEvent,
} from './progress.mjs';

export const END_REASONS = ['user-stop', 'user-pause', 'model-error', 'tool-error', 'context-limit', 'budget-exhausted', 'unknown'];
const REASON_ALIASES = {
  'user-stop': 'user-stop', stop: 'user-stop', stopped: 'user-stop', '用户停止': 'user-stop', '用户主动停止': 'user-stop',
  'user-pause': 'user-pause', pause: 'user-pause', paused: 'user-pause', '用户暂停': 'user-pause',
  'model-error': 'model-error', model_error: 'model-error', 'model-error ': 'model-error', 'api-error': 'model-error', '模型异常': 'model-error', '模型接口异常': 'model-error',
  'tool-error': 'tool-error', tool_error: 'tool-error', '工具异常': 'tool-error',
  'context-limit': 'context-limit', context_limit: 'context-limit', '上下文限制': 'context-limit', 'context-limit-exceeded': 'context-limit',
  'budget-exhausted': 'budget-exhausted', budget_exhausted: 'budget-exhausted', budget: 'budget-exhausted', '预算耗尽': 'budget-exhausted',
  unknown: 'unknown', '': 'unknown',
};

export function runsDir(attemptDir) { return path.join(attemptDir, 'runs'); }
function runFile(attemptDir, runId) { return path.join(runsDir(attemptDir), `${runId}.json`); }

function listRunFiles(attemptDir) {
  const dir = runsDir(attemptDir);
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter((n) => /^run-\d+\.json$/.test(n)).sort();
}

export function listRunRecords(attemptDir) {
  return listRunFiles(attemptDir).map((n) => readJson(path.join(runsDir(attemptDir), n), null)).filter(Boolean);
}

function authoritativeEndReason(raw, { error, detail } = {}) {
  const key = String(raw ?? '').trim().toLowerCase();
  const mapped = REASON_ALIASES[key] || REASON_ALIASES[raw] || 'unknown';
  const hasBasis = !!(String(error || '').trim() || String(detail || '').trim());
  let reason = mapped;
  let downgraded = false;
  if (['model-error', 'tool-error', 'context-limit', 'budget-exhausted'].includes(reason) && !hasBasis) {
    reason = 'unknown';
    downgraded = true;
  }
  return { reason, raw: raw === undefined || raw === null ? '' : String(raw), downgraded };
}

function activeRunOf(attemptDir) {
  return listRunRecords(attemptDir).find((r) => r.status === 'running') || null;
}

function collectEffectiveEvent(attemptDir, run) {
  const events = [];
  try {
    for (const e of listTimeline(attemptDir)) {
      if (String(e.ts || '') >= String(run.startedAt || '')) events.push({ ts: e.ts, type: e.type || 'timeline', summary: String(e.summary || '').slice(0, 200) });
    }
  } catch { /* ignore */ }
  for (const e of run.events || []) events.push({ ts: e.ts, type: e.type || 'event', summary: String(e.summary || '').slice(0, 200) });
  events.sort((a, b) => String(a.ts).localeCompare(String(b.ts)));
  return events.length ? events[events.length - 1] : { ts: run.startedAt, type: 'none', summary: '无有效事件（仅有运行开始）' };
}

function snapshotAttempt(attemptDir, runId, run) {
  const dir = path.join(runsDir(attemptDir), runId, 'snapshot');
  fs.rmSync(dir, { recursive: true, force: true });
  ensureDir(dir);
  const files = [];
  const copy = (rel) => {
    const src = path.join(attemptDir, rel);
    if (!fs.existsSync(src)) return;
    const st = fs.statSync(src);
    if (!st.isFile()) return;
    const dst = path.join(dir, rel);
    ensureDir(path.dirname(dst));
    fs.copyFileSync(src, dst);
    files.push(rel);
  };
  for (const rel of ['attempt.json', 'progress.json', 'progress.md', 'findings.json', 'findings-history.jsonl', 'timeline.jsonl', 'sessions.json', 'writeup.md']) copy(rel);
  for (const sub of ['notes', 'evidence']) {
    const base = path.join(attemptDir, sub);
    if (!fs.existsSync(base)) continue;
    const walk = (d) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else if (e.isFile()) copy(relPosix(attemptDir, p));
      }
    };
    walk(base);
  }
  const manifest = {
    schemaVersion: 1, createdAt: nowIso(), runId, caseId: run.caseId, attemptId: run.attemptId,
    files, counts: {
      progress: (() => { try { const p = loadProgress(dir, run.caseId); return { completed: p.completed?.length || 0, resources: p.resources?.length || 0 }; } catch { return null; } })(),
      findings: (() => { try { return (loadFindings(dir, run.caseId).records || []).length; } catch { return null; } })(),
      timelineEvents: (() => { try { return listTimeline(dir).length; } catch { return null; } })(),
    },
  };
  writeJsonAtomic(path.join(dir, 'snapshot-manifest.json'), manifest);
  return { snapshot: relPosix(attemptDir, dir), snapshotFiles: files.length };
}

async function withAttempt(root, ref, opts, fn) {
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    let cur = resolveCase(root, hit.data.id);
    cur = ensureAttemptsLayoutLocked(root, cur).caseHit;
    const ctx = resolveAttemptContext(root, cur.data.id, { attemptId: opts.attemptId, sessionId: opts.sessionId });
    if (!opts.attemptId && opts.requireBinding && !ctx.binding) {
      throw new Error(`当前会话${opts.sessionId ? ` ${opts.sessionId} ` : ''}尚未关联到题目尝试；请先 "re case open <题目>" 或显式 --attempt。`);
    }
    return fn(cur, ctx);
  });
}

export async function startRun(root, ref, { attemptId, sessionId, note, label } = {}) {
  const sid = sessionId || process.env.DSH_SESSION_ID || null;
  return withAttempt(root, ref, { attemptId, sessionId: sid, requireBinding: true }, async (cur, ctx) => {
    ensureDir(runsDir(ctx.attemptDir));
    const autoClosed = [];
    const prev = activeRunOf(ctx.attemptDir);
    if (prev) {
      const now = nowIso();
      prev.status = 'ended'; prev.endedAt = now; prev.autoClosed = true;
      prev.endReason = 'unknown'; prev.endReasonRaw = 'auto-closed-on-new-run';
      prev.error = '未收到结束事件；开始新运行时自动关闭（原结束原因无依据 → unknown）';
      prev.lastEffectiveEvent = collectEffectiveEvent(ctx.attemptDir, prev);
      prev.lastEffectiveAt = prev.lastEffectiveEvent.ts;
      Object.assign(prev, snapshotAttempt(ctx.attemptDir, prev.id, prev));
      prev.history = [...(prev.history || []), { ts: now, event: 'auto-closed', reason: 'unknown' }];
      writeJsonAtomic(runFile(ctx.attemptDir, prev.id), prev);
      autoClosed.push(prev.id);
    }
    const nums = listRunFiles(ctx.attemptDir).map((n) => Number(/^run-(\d+)\.json$/.exec(n)?.[1] || 0));
    const id = `run-${String(Math.max(0, ...nums) + 1).padStart(4, '0')}`;
    const now = nowIso();
    const run = {
      schemaVersion: 1, id, caseId: cur.data.id, attemptId: ctx.attemptMeta.id,
      attemptLabel: ctx.attemptMeta.label, sessionId: sid, label: label || null, note: note || null,
      status: 'running', startedAt: now, endedAt: null, lastEffectiveAt: now,
      lastEffectiveEvent: { ts: now, type: 'run.started', summary: note || '运行开始' },
      endReason: null, endReasonRaw: null, error: null, autoClosed: false,
      caseStatusAtStart: cur.data.status, attemptStatusAtStart: ctx.attemptMeta.status,
      snapshot: null, snapshotFiles: 0, events: [{ ts: now, type: 'run.started', summary: note || '运行开始' }],
      history: [{ ts: now, event: 'started', sessionId: sid }],
    };
    writeJsonAtomic(runFile(ctx.attemptDir, id), run);
    // attempt.json 记录 activeRunId
    const metaFile = path.join(ctx.attemptDir, 'attempt.json');
    const meta = readJson(metaFile, ctx.attemptMeta);
    meta.activeRunId = id;
    meta.updatedAt = now;
    writeJsonAtomic(metaFile, meta);
    appendTimelineEvent(ctx.attemptDir, cur.data.id, { type: 'run.started', summary: `运行 ${id} 开始（会话 ${sid || '未知'}）${note ? `：${note}` : ''}`, actor: 'user', sessionId: sid });
    touchAttempt(root, ctx.caseDir, ctx.attemptDir);
    const freshCase = resolveCase(root, cur.data.id);
    refreshProgress(root, ctx.attemptDir, freshCase.data, ctx.attemptMeta);
    return { case: freshCase, attempt: ctx.attemptMeta, run: readJson(runFile(ctx.attemptDir, id), run), autoClosed };
  });
}

export async function recordRunEvent(root, ref, { attemptId, sessionId, type = 'event', summary, runId } = {}) {
  const sid = sessionId || process.env.DSH_SESSION_ID || null;
  const text = String(summary ?? '').trim();
  if (!text) throw new Error('run event 需要 --summary（有效事件摘要）');
  return withAttempt(root, ref, { attemptId, sessionId: sid }, async (cur, ctx) => {
    let run = runId ? readJson(runFile(ctx.attemptDir, runId), null) : activeRunOf(ctx.attemptDir);
    if (!run) throw new Error('当前尝试没有进行中的运行；请先 "re run start"');
    if (run.status !== 'running') throw new Error(`运行 ${run.id} 已结束（${run.endReason}），不能再追加事件`);
    const now = nowIso();
    run.lastEffectiveAt = now;
    run.lastEffectiveEvent = { ts: now, type, summary: text.slice(0, 200) };
    run.events = [...(run.events || []), { ts: now, type, summary: text.slice(0, 200) }];
    writeJsonAtomic(runFile(ctx.attemptDir, run.id), run);
    touchAttempt(root, ctx.caseDir, ctx.attemptDir);
    return { case: cur, attempt: ctx.attemptMeta, run };
  });
}

export async function endRun(root, ref, { attemptId, sessionId, runId, reason, error, detail, note } = {}) {
  const sid = sessionId || process.env.DSH_SESSION_ID || null;
  return withAttempt(root, ref, { attemptId, sessionId: sid }, async (cur, ctx) => {
    let run = runId ? readJson(runFile(ctx.attemptDir, runId), null) : activeRunOf(ctx.attemptDir);
    if (!run) throw new Error('当前尝试没有进行中的运行');
    if (run.status !== 'running') throw new Error(`运行 ${run.id} 已结束（${run.endReason}）`);
    const norm = authoritativeEndReason(reason, { error, detail });
    const now = nowIso();
    run.status = 'ended';
    run.endedAt = now;
    run.endReason = norm.reason;
    run.endReasonRaw = norm.raw || null;
    run.endReasonDowngraded = norm.downgraded || false;
    run.error = String(error || detail || '').trim() || null;
    run.note = note !== undefined ? note : run.note;
    const eff = collectEffectiveEvent(ctx.attemptDir, run);
    run.lastEffectiveAt = eff.ts;
    run.lastEffectiveEvent = eff;
    Object.assign(run, snapshotAttempt(ctx.attemptDir, run.id, run));
    run.history = [...(run.history || []), { ts: now, event: 'ended', reason: run.endReason, raw: run.endReasonRaw, downgraded: !!norm.downgraded }];
    writeJsonAtomic(runFile(ctx.attemptDir, run.id), run);
    const metaFile = path.join(ctx.attemptDir, 'attempt.json');
    const meta = readJson(metaFile, ctx.attemptMeta);
    if (meta.activeRunId === run.id) meta.activeRunId = null;
    meta.updatedAt = now;
    writeJsonAtomic(metaFile, meta);
    appendTimelineEvent(ctx.attemptDir, cur.data.id, {
      type: 'run.ended',
      summary: `运行 ${run.id} 结束：${run.endReason}${norm.downgraded ? `（请求原因 ${norm.raw} 缺少依据 → unknown）` : ''}${run.error ? `；${String(run.error).slice(0, 160)}` : ''}`,
      actor: 'ai', sessionId: sid,
    });
    touchAttempt(root, ctx.caseDir, ctx.attemptDir);
    const freshCase = resolveCase(root, cur.data.id);
    refreshProgress(root, ctx.attemptDir, freshCase.data, ctx.attemptMeta);
    return { case: freshCase, attempt: ctx.attemptMeta, run };
  });
}

export async function snapshotRun(root, ref, { attemptId, sessionId } = {}) {
  const sid = sessionId || process.env.DSH_SESSION_ID || null;
  return withAttempt(root, ref, { attemptId, sessionId: sid }, async (cur, ctx) => {
    const run = activeRunOf(ctx.attemptDir);
    if (!run) throw new Error('当前尝试没有进行中的运行');
    Object.assign(run, snapshotAttempt(ctx.attemptDir, run.id, run));
    const eff = collectEffectiveEvent(ctx.attemptDir, run);
    run.lastEffectiveAt = eff.ts; run.lastEffectiveEvent = eff;
    writeJsonAtomic(runFile(ctx.attemptDir, run.id), run);
    return { case: cur, attempt: ctx.attemptMeta, run };
  });
}

export function listRuns(root, ref, { attemptId, sessionId } = {}) {
  const ctx = resolveAttemptContext(root, ref, { attemptId, sessionId });
  const runs = listRunRecords(ctx.attemptDir).map((r) => ({ ...r, lastEffectiveAt: r.lastEffectiveAt, effectiveEvent: collectEffectiveEvent(ctx.attemptDir, r) }));
  return { case: ctx.case, attempt: ctx.attemptMeta, runs };
}

export function showRun(root, ref, { runId, attemptId, sessionId } = {}) {
  const ctx = resolveAttemptContext(root, ref, { attemptId, sessionId });
  const run = runId ? readJson(runFile(ctx.attemptDir, runId), null) : activeRunOf(ctx.attemptDir);
  if (!run) throw new Error(runId ? `找不到运行记录：${runId}` : '当前尝试没有进行中的运行');
  return { case: ctx.case, attempt: ctx.attemptMeta, run: { ...run, effectiveEvent: collectEffectiveEvent(ctx.attemptDir, run) } };
}

/** 供 doctor/repair 使用：关闭未结束运行（原因无依据记为 unknown）并保存快照。 */
export function closeStaleRuns(attemptDir, caseId, attemptId, reasonNote = '未收到结束事件；修复时自动关闭') {
  const closed = [];
  for (const run of listRunRecords(attemptDir)) {
    if (run.status !== 'running') continue;
    const now = nowIso();
    run.status = 'ended'; run.endedAt = now; run.autoClosed = true;
    run.endReason = 'unknown'; run.endReasonRaw = 'auto-closed-by-doctor'; run.error = reasonNote;
    const eff = collectEffectiveEvent(attemptDir, run);
    run.lastEffectiveAt = eff.ts; run.lastEffectiveEvent = eff;
    try { Object.assign(run, snapshotAttempt(attemptDir, run.id, run)); } catch { /* ignore */ }
    run.history = [...(run.history || []), { ts: now, event: 'auto-closed', reason: 'unknown' }];
    writeJsonAtomic(runFile(attemptDir, run.id), run);
    try {
      const metaFile = path.join(attemptDir, 'attempt.json');
      const meta = readJson(metaFile, null);
      if (meta && meta.activeRunId === run.id) { meta.activeRunId = null; writeJsonAtomic(metaFile, meta); }
    } catch { /* ignore */ }
    closed.push(run.id);
  }
  return closed;
}

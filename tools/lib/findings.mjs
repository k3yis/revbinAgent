// Findings / Evidence：按尝试隔离；来源追溯、更新历史、冲突检测、用户纠正、分支隔离与合并、待复核传播。
import fs from 'node:fs';
import path from 'node:path';
import {
  SCHEMA_VERSION, nowIso, ensureDir, safeFileName, sha256File, appendJsonl, isInside, writeJsonAtomic,
} from './io.mjs';
import { withLock } from './lock.mjs';
import { resolveCase } from './cases.mjs';
import {
  ensureAttemptsLayoutLocked, resolveAttemptContext, listAttempts, findAttempt, touchAttempt,
} from './attempts.mjs';
import {
  findingsFile, loadFindings, loadSessions, isMainScoped, conflictGroups, normalizeStatement,
  appendTimelineEvent, refreshProgress,
} from './progress.mjs';

export const FINDING_TYPES = {
  fact: 'Fact', hypothesis: 'Hypothesis', evidence: 'Evidence', rejected: 'Rejected',
  conclusion: 'Conclusion', usercorrection: 'UserCorrection', correction: 'UserCorrection',
};

export function normalizeType(t) {
  const k = String(t ?? '').trim().toLowerCase().replace(/[_-]/g, '');
  const v = FINDING_TYPES[k];
  if (!v) throw new Error(`未知记录类型：${t}（可选：Fact、Hypothesis、Evidence、Rejected、Conclusion、UserCorrection）`);
  return v;
}

function nextId(records, prefix) {
  const re = new RegExp(`^${prefix}-(\\d+)$`);
  const n = Math.max(0, ...records.map((r) => { const m = re.exec(r.id || ''); return m ? Number(m[1]) : 0; })) + 1;
  return `${prefix}-${String(n).padStart(4, '0')}`;
}

function saveFindings(dir, data) {
  data.schemaVersion = SCHEMA_VERSION;
  data.updatedAt = nowIso();
  writeJsonAtomic(findingsFile(dir), data);
  return data;
}

function historyEntry(dir, caseId, id, action, detail = {}) {
  appendJsonl(path.join(dir, 'findings-history.jsonl'), { ts: nowIso(), caseId, id, action, ...detail });
}

export function branchScopeFor(dir, caseId, sessionId) {
  const sid = sessionId || process.env.DSH_SESSION_ID || null;
  if (!sid) return { sessionId: null, branch: null };
  const sessions = loadSessions(dir, caseId);
  const entry = (sessions.sessions || []).find((s) => s.sessionId === sid);
  if (entry && entry.role === 'branch') return { sessionId: sid, branch: sid };
  return { sessionId: sid, branch: null };
}

function baseRecord(fields) {
  const now = nowIso();
  return {
    id: fields.id, type: fields.type, key: fields.key || null, statement: fields.statement,
    status: fields.status || 'open', confidence: fields.confidence || null, author: fields.author || 'ai',
    origin: fields.origin || 'statement',
    independent: fields.independent !== undefined ? fields.independent : undefined,
    sources: fields.sources || [], evidenceIds: fields.evidenceIds || [], basis: fields.basis || [],
    supersedes: fields.supersedes || null, conflictsWith: fields.conflictsWith || [], tags: fields.tags || [],
    reason: fields.reason || null, branch: fields.branch || null, merged: fields.branch ? false : true,
    createdAt: now, updatedAt: now,
    createdBySession: fields.sessionId || null, updatedBySession: fields.sessionId || null,
    history: [{ ts: now, action: 'created', by: fields.author || 'ai', sessionId: fields.sessionId || null }],
  };
}

export function findRecord(records, id) {
  const q = String(id ?? '').trim().toLowerCase();
  return records.find((r) => String(r.id).toLowerCase() === q) || null;
}

export function isIndependentEvidence(rec) {
  return rec && rec.type === 'Evidence' && rec.independent !== false && (rec.origin === 'artifact' || rec.origin === 'excerpt');
}

function inScope(rec, scope) {
  if (isMainScoped(rec)) return true;
  return !!(scope && scope.branch && rec.branch === scope.branch);
}

function validateEvidenceRefs(records, ids, fnName, scope) {
  const out = [];
  for (const id of ids) {
    const rec = findRecord(records, id);
    if (!rec) throw new Error(`${fnName}引用了不存在的证据：${id}`);
    if (rec.type !== 'Evidence') throw new Error(`${fnName}引用 ${id}，但它不是 Evidence 类型（实际：${rec.type}）`);
    if (!isIndependentEvidence(rec)) throw new Error(`${id} 不是独立证据（AI 摘要/笔记不能直接作为证据），请改用原始文件或带来源的摘录。`);
    if (!inScope(rec, scope)) throw new Error(`${id} 属于尚未合并的分支 ${rec.branch}，不能在当前上下文引用；请先合并该分支记录。`);
    out.push(rec);
  }
  return out;
}

function validateBasisRefs(records, ids, scope) {
  const out = [];
  for (const bid of ids) {
    const b = findRecord(records, bid);
    if (!b) throw new Error(`basis 引用了不存在的记录：${bid}`);
    if (b.type === 'Evidence' || b.type === 'Rejected' || b.type === 'UserCorrection') {
      throw new Error(`basis 只能引用判断类记录（Fact/Conclusion/Hypothesis），不能引用 ${bid}（${b.type}）`);
    }
    if (b.status !== 'confirmed') throw new Error(`basis ${bid} 尚未确认（当前状态：${b.status}），不能作为结论依据。`);
    if (b.needsReview) throw new Error(`basis ${bid} 处于待复核状态（上游依据已变化），请先复核确认后再引用。`);
    if (!inScope(b, scope)) throw new Error(`basis ${bid} 属于尚未合并的分支 ${b.branch}，不能作为当前上下文的依据。`);
    out.push(b);
  }
  return out;
}

function detectConflicts(records, newRec, explicitIds) {
  const ids = new Set();
  for (const cid of explicitIds) {
    const other = findRecord(records, cid);
    if (!other) throw new Error(`conflictsWith 指向不存在的记录：${cid}`);
    ids.add(other.id);
  }
  if (newRec.key && ['Fact', 'Conclusion', 'Hypothesis'].includes(newRec.type)) {
    for (const r of records) {
      if (newRec.branch && !isMainScoped(r) && r.branch !== newRec.branch) continue;
      if (!newRec.branch && !isMainScoped(r)) continue;
      if (r.id === newRec.id) continue;
      if (r.type !== newRec.type && !(['Fact', 'Conclusion'].includes(r.type) && ['Fact', 'Conclusion'].includes(newRec.type))) continue;
      if (!['Fact', 'Conclusion', 'Hypothesis'].includes(r.type)) continue;
      if (r.status === 'rejected' || r.status === 'superseded') continue;
      if (String(r.key) !== String(newRec.key)) continue;
      if (normalizeStatement(r.statement) !== normalizeStatement(newRec.statement)) ids.add(r.id);
    }
  }
  return [...ids];
}

function rejectTarget(target, reason, by, sessionId, supersededById) {
  const now = nowIso();
  target.status = 'rejected';
  target.rejectedReason = reason;
  target.rejectedAt = now;
  target.updatedAt = now;
  target.needsReview = false;
  target.history.push({ ts: now, action: 'rejected', reason, by, sessionId, supersededBy: supersededById || null });
}

function markDependentsNeedsReview(records, rejectedId, { reason, sessionId, by, scope }) {
  const affected = [];
  const queue = [rejectedId];
  const visited = new Set([rejectedId]);
  while (queue.length) {
    const upstream = queue.shift();
    for (const r of records) {
      if (!Array.isArray(r.basis) || !r.basis.includes(upstream)) continue;
      if (visited.has(r.id)) continue;
      if (scope && scope.branch) {
        if (!r.branch || r.branch !== scope.branch) continue;
      } else if (!isMainScoped(r)) continue;
      if (r.status === 'rejected' || r.status === 'superseded') continue;
      visited.add(r.id);
      const now = nowIso();
      const why = `上游 ${upstream} 被否定：${reason}`;
      if (!r.needsReview) { r.needsReview = true; r.needsReviewReasons = []; r.needsReviewAt = now; }
      if (!Array.isArray(r.needsReviewReasons)) r.needsReviewReasons = [];
      if (!r.needsReviewReasons.includes(why)) r.needsReviewReasons.push(why);
      r.updatedAt = now;
      r.history.push({ ts: now, action: 'needs-review', upstream, reason: why, by, sessionId });
      affected.push(r.id);
      queue.push(r.id);
    }
  }
  return affected;
}

function freshAttempt(root, caseId, attemptId) {
  const freshCase = resolveCase(root, caseId);
  const attempts = listAttempts(root, freshCase);
  const attempt = findAttempt(attempts, attemptId) || attempts[0];
  refreshProgress(root, attempt.dir, freshCase.data, attempt.meta);
  return { case: freshCase, attempt, attemptDir: attempt.dir, attemptMeta: attempt.meta };
}

function writeContext(root, hit, opts) {
  let cur = resolveCase(root, hit.data.id);
  cur = ensureAttemptsLayoutLocked(root, cur).caseHit;
  const ctx = resolveAttemptContext(root, cur.data.id, { attemptId: opts.attemptId, sessionId: opts.sessionId });
  return { cur, ctx };
}

export async function addEvidence(root, ref, opts = {}) {
  const hit = resolveCase(root, ref);
  const { label, file, from, location, quote, note, sessionId, actor = 'ai', attemptId } = opts;
  return withLock(root, `case:${hit.data.id}`, async () => {
    const { cur, ctx } = writeContext(root, hit, { attemptId, sessionId });
    const data = loadFindings(ctx.attemptDir, cur.data.id);
    data.records = data.records || [];
    const scope = branchScopeFor(ctx.attemptDir, cur.data.id, sessionId);
    let rec;
    if (file) {
      const src = path.resolve(file);
      if (!fs.existsSync(src) || !fs.statSync(src).isFile()) throw new Error(`证据文件不存在：${file}`);
      const sha = sha256File(src);
      const existing = data.records.find((r) => r.type === 'Evidence' && r.origin === 'artifact' && r.sources?.[0]?.sha256 === sha && inScope(r, scope));
      if (existing) return { case: cur, attempt: ctx.attemptMeta, record: existing, duplicate: true };
      const id = nextId(data.records, 'E');
      const name = safeFileName(path.basename(src));
      const destName = `${id}-${name}`;
      const dir = path.join(ctx.attemptDir, 'evidence');
      ensureDir(dir);
      const dest = path.join(dir, destName);
      fs.copyFileSync(src, dest);
      if (sha256File(dest) !== sha) { try { fs.rmSync(dest, { force: true }); } catch { /* ignore */ } throw new Error('证据复制后校验失败'); }
      const size = fs.statSync(dest).size;
      rec = baseRecord({
        id, type: 'Evidence', statement: label || `证据文件：${path.basename(src)}`, status: 'confirmed', author: actor,
        origin: 'artifact', independent: true, sources: [{ file: `evidence/${destName}`, originalName: path.basename(src), sha256: sha, size, location: location || null }],
        evidenceIds: [], tags: [], branch: scope.branch, sessionId: scope.sessionId,
      });
    } else if (from) {
      const rel = String(from).replace(/\\/g, '/');
      const abs = path.resolve(ctx.attemptDir, rel);
      if (!isInside(ctx.attemptDir, abs) || !fs.existsSync(abs)) throw new Error(`摘录来源不存在或越界：${from}`);
      if (!quote) throw new Error('摘录证据需要 --quote（原文片段）');
      let buf;
      try { buf = fs.readFileSync(abs); } catch (e) { throw new Error(`无法读取摘录来源：${from}（${e.message}）`); }
      const qbuf = Buffer.from(String(quote), 'utf8');
      if (!qbuf.length || !buf.includes(qbuf)) throw new Error(`摘录原文未在来源文件中找到：${from}${location ? `（${location}）` : ''}。请核对引文，或改用 --file 复制整份证据。`);
      const id = nextId(data.records, 'E');
      const srcSha = sha256File(abs);
      rec = baseRecord({
        id, type: 'Evidence', statement: label || `摘录证据：${path.basename(rel)}`, status: 'confirmed', author: actor,
        origin: 'excerpt', independent: true, sources: [{ file: rel, location: location || null, quote: String(quote), sha256: srcSha }],
        evidenceIds: [], tags: [], branch: scope.branch, sessionId: scope.sessionId,
      });
    } else {
      const id = nextId(data.records, 'E');
      rec = baseRecord({
        id, type: 'Evidence', statement: label || note || '未命名观察', status: 'open', author: actor,
        origin: 'ai-summary', independent: false, sources: [], evidenceIds: [], tags: [], branch: scope.branch, sessionId: scope.sessionId,
      });
    }
    data.records.push(rec);
    saveFindings(ctx.attemptDir, data);
    historyEntry(ctx.attemptDir, cur.data.id, rec.id, 'created', { type: rec.type, origin: rec.origin, attemptId: ctx.attemptMeta.id });
    appendTimelineEvent(ctx.attemptDir, cur.data.id, {
      type: 'evidence.added', summary: `新增证据 ${rec.id}：${rec.statement}（${rec.origin}${rec.independent === false ? '，非独立证据' : ''}）`,
      actor: rec.author, sessionId: scope.sessionId, refs: [rec.id, ...rec.sources.map((s) => s.file)],
      scope: scope.branch ? 'branch' : null,
    });
    touchAttempt(root, ctx.caseDir, ctx.attemptDir);
    const f = freshAttempt(root, cur.data.id, ctx.attemptMeta.id);
    return { case: f.case, attempt: f.attemptMeta, record: rec, duplicate: false };
  });
}

export async function addFinding(root, ref, opts = {}) {
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    const { cur, ctx } = writeContext(root, hit, { attemptId: opts.attemptId, sessionId: opts.sessionId });
    const data = loadFindings(ctx.attemptDir, cur.data.id);
    data.records = data.records || [];
    const type = normalizeType(opts.type || 'Hypothesis');
    if (type === 'Evidence') throw new Error('证据请用 "re evidence add" 创建');
    const statement = String(opts.statement ?? '').trim();
    if (!statement) throw new Error('缺少 --statement（陈述内容）');
    const author = opts.author || (type === 'UserCorrection' ? 'user' : 'ai');
    const scope = branchScopeFor(ctx.attemptDir, cur.data.id, opts.sessionId);
    const evidenceIds = opts.evidenceIds || [];
    const basisIds = opts.basis || [];
    validateEvidenceRefs(data.records, evidenceIds, '结论/事实', scope);
    validateBasisRefs(data.records, basisIds, scope);
    if (type === 'Conclusion' && !evidenceIds.length && !basisIds.length) {
      throw new Error('Conclusion 需要至少一条独立证据（--evidence）或已确认的判断依据（--basis）');
    }
    if (type === 'Fact' && author === 'ai' && !evidenceIds.length) {
      throw new Error('AI 不能在没有独立证据的情况下记录 Fact；请改用 Hypothesis，或先用 "re evidence add" 补充证据。');
    }
    const id = nextId(data.records, 'F');
    let status = opts.status;
    if (!status) {
      if (type === 'Hypothesis') status = 'open';
      else if (type === 'Rejected') status = 'rejected';
      else status = 'confirmed';
    }
    let supersedes = opts.supersedes || null;
    let deferredReject = false;
    let rejectTargetRec = null;
    if (supersedes) {
      const target = findRecord(data.records, supersedes);
      if (!target || target.type === 'Evidence') throw new Error(`supersedes 指向不存在的判断记录：${supersedes}`);
      if (!opts.reason) throw new Error('否定/替代已有判断时需要 --reason（原因）');
      const targetMain = isMainScoped(target);
      if (!scope.branch) {
        if (!targetMain) throw new Error(`不能在主会话否定未合并的分支记录 ${target.id}；请先合并该分支记录。`);
        rejectTargetRec = target;
      } else if (target.branch === scope.branch) rejectTargetRec = target;
      else if (targetMain) deferredReject = true;
      else throw new Error(`不能跨分支否定记录 ${target.id}；请先合并对应分支。`);
    }
    if (rejectTargetRec) rejectTarget(rejectTargetRec, opts.reason, author, scope.sessionId, null);
    const rec = baseRecord({
      id, type, key: opts.key || null, statement, status, confidence: opts.confidence || null, author,
      origin: 'statement', sources: opts.sources || [], evidenceIds, basis: basisIds,
      supersedes, tags: opts.tags || [], reason: opts.reason || null, branch: scope.branch, sessionId: scope.sessionId,
    });
    const conflicts = detectConflicts(data.records, rec, opts.conflictsWith || []);
    rec.conflictsWith = conflicts;
    data.records.push(rec);
    let affected = [];
    if (rejectTargetRec) {
      rejectTargetRec.history[rejectTargetRec.history.length - 1].supersededBy = id;
      affected = markDependentsNeedsReview(data.records, rejectTargetRec.id, { reason: opts.reason, sessionId: scope.sessionId, by: author, scope });
    }
    saveFindings(ctx.attemptDir, data);
    historyEntry(ctx.attemptDir, cur.data.id, rec.id, 'created', { type, status, conflicts, deferredReject, attemptId: ctx.attemptMeta.id });
    appendTimelineEvent(ctx.attemptDir, cur.data.id, {
      type: rec.type === 'UserCorrection' ? 'correction.recorded' : 'finding.added',
      summary: `新增 ${rec.type} ${rec.id}：${rec.statement}${conflicts.length ? `（与 ${conflicts.join('、')} 冲突）` : ''}${deferredReject ? '（分支内纠正，待合并生效）' : ''}`,
      actor: author, sessionId: scope.sessionId, refs: [rec.id, ...evidenceIds, ...basisIds],
      scope: scope.branch ? 'branch' : null,
    });
    touchAttempt(root, ctx.caseDir, ctx.attemptDir);
    const f = freshAttempt(root, cur.data.id, ctx.attemptMeta.id);
    return { case: f.case, attempt: f.attemptMeta, record: rec, conflicts, deferred: deferredReject, reviewRequired: affected };
  });
}

export async function rejectFinding(root, ref, findingId, { reason, by = 'user', sessionId, attemptId } = {}) {
  if (!reason) throw new Error('否定判断需要 --reason（原因）');
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    const { cur, ctx } = writeContext(root, hit, { attemptId, sessionId });
    const data = loadFindings(ctx.attemptDir, cur.data.id);
    data.records = data.records || [];
    const target = findRecord(data.records, findingId);
    if (!target) throw new Error(`找不到记录：${findingId}`);
    if (target.type === 'Evidence') throw new Error('Evidence 请勿否定；如需标注问题，请新增一条说明性记录或重新摘录。');
    const scope = branchScopeFor(ctx.attemptDir, cur.data.id, sessionId);
    let deferred = false;
    if (scope.branch) {
      if (target.branch === scope.branch) { /* 同一分支内否定 */ }
      else if (isMainScoped(target)) deferred = true;
      else throw new Error(`不能跨分支否定记录 ${target.id}；请先合并对应分支。`);
    } else if (!isMainScoped(target)) {
      throw new Error(`不能在主会话否定未合并的分支记录 ${target.id}；请先合并该分支记录。`);
    }
    const id = nextId(data.records, 'F');
    const rec = baseRecord({
      id, type: by === 'user' ? 'UserCorrection' : 'Rejected', key: null, statement: reason,
      status: by === 'user' ? 'confirmed' : 'rejected', author: by || 'user', origin: 'statement',
      supersedes: target.id, reason, branch: scope.branch, sessionId: scope.sessionId,
    });
    rec.history[0].reason = reason;
    if (deferred) rec.history[0].deferred = true;
    let affected = [];
    if (!deferred) {
      rejectTarget(target, reason, by, scope.sessionId, id);
      affected = markDependentsNeedsReview(data.records, target.id, { reason, sessionId: scope.sessionId, by, scope });
    }
    data.records.push(rec);
    saveFindings(ctx.attemptDir, data);
    if (!deferred) historyEntry(ctx.attemptDir, cur.data.id, target.id, 'rejected', { reason, by, supersededBy: id });
    else historyEntry(ctx.attemptDir, cur.data.id, id, 'deferred-rejection', { target: target.id, reason, by });
    historyEntry(ctx.attemptDir, cur.data.id, id, 'created', { type: rec.type, supersedes: target.id, deferred });
    appendTimelineEvent(ctx.attemptDir, cur.data.id, {
      type: 'finding.rejected',
      summary: deferred ? `分支 ${scope.branch} 记录对 ${target.id} 的否定（待合并）：${reason}（记录为 ${id}）` : `否定 ${target.id}：${reason}（记录为 ${id}）`,
      actor: by, sessionId: scope.sessionId, refs: [target.id, id], scope: scope.branch ? 'branch' : null,
    });
    touchAttempt(root, ctx.caseDir, ctx.attemptDir);
    const f = freshAttempt(root, cur.data.id, ctx.attemptMeta.id);
    return { case: f.case, attempt: f.attemptMeta, target, correction: rec, deferred, reviewRequired: affected };
  });
}

export async function confirmFinding(root, ref, findingId, { by = 'user', sessionId, attemptId } = {}) {
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    const { cur, ctx } = writeContext(root, hit, { attemptId, sessionId });
    const data = loadFindings(ctx.attemptDir, cur.data.id);
    const rec = findRecord(data.records || [], findingId);
    if (!rec) throw new Error(`找不到记录：${findingId}`);
    if (rec.status === 'rejected') throw new Error(`${rec.id} 已被否定，不能直接确认；请新建一条记录并引用它。`);
    const scope = branchScopeFor(ctx.attemptDir, cur.data.id, sessionId);
    if (!inScope(rec, scope)) throw new Error(`${rec.id} 属于尚未合并的分支 ${rec.branch}，不能在当前上下文确认；请先合并该分支记录。`);
    const wasNeedsReview = !!rec.needsReview;
    const now = nowIso();
    rec.status = 'confirmed';
    rec.needsReview = false;
    rec.needsReviewReasons = [];
    rec.updatedAt = now;
    rec.history.push({ ts: now, action: 'confirmed', by, sessionId: sessionId || process.env.DSH_SESSION_ID || null, reviewed: wasNeedsReview });
    saveFindings(ctx.attemptDir, data);
    historyEntry(ctx.attemptDir, cur.data.id, rec.id, 'confirmed', { by, reviewed: wasNeedsReview });
    appendTimelineEvent(ctx.attemptDir, cur.data.id, {
      type: 'finding.confirmed', summary: `确认 ${rec.id}：${rec.statement}${wasNeedsReview ? '（复核后确认）' : ''}`,
      actor: by, sessionId, scope: scope.branch ? 'branch' : null,
    });
    touchAttempt(root, ctx.caseDir, ctx.attemptDir);
    const f = freshAttempt(root, cur.data.id, ctx.attemptMeta.id);
    return { case: f.case, attempt: f.attemptMeta, record: rec };
  });
}

export async function updateFinding(root, ref, findingId, changes, { reason, sessionId, by = 'ai', attemptId } = {}) {
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    const { cur, ctx } = writeContext(root, hit, { attemptId, sessionId });
    const data = loadFindings(ctx.attemptDir, cur.data.id);
    const rec = findRecord(data.records || [], findingId);
    if (!rec) throw new Error(`找不到记录：${findingId}`);
    const scope = branchScopeFor(ctx.attemptDir, cur.data.id, sessionId);
    if (!inScope(rec, scope)) throw new Error(`${rec.id} 属于尚未合并的分支 ${rec.branch}，不能在当前上下文修改；请先合并该分支记录。`);
    const allowed = ['statement', 'key', 'confidence', 'tags', 'evidenceIds'];
    const diffs = [];
    for (const f of allowed) {
      if (changes[f] === undefined) continue;
      const oldVal = rec[f];
      let newVal = changes[f];
      if (f === 'evidenceIds') validateEvidenceRefs(data.records, newVal, '更新', scope);
      if (JSON.stringify(oldVal) === JSON.stringify(newVal)) continue;
      rec[f] = newVal;
      diffs.push({ field: f, old: oldVal, new: newVal });
    }
    if (!diffs.length) return { case: cur, attempt: ctx.attemptMeta, record: rec, diffs };
    if (reason) rec.reason = reason;
    rec.updatedAt = nowIso();
    rec.updatedBySession = sessionId || process.env.DSH_SESSION_ID || null;
    rec.history.push({ ts: nowIso(), action: 'updated', diffs, reason: reason || null, by, sessionId: rec.updatedBySession });
    saveFindings(ctx.attemptDir, data);
    historyEntry(ctx.attemptDir, cur.data.id, rec.id, 'updated', { diffs, reason: reason || null });
    appendTimelineEvent(ctx.attemptDir, cur.data.id, {
      type: 'finding.updated', summary: `更新 ${rec.id}：${diffs.map((d) => d.field).join('、')}`, actor: by, sessionId, refs: [rec.id], scope: scope.branch ? 'branch' : null,
    });
    touchAttempt(root, ctx.caseDir, ctx.attemptDir);
    const f = freshAttempt(root, cur.data.id, ctx.attemptMeta.id);
    return { case: f.case, attempt: f.attemptMeta, record: rec, diffs };
  });
}

export function listFindings(root, ref, { type, status, includeBranch = false, branchSession = null, attemptId, sessionId } = {}) {
  const ctx = resolveAttemptContext(root, ref, { attemptId, sessionId });
  const data = loadFindings(ctx.attemptDir, ctx.caseData.id);
  let recs = data.records || [];
  if (branchSession) recs = recs.filter((r) => r.branch === branchSession);
  else if (!includeBranch) recs = recs.filter(isMainScoped);
  if (type) { const t = normalizeType(type); recs = recs.filter((r) => r.type === t); }
  if (status) recs = recs.filter((r) => r.status === status);
  return { case: ctx.case, attempt: ctx.attemptMeta, records: recs };
}

export function showFinding(root, ref, findingId, { attemptId, sessionId } = {}) {
  const ctx = resolveAttemptContext(root, ref, { attemptId, sessionId });
  const data = loadFindings(ctx.attemptDir, ctx.caseData.id);
  const rec = findRecord(data.records || [], findingId);
  if (!rec) throw new Error(`找不到记录：${findingId}`);
  return { case: ctx.case, attempt: ctx.attemptMeta, record: rec };
}

export function getConflicts(root, ref, { attemptId, sessionId } = {}) {
  const ctx = resolveAttemptContext(root, ref, { attemptId, sessionId });
  const data = loadFindings(ctx.attemptDir, ctx.caseData.id);
  return { case: ctx.case, attempt: ctx.attemptMeta, conflicts: conflictGroups(data.records || []) };
}

export async function mergeBranchFindings(root, ref, { fromSession, ids, sessionId, attemptId } = {}) {
  if (!fromSession) throw new Error('缺少 --from（分支会话 ID）');
  if (!ids || !ids.length) throw new Error('缺少要合并的记录 ID（--ids F-0001,F-0002）');
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    const { cur, ctx } = writeContext(root, hit, { attemptId, sessionId });
    const data = loadFindings(ctx.attemptDir, cur.data.id);
    const merged = [];
    const skipped = [];
    const appliedRejections = [];
    const affected = [];
    const now = nowIso();
    for (const id of ids) {
      const rec = findRecord(data.records || [], id);
      if (!rec) { skipped.push({ id, reason: '不存在' }); continue; }
      if (!rec.branch) { skipped.push({ id, reason: '不在分支范围内' }); continue; }
      if (rec.branch !== fromSession) { skipped.push({ id, reason: `属于其他分支 ${rec.branch}` }); continue; }
      if (rec.merged) { skipped.push({ id, reason: '已合并' }); continue; }
      rec.merged = true;
      rec.mergedAt = now;
      rec.mergedBySession = sessionId || process.env.DSH_SESSION_ID || null;
      rec.updatedAt = now;
      rec.history.push({ ts: now, action: 'merged', fromSession, by: 'user', sessionId: rec.mergedBySession });
      merged.push(rec.id);
      historyEntry(ctx.attemptDir, cur.data.id, rec.id, 'merged', { fromSession });
      if (rec.supersedes && rec.type !== 'Evidence') {
        const target = findRecord(data.records, rec.supersedes);
        if (target && target.type !== 'Evidence' && target.status !== 'rejected') {
          const reason = rec.reason || rec.statement;
          rejectTarget(target, reason, 'user', rec.mergedBySession, rec.id);
          historyEntry(ctx.attemptDir, cur.data.id, target.id, 'rejected', { reason, by: 'user', supersededBy: rec.id, fromMerge: rec.id });
          appliedRejections.push({ target: target.id, by: rec.id });
          affected.push(...markDependentsNeedsReview(data.records, target.id, {
            reason: `上游 ${target.id} 被否定（来自分支 ${fromSession} 的 ${rec.id}）`, sessionId: rec.mergedBySession, by: 'user', scope: { sessionId: rec.mergedBySession, branch: null },
          }));
        }
      }
    }
    if (merged.length) {
      saveFindings(ctx.attemptDir, data);
      appendTimelineEvent(ctx.attemptDir, cur.data.id, {
        type: 'finding.merged',
        summary: `从分支 ${fromSession} 合并 ${merged.join('、')}${appliedRejections.length ? `；应用否定 ${appliedRejections.map((x) => `${x.by}→${x.target}`).join('、')}` : ''}`,
        actor: 'user', sessionId,
      });
      touchAttempt(root, ctx.caseDir, ctx.attemptDir);
      const f = freshAttempt(root, cur.data.id, ctx.attemptMeta.id);
      return { case: f.case, attempt: f.attemptMeta, merged, skipped, appliedRejections, reviewRequired: [...new Set(affected)] };
    }
    return { case: cur, attempt: ctx.attemptMeta, merged, skipped, appliedRejections, reviewRequired: [] };
  });
}

export function findingLine(r) {
  const ev = (r.evidenceIds || []).length ? ` ← ${r.evidenceIds.join(',')}` : '';
  const br = r.branch && !r.merged ? ` [branch:${r.branch}]` : '';
  const nr = r.needsReview ? ' [待复核]' : '';
  return `${r.id} [${r.type}/${r.status}]${nr} ${r.statement}${ev}${br}`;
}

// 独立尝试（attempt）、会话绑定、笔记与旧结构（平铺 v1）无损迁移。
// 目录：
//   cases/<比赛>/<题目>/case.json        共享元数据 + attachments/（共享原始附件）
//   cases/<比赛>/<题目>/attempts/<att-id>/
//     attempt.json progress.* findings.* timeline.jsonl sessions.json writeup.md
//     evidence/ notes/ scripts/（attachments 为指向共享 attachments 的目录联接）
// 旧结构（无 attempts/）以虚拟 attempt "att-0001" 读取；首次写入前无损迁移。
import fs from 'node:fs';
import path from 'node:path';
import {
  SCHEMA_VERSION, nowIso, ensureDir, safeName, readJson, writeJsonAtomic, writeTextAtomic,
  relPosix, isInside, randomHex, shortTime,
} from './io.mjs';
import { withLock } from './lock.mjs';
import {
  scanCases, resolveCase, saveCaseData, touchCase, generateCaseId, casesRoot, CASE_STATUSES,
} from './cases.mjs';
import {
  defaultProgress, saveProgress, progressFile, progressMdFile, findingsFile, timelineFile, sessionsFile,
  appendTimelineEvent, refreshProgress, loadSessions,
} from './progress.mjs';

export const LEGACY_ATTEMPT_ID = 'att-0001';
export const ATTEMPT_SCHEMA_VERSION = 1;
export const ATTEMPT_STATUSES = ['active', 'paused', 'solved', 'abandoned'];
export const ATTEMPT_MODES = ['main', 'redo', 'blank'];

export function attemptsDir(caseDir) { return path.join(caseDir, 'attempts'); }
export function attemptDirPath(caseDir, attemptId) { return path.join(caseDir, 'attempts', attemptId); }

export function hasAttemptsLayout(caseDir) {
  const dir = attemptsDir(caseDir);
  if (!fs.existsSync(dir)) return false;
  try { return fs.readdirSync(dir, { withFileTypes: true }).some((e) => e.isDirectory() && fs.existsSync(path.join(dir, e.name, 'attempt.json'))); }
  catch { return false; }
}

export function legacyAttemptMeta(caseData) {
  const st = caseData.status === 'archived' ? 'abandoned'
    : (ATTEMPT_STATUSES.includes(caseData.status) ? caseData.status : 'active');
  return {
    schemaVersion: ATTEMPT_SCHEMA_VERSION,
    id: LEGACY_ATTEMPT_ID,
    caseId: caseData.id,
    label: '默认尝试',
    mode: 'main',
    isolation: 'normal',
    status: st,
    createdAt: caseData.createdAt,
    updatedAt: caseData.updatedAt,
    baselineAttemptId: null,
    notes: Array.isArray(caseData.notes) ? caseData.notes : [],
    legacy: true,
  };
}

/** 列出某题目的所有尝试（旧平铺结构返回一个虚拟 att-0001）。 */
export function listAttempts(root, caseHit) {
  const caseDir = caseHit.dir;
  const caseData = caseHit.data;
  const dir = attemptsDir(caseDir);
  const out = [];
  if (fs.existsSync(dir)) {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!e.isDirectory()) continue;
      const ad = path.join(dir, e.name);
      const meta = readJson(path.join(ad, 'attempt.json'), null);
      if (!meta || !meta.id) continue;
      out.push({ meta, dir: ad, legacy: false });
    }
  }
  if (out.length) {
    out.sort((a, b) => String(a.meta.createdAt || '').localeCompare(String(b.meta.createdAt || '')) || String(a.meta.id).localeCompare(String(b.meta.id)));
    return out;
  }
  return [{ meta: legacyAttemptMeta(caseData), dir: caseDir, legacy: true }];
}

export function findAttempt(attempts, ref) {
  if (!ref) return null;
  const q = String(ref).trim().toLowerCase();
  return attempts.find((a) => String(a.meta.id).toLowerCase() === q)
    || attempts.find((a) => String(a.meta.label || '').toLowerCase() === q)
    || null;
}

export function defaultAttempt(attempts, caseData) {
  if (caseData.defaultAttemptId) {
    const hit = attempts.find((a) => a.meta.id === caseData.defaultAttemptId);
    if (hit) return hit;
  }
  return attempts.find((a) => a.meta.mode === 'main') || attempts[0];
}

export function findSessionBindingInAttempts(attempts, caseId, sessionId) {
  if (!sessionId) return null;
  let found = null;
  for (const a of attempts) {
    const sessions = loadSessions(a.dir, caseId);
    const entry = (sessions.sessions || []).find((s) => s.sessionId === sessionId);
    if (entry && (!found || String(entry.lastActiveAt || '').localeCompare(String(found.entry.lastActiveAt || '')) > 0)) {
      found = { attempt: a, entry, sessions };
    }
  }
  return found;
}

/** 解析「题目 + 尝试」上下文（只读可用；不迁移旧结构）。 */
export function resolveAttemptContext(root, ref, { attemptId, sessionId, requireBound = false } = {}) {
  const caseHit = resolveCase(root, ref);
  // 空白尝试强制隔离：绑定到 blank 尝试的会话不能读写其他题目/其他尝试（在数据层拒绝，不只依赖提示词）
  if (sessionId) {
    const bindings = currentSessionBindings(root, sessionId);
    const blank = bindings.find((b) => b.attempt && b.attempt.meta.isolation === 'blank');
    if (blank) {
      if (caseHit.data.id !== blank.case.data.id) {
        throw new Error(`空白评测隔离：当前会话处于空白尝试 ${blank.attempt.meta.id}（题目 ${blank.case.data.id}），不能访问其他题目。`);
      }
      if (attemptId && String(attemptId).toLowerCase() !== String(blank.attempt.meta.id).toLowerCase()) {
        throw new Error(`空白评测隔离：当前会话处于空白尝试 ${blank.attempt.meta.id}，不能访问其他尝试 ${attemptId}。`);
      }
    }
  }
  const attempts = listAttempts(root, caseHit);
  const binding = sessionId ? findSessionBindingInAttempts(attempts, caseHit.data.id, sessionId) : null;
  let aid = attemptId;
  if (!aid && binding) aid = binding.attempt.meta.id;
  if (!aid) aid = defaultAttempt(attempts, caseHit.data).meta.id;
  const attempt = findAttempt(attempts, aid);
  if (!attempt) {
    throw new Error(`找不到尝试：${aid}。可用：${attempts.map((a) => `${a.meta.id}(${a.meta.label})`).join(', ')}`);
  }
  if (requireBound && !binding) throw new Error(`当前会话${sessionId ? ` ${sessionId} ` : ''}尚未关联到题目的任何尝试`);
  return {
    case: caseHit,
    caseDir: caseHit.dir,
    caseData: caseHit.data,
    attempt,
    attemptDir: attempt.dir,
    attemptMeta: attempt.meta,
    sessionId: sessionId || null,
    binding,
  };
}

/** 会话 → 题目/尝试 的所有绑定（用于 case current / bridge 上下文）。 */
export function currentSessionBindings(root, sessionId) {
  if (!sessionId) return [];
  const { cases } = scanCases(root);
  const out = [];
  for (const c of cases) {
    const attempts = listAttempts(root, c);
    for (const a of attempts) {
      const sessions = loadSessions(a.dir, c.data.id);
      const entry = (sessions.sessions || []).find((x) => x.sessionId === sessionId);
      if (entry) out.push({ case: c, caseDir: c.dir, attempt: a, attemptDir: a.dir, entry });
    }
  }
  return out.sort((a, b) => String(b.entry.lastActiveAt || '').localeCompare(String(a.entry.lastActiveAt || '')));
}

export function currentSessionCases(root, sessionId) {
  return currentSessionBindings(root, sessionId).map((b) => ({ case: b.case, attempt: b.attempt, entry: b.entry }));
}

export function ensureAttachmentsLink(caseDir, attemptDir) {
  const attDir = path.join(caseDir, 'attachments');
  ensureDir(attDir);
  if (path.resolve(attemptDir) === path.resolve(caseDir)) return;
  const link = path.join(attemptDir, 'attachments');
  if (fs.existsSync(link)) return;
  ensureDir(attemptDir);
  try {
    fs.symlinkSync(path.resolve(attDir), link, process.platform === 'win32' ? 'junction' : 'dir');
  } catch { /* 无法创建联接时仍可运行；共享附件经 case 根目录访问 */ }
}

export function touchAttempt(root, caseDir, attemptDir) {
  try {
    if (path.resolve(caseDir) !== path.resolve(attemptDir)) {
      const f = path.join(attemptDir, 'attempt.json');
      const meta = readJson(f, null);
      if (meta) { meta.updatedAt = nowIso(); writeJsonAtomic(f, meta); }
    }
    touchCase(root, caseDir);
  } catch { /* ignore */ }
}

function initAttemptFiles(root, caseDir, caseData, meta) {
  const dir = attemptDirPath(caseDir, meta.id);
  ensureDir(dir);
  for (const d of ['evidence', 'notes', 'scripts']) ensureDir(path.join(dir, d));
  ensureAttachmentsLink(caseDir, dir);
  writeJsonAtomic(path.join(dir, 'attempt.json'), meta);
  saveProgress(dir, defaultProgress(caseData.id));
  writeJsonAtomic(findingsFile(dir), { schemaVersion: SCHEMA_VERSION, caseId: caseData.id, updatedAt: nowIso(), records: [] });
  writeTextAtomic(path.join(dir, 'findings-history.jsonl'), '');
  writeTextAtomic(timelineFile(dir), '');
  writeJsonAtomic(sessionsFile(dir), { schemaVersion: SCHEMA_VERSION, caseId: caseData.id, updatedAt: nowIso(), primary: null, sessions: [] });
  writeTextAtomic(path.join(dir, 'writeup.md'), `---\ntitle: ${JSON.stringify(caseData.title)}\ncase_id: ${JSON.stringify(caseData.id)}\nattempt_id: ${JSON.stringify(meta.id)}\nstatus: "placeholder"\n---\n\n# ${caseData.title}\n\n（题解尚未生成。需要整理时再说一声。）\n`);
  appendTimelineEvent(dir, caseData.id, {
    type: 'attempt.created',
    summary: `创建尝试 ${meta.id}（${meta.label}，mode=${meta.mode}${meta.isolation === 'blank' ? '，空白隔离' : ''}）`,
    actor: 'user',
    sessionId: process.env.DSH_SESSION_ID || null,
  });
  refreshProgress(root, dir, caseData, meta);
  return dir;
}

/** 新建题目：创建 case + 默认尝试 att-0001（schema v2）。 */
export async function newCase(root, { title, competition, tags = [], status, aliases = [] } = {}) {
  const { loadConfig } = await import('./config.mjs');
  const cfg = loadConfig(root);
  const cleanTitle = String(title ?? '').trim();
  if (!cleanTitle) throw new Error('缺少题目名称（--title）');
  const cleanComp = String(competition ?? '').trim() || cfg.cases.defaultCompetition || '未分类';
  const st = status || cfg.cases.defaultStatus || 'active';
  if (!CASE_STATUSES.includes(st)) throw new Error(`未知状态：${st}（可选：${CASE_STATUSES.join(', ')}）`);
  return withLock(root, 'case-create', async () => {
    const id = generateCaseId(root);
    const compDir = path.join(casesRoot(root), safeName(cleanComp, 60));
    const titleSafe = safeName(cleanTitle, 80);
    let dir = path.join(compDir, titleSafe);
    let n = 2;
    while (fs.existsSync(dir) && !(fs.statSync(dir).isDirectory() && fs.readdirSync(dir).length === 0)) {
      dir = path.join(compDir, `${titleSafe}-${n++}`);
    }
    ensureDir(dir);
    ensureDir(path.join(dir, 'attachments'));
    const now = nowIso();
    const data = {
      schemaVersion: 2,
      id,
      title: cleanTitle,
      competition: cleanComp,
      status: st,
      tags: [...new Set(tags.map((t) => String(t).trim()).filter(Boolean))],
      aliases: [...new Set(aliases.map(String))],
      createdAt: now,
      updatedAt: now,
      archivedAt: null,
      attachments: [],
      attempts: [LEGACY_ATTEMPT_ID],
      defaultAttemptId: LEGACY_ATTEMPT_ID,
    };
    writeJsonAtomic(path.join(dir, 'case.json'), data);
    const meta = {
      schemaVersion: ATTEMPT_SCHEMA_VERSION, id: LEGACY_ATTEMPT_ID, caseId: id,
      label: '主尝试', mode: 'main', isolation: 'normal', status: st,
      createdAt: now, updatedAt: now, baselineAttemptId: null, notes: [],
    };
    initAttemptFiles(root, dir, data, meta);
    const adir = attemptDirPath(dir, LEGACY_ATTEMPT_ID);
    appendTimelineEvent(adir, id, { type: 'case.created', summary: `新建题目「${cleanTitle}」（${cleanComp}）`, actor: 'user', sessionId: process.env.DSH_SESSION_ID || null });
    refreshProgress(root, adir, data, meta);
    return { dir, data, rel: relPosix(root, dir) };
  });
}

/** 在已持有 case 锁的前提下，把平铺旧结构无损迁移到 attempts/att-0001。 */
export function ensureAttemptsLayoutLocked(root, caseHit) {
  const caseDir = caseHit.dir;
  let caseData = caseHit.data;
  const layoutExists = hasAttemptsLayout(caseDir);
  const hasLayout = caseData.schemaVersion >= 2 && Array.isArray(caseData.attempts) && layoutExists;
  if (hasLayout) return { caseHit, migrated: false };
  if (layoutExists) {
    // 仅 case.json 元数据缺失/过期（如手工删了 schemaVersion），不改动尝试目录里的数据
    const ids = fs.readdirSync(attemptsDir(caseDir), { withFileTypes: true })
      .filter((e) => e.isDirectory() && fs.existsSync(path.join(attemptsDir(caseDir), e.name, 'attempt.json')))
      .map((e) => e.name).sort();
    caseData.schemaVersion = 2;
    caseData.attempts = ids;
    if (!caseData.defaultAttemptId || !ids.includes(caseData.defaultAttemptId)) caseData.defaultAttemptId = ids[0] || null;
    delete caseData.notes;
    writeJsonAtomic(path.join(caseDir, 'case.json'), caseData);
    const freshCase = resolveCase(root, caseData.id);
    const attempts = listAttempts(root, freshCase);
    return { caseHit: freshCase, attempt: findAttempt(attempts, caseData.defaultAttemptId) || attempts[0], migrated: true, metadataOnly: true };
  }
  const legacyMeta = legacyAttemptMeta(caseData);
  const targetDir = attemptDirPath(caseDir, LEGACY_ATTEMPT_ID);
  ensureDir(targetDir);
  for (const d of ['evidence', 'notes', 'scripts']) ensureDir(path.join(targetDir, d));
  const items = ['progress.json', 'progress.md', 'findings.json', 'findings-history.jsonl', 'timeline.jsonl', 'sessions.json', 'writeup.md'];
  for (const f of items) {
    const src = path.join(caseDir, f);
    const dst = path.join(targetDir, f);
    if (fs.existsSync(src)) { fs.copyFileSync(src, dst); }
  }
  for (const sub of ['evidence', 'notes', 'scripts']) {
    const src = path.join(caseDir, sub);
    if (fs.existsSync(src)) { fs.cpSync(src, path.join(targetDir, sub), { recursive: true, force: true }); }
  }
  ensureDir(path.join(caseDir, 'attachments'));
  ensureAttachmentsLink(caseDir, targetDir);
  writeJsonAtomic(path.join(targetDir, 'attempt.json'), legacyMeta);
  // 提交：先更新 case.json
  const migrated = {
    ...caseData,
    schemaVersion: 2,
    attempts: [LEGACY_ATTEMPT_ID],
    defaultAttemptId: LEGACY_ATTEMPT_ID,
  };
  delete migrated.notes;
  writeJsonAtomic(path.join(caseDir, 'case.json'), migrated);
  // 清理旧的平铺副本（已复制成功并提交后）
  for (const f of items) { try { fs.rmSync(path.join(caseDir, f), { force: true }); } catch { /* ignore */ } }
  for (const sub of ['evidence', 'notes', 'scripts']) { try { fs.rmSync(path.join(caseDir, sub), { recursive: true, force: true }); } catch { /* ignore */ } }
  const freshCase = resolveCase(root, caseData.id);
  const attempts = listAttempts(root, freshCase);
  const attempt = findAttempt(attempts, LEGACY_ATTEMPT_ID);
  return { caseHit: freshCase, attempt, migrated: true };
}

/** 对外：迁移某题旧结构（加锁）。 */
export async function migrateCaseLayout(root, ref) {
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    const cur = resolveCase(root, hit.data.id);
    return ensureAttemptsLayoutLocked(root, cur);
  });
}

/** 内部：写操作前保证已迁移到 attempts 布局，并返回新上下文。 */
function ensureLayoutInLock(root, caseId) {
  const cur = resolveCase(root, caseId);
  const r = ensureAttemptsLayoutLocked(root, cur);
  return r.caseHit;
}

function nextAttemptId(attempts) {
  const nums = attempts.map((a) => { const m = /^att-(\d+)$/.exec(a.meta.id || ''); return m ? Number(m[1]) : 0; });
  const n = Math.max(0, ...nums) + 1;
  return `att-${String(n).padStart(4, '0')}`;
}

async function linkSessionLocked(root, caseId, { attemptId, sessionId, label, role, parentSessionId = null, topic = null } = {}) {
  const caseHit = ensureLayoutInLock(root, caseId);
  const caseData = caseHit.data;
  const attempts = listAttempts(root, caseHit);
  const sid = sessionId || process.env.DSH_SESSION_ID;
  if (!sid) throw new Error('缺少会话 ID（--session 或环境变量 DSH_SESSION_ID）');
  if (role !== undefined && !['main', 'branch', 'discussion'].includes(role)) throw new Error(`未知会话角色：${role}`);
  // 空白尝试隔离：处于 blank 尝试的会话不能切换/关联到其他题目或其他尝试
  const globalBindings = currentSessionBindings(root, sid);
  const blankBinding = globalBindings.find((b) => b.attempt.meta.isolation === 'blank');
  if (blankBinding) {
    if (blankBinding.case.data.id !== caseData.id) throw new Error(`空白评测隔离：当前会话处于空白尝试 ${blankBinding.attempt.meta.id}，不能关联其他题目。`);
    if (attemptId && String(attemptId).toLowerCase() !== String(blankBinding.attempt.meta.id).toLowerCase()) {
      throw new Error(`空白评测隔离：当前会话处于空白尝试 ${blankBinding.attempt.meta.id}，不能切换到其他尝试 ${attemptId}。`);
    }
  }
  const binding = findSessionBindingInAttempts(attempts, caseData.id, sid);
  let attempt = attemptId ? findAttempt(attempts, attemptId) : (binding ? binding.attempt : defaultAttempt(attempts, caseData));
  if (!attempt) throw new Error(`找不到尝试：${attemptId}`);
  // 同一题目内一个会话只绑定一个尝试：显式切换时从旧尝试移除
  if (binding && binding.attempt.meta.id !== attempt.meta.id) {
    const oldSessions = loadSessions(binding.attempt.dir, caseData.id);
    oldSessions.sessions = (oldSessions.sessions || []).filter((s) => s.sessionId !== sid);
    oldSessions.updatedAt = nowIso();
    writeJsonAtomic(sessionsFile(binding.attempt.dir), oldSessions);
  }
  const sessions = loadSessions(attempt.dir, caseData.id);
  const now = nowIso();
  let entry = (sessions.sessions || []).find((s) => s.sessionId === sid);
  let changed = false;
  if (!entry) {
    const newRole = role || 'main';
    entry = {
      sessionId: sid, role: newRole,
      label: label || topic || (newRole === 'branch' ? '未命名分支' : newRole === 'discussion' ? '讨论' : '主会话'),
      topic: topic || null,
      parentSessionId: parentSessionId || sessions.primary || null,
      createdAt: now, lastActiveAt: now,
    };
    sessions.sessions.push(entry);
    if (newRole === 'main' && !sessions.primary) sessions.primary = sid;
    changed = true;
  } else {
    entry.lastActiveAt = now;
    if (label !== undefined || topic !== undefined) {
      const nl = label || topic || entry.label;
      if (nl !== entry.label) { entry.label = nl; changed = true; }
    }
    if (parentSessionId && parentSessionId !== entry.parentSessionId) { entry.parentSessionId = parentSessionId; changed = true; }
    if (role !== undefined && role !== entry.role) { entry.role = role; changed = true; }
  }
  sessions.updatedAt = now;
  writeJsonAtomic(sessionsFile(attempt.dir), sessions);
  touchAttempt(root, caseHit.dir, attempt.dir);
  if (changed || role === 'branch') {
    const isBranch = entry.role === 'branch';
    appendTimelineEvent(attempt.dir, caseData.id, {
      type: isBranch ? 'branch.linked' : 'session.linked',
      summary: isBranch ? `关联讨论分支：${entry.label}（${sid}）` : `关联会话：${sid} → ${attempt.meta.id}`,
      actor: 'user', sessionId: sid,
    });
  }
  const freshCase = resolveCase(root, caseId);
  const freshAttempts = listAttempts(root, freshCase);
  const freshAttempt = findAttempt(freshAttempts, attempt.meta.id);
  refreshProgress(root, freshAttempt.dir, freshCase.data, freshAttempt.meta);
  return { case: freshCase, attempt: freshAttempt, attemptDir: freshAttempt.dir, entry, sessions };
}

export async function linkSession(root, ref, opts = {}) {
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => linkSessionLocked(root, hit.data.id, opts));
}

/** 新建独立尝试：mode=redo（独立重做）或 blank（空白评测）。 */
export async function newAttempt(root, ref, { mode = 'redo', label, sessionId, attemptId } = {}) {
  if (!['redo', 'blank'].includes(mode)) throw new Error('attempt new 的 --mode 只能是 redo 或 blank');
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    const caseHit = ensureLayoutInLock(root, hit.data.id);
    const caseData = caseHit.data;
    const sid = sessionId || process.env.DSH_SESSION_ID;
    if (!sid) throw new Error('独立重做/空白评测需要新的 Harness 会话：请提供 --session 或在 Harness 会话中使用');
    const existingBindings = currentSessionBindings(root, sid);
    if (existingBindings.length) {
      const b = existingBindings[0];
      throw new Error(`该会话 ${sid} 已关联 ${b.case.data.competition}/${b.case.data.title} 的尝试 ${b.attempt.meta.id}；独立重做/空白评测必须使用新的 Harness 会话。`);
    }
    const attempts = listAttempts(root, caseHit);
    const id = nextAttemptId(attempts);
    if (attempts.some((a) => a.meta.id === id)) throw new Error(`尝试 ID 冲突：${id}`);
    const now = nowIso();
    const meta = {
      schemaVersion: ATTEMPT_SCHEMA_VERSION, id, caseId: caseData.id,
      label: String(label || '').trim() || (mode === 'blank' ? '空白评测' : '独立重做'),
      mode, isolation: mode === 'blank' ? 'blank' : 'normal',
      status: 'active', createdAt: now, updatedAt: now, baselineAttemptId: null, notes: [],
    };
    initAttemptFiles(root, caseHit.dir, caseData, meta);
    caseData.attempts = [...(caseData.attempts || []), id];
    saveCaseData(caseHit, caseData);
    // 绑定新会话到新尝试
    const linked = await linkSessionLocked(root, caseData.id, { sessionId: sid, attemptId: id, role: 'main' });
    return linked;
  });
}

/** 笔记（按尝试隔离；分支会话创建的笔记带 branch，不默认进入主范围）。 */
export async function addNote(root, ref, { title, body, sessionId, attemptId } = {}) {
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    const caseHit = ensureLayoutInLock(root, hit.data.id);
    const caseData = caseHit.data;
    const sid = sessionId || process.env.DSH_SESSION_ID || null;
    const attempts = listAttempts(root, caseHit);
    const binding = sid ? findSessionBindingInAttempts(attempts, caseData.id, sid) : null;
    const aid = attemptId || (binding ? binding.attempt.meta.id : defaultAttempt(attempts, caseData).meta.id);
    const attempt = findAttempt(attempts, aid);
    if (!attempt) throw new Error(`找不到尝试：${aid}`);
    let branch = null;
    if (sid) {
      const s = loadSessions(attempt.dir, caseData.id);
      const entry = (s.sessions || []).find((x) => x.sessionId === sid);
      if (entry && entry.role === 'branch') branch = sid;
    }
    const meta = attempt.meta;
    const cleanTitle = String(title || '').trim() || '未命名笔记';
    const now = nowIso();
    const stamp = now.replace(/[-:]/g, '').replace(/\.\d+Z$/, '');
    const baseName = `${stamp}-${safeName(cleanTitle, 40)}`;
    let name = `${baseName}.md`;
    let n = 2;
    while (fs.existsSync(path.join(attempt.dir, 'notes', name))) name = `${baseName}-${n++}.md`;
    const rel = `notes/${name}`;
    const file = path.join(attempt.dir, rel);
    const entry = {
      file: rel, title: cleanTitle, createdAt: now, attemptId: meta.id,
      ...(branch ? { branch, merged: false } : {}),
    };
    writeTextAtomic(file, `---\ntitle: ${JSON.stringify(cleanTitle)}\ncase_id: ${JSON.stringify(caseData.id)}\nattempt_id: ${JSON.stringify(meta.id)}\ncreatedAt: ${JSON.stringify(now)}\n${branch ? 'branch: ' + JSON.stringify(branch) + '\n' : ''}---\n\n${String(body || '').trim()}\n`);
    meta.notes = meta.notes || [];
    meta.notes.push(entry);
    try {
      meta.updatedAt = now;
      writeJsonAtomic(path.join(attempt.dir, 'attempt.json'), meta);
    } catch (e) {
      try { fs.rmSync(file, { force: true }); } catch { /* ignore */ }
      throw e;
    }
    appendTimelineEvent(attempt.dir, caseData.id, { type: 'note.added', summary: `新增笔记：${cleanTitle}`, actor: 'ai', sessionId: sid, scope: branch ? 'branch' : null });
    touchAttempt(root, caseHit.dir, attempt.dir);
    const freshCase = resolveCase(root, caseData.id);
    const freshAttempt = findAttempt(listAttempts(root, freshCase), meta.id);
    refreshProgress(root, freshAttempt.dir, freshCase.data, freshAttempt.meta);
    return { case: freshCase, attempt: freshAttempt, file, rel, branch };
  });
}

export async function setAttemptStatus(root, ref, { attemptId, status, sessionId } = {}) {
  if (!ATTEMPT_STATUSES.includes(status)) throw new Error(`未知尝试状态：${status}（可选：${ATTEMPT_STATUSES.join(', ')}）`);
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    const caseHit = ensureLayoutInLock(root, hit.data.id);
    const ctx = resolveAttemptContext(root, hit.data.id, { attemptId, sessionId });
    const attempts = listAttempts(root, caseHit);
    const attempt = attemptId ? findAttempt(attempts, attemptId) : ctx.attempt;
    if (!attempt) throw new Error(`找不到尝试：${attemptId}`);
    const meta = attempt.meta;
    const old = meta.status;
    meta.status = status;
    meta.updatedAt = nowIso();
    writeJsonAtomic(path.join(attempt.dir, 'attempt.json'), meta);
    appendTimelineEvent(attempt.dir, caseHit.data.id, { type: 'attempt.status', summary: `尝试状态：${old} → ${status}`, actor: 'user', sessionId });
    touchAttempt(root, caseHit.dir, attempt.dir);
    const freshCase = resolveCase(root, hit.data.id);
    const freshAttempt = findAttempt(listAttempts(root, freshCase), meta.id);
    refreshProgress(root, freshAttempt.dir, freshCase.data, freshAttempt.meta);
    return { case: freshCase, attempt: freshAttempt };
  });
}

export async function renameAttempt(root, ref, { attemptId, label } = {}) {
  const clean = String(label ?? '').trim();
  if (!clean) throw new Error('尝试名称不能为空');
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    const caseHit = ensureLayoutInLock(root, hit.data.id);
    const attempts = listAttempts(root, caseHit);
    const attempt = findAttempt(attempts, attemptId);
    if (!attempt) throw new Error(`找不到尝试：${attemptId}`);
    const meta = attempt.meta;
    meta.label = clean;
    meta.updatedAt = nowIso();
    writeJsonAtomic(path.join(attempt.dir, 'attempt.json'), meta);
    touchAttempt(root, caseHit.dir, attempt.dir);
    return { case: caseHit, attempt: { ...attempt, meta } };
  });
}

/** 列表：题目 + 尝试概览（只读）。 */
export function listAttemptsWithSessions(root, ref, sessionId) {
  const caseHit = resolveCase(root, ref);
  const attempts = listAttempts(root, caseHit);
  return attempts.map((a) => {
    const sessions = loadSessions(a.dir, caseHit.data.id);
    return {
      ...a.meta,
      dir: relPosix(root, a.dir),
      sessionIds: (sessions.sessions || []).map((s) => s.sessionId),
      bound: !!(sessionId && (sessions.sessions || []).some((s) => s.sessionId === sessionId)),
    };
  });
}

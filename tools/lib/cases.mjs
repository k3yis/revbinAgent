// 题目档案（case）：共享元数据、共享附件、题目状态、旧档案导入列表。
// 独立尝试/会话/笔记在 attempts.mjs；每个尝试拥有自己的 progress/findings/timeline/sessions/writeup。
import fs from 'node:fs';
import path from 'node:path';
import {
  nowIso, ensureDir, safeName, readJson, writeJsonAtomic, relPosix, shortTime, randomHex,
} from './io.mjs';
import { withLock } from './lock.mjs';
import { refreshProgress, loadProgress } from './progress.mjs';

export const CASE_SCHEMA_VERSION = 2;
export const CASE_STATUSES = ['active', 'paused', 'solved', 'archived'];

export function casesRoot(root) { return path.join(root, 'cases'); }
export function indexFile(root) { return path.join(root, 'index', 'cases.json'); }

export function generateCaseId(root) {
  const d = new Date();
  const stamp = `${d.getUTCFullYear()}${String(d.getUTCMonth() + 1).padStart(2, '0')}${String(d.getUTCDate()).padStart(2, '0')}`;
  for (let i = 0; i < 20; i++) {
    const id = `c${stamp}-${randomHex(3)}`;
    if (!scanCases(root).cases.some((c) => c.data.id === id)) return id;
  }
  throw new Error('无法生成唯一题目 ID');
}

/** 扫描 cases/ 下所有 case.json，不进入 case 目录内部。 */
export function scanCases(root) {
  const base = casesRoot(root);
  const out = [];
  const errors = [];
  if (!fs.existsSync(base)) return { cases: out, errors };
  const walk = (dir, depth) => {
    if (depth > 4) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { errors.push({ dir, error: e.message }); return; }
    if (entries.some((e) => e.isFile() && e.name === 'case.json')) {
      try {
        const data = readJson(path.join(dir, 'case.json'));
        if (!data || !data.id) throw new Error('case.json 缺少 id');
        out.push({ dir, data, rel: relPosix(root, dir) });
      } catch (e) { errors.push({ dir, error: e.message }); }
      return;
    }
    for (const e of entries) {
      if (!e.isDirectory()) continue;
      if (['attachments', 'evidence', 'notes', 'scripts', 'attempts', 'runs'].includes(e.name) || e.name.startsWith('.')) continue;
      walk(path.join(dir, e.name), depth + 1);
    }
  };
  walk(base, 0);
  return { cases: out, errors };
}

function attemptSummaries(c, d) {
  const dir = path.join(c.dir, 'attempts');
  const out = [];
  if (fs.existsSync(dir)) {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!e.isDirectory()) continue;
      const ad = path.join(dir, e.name);
      const meta = readJson(path.join(ad, 'attempt.json'), null);
      if (!meta) continue;
      const sess = readJson(path.join(ad, 'sessions.json'), { sessions: [] });
      out.push({
        id: meta.id, label: meta.label, mode: meta.mode, isolation: meta.isolation, status: meta.status,
        createdAt: meta.createdAt, updatedAt: meta.updatedAt,
        sessionIds: (sess.sessions || []).map((s) => s.sessionId),
      });
    }
  } else {
    const sess = readJson(path.join(c.dir, 'sessions.json'), { sessions: [] });
    out.push({ id: 'att-0001', label: '默认尝试', mode: 'main', isolation: 'normal', status: d.status, legacy: true, sessionIds: (sess.sessions || []).map((s) => s.sessionId) });
  }
  return out.sort((a, b) => String(a.createdAt || '').localeCompare(String(b.createdAt || '')));
}

export function caseEntry(c) {
  const data = c.data;
  const attempts = attemptSummaries(c, data);
  return {
    id: data.id,
    title: data.title,
    competition: data.competition,
    status: data.status,
    tags: data.tags || [],
    relPath: c.rel,
    createdAt: data.createdAt,
    updatedAt: data.updatedAt,
    archivedAt: data.archivedAt || null,
    attempts,
    sessionIds: attempts.flatMap((a) => a.sessionIds),
    attachmentCount: (data.attachments || []).length,
  };
}

export function rebuildCasesIndex(root) {
  const { cases, errors } = scanCases(root);
  const entries = cases.map(caseEntry).sort((a, b) => String(b.updatedAt).localeCompare(String(a.updatedAt)));
  writeJsonAtomic(indexFile(root), {
    schemaVersion: 2,
    builtAt: nowIso(),
    count: entries.length,
    errors,
    cases: entries,
  });
  return { entries, errors };
}

export function matchRef(c, ref) {
  const q = String(ref ?? '').trim().toLowerCase();
  if (!q) return false;
  const d = c.data;
  if (String(d.id).toLowerCase() === q) return true;
  if (c.rel.toLowerCase() === q || c.rel.toLowerCase() === `cases/${q}`) return true;
  if (`${d.competition}/${d.title}`.toLowerCase() === q) return true;
  if (`${d.competition}\\${d.title}`.toLowerCase() === q) return true;
  if (String(d.title).toLowerCase() === q) return true;
  return false;
}

export function findCaseCandidates(root, ref) {
  const { cases } = scanCases(root);
  const q = String(ref ?? '').trim().toLowerCase();
  let hits = cases.filter((c) => matchRef(c, ref));
  if (!hits.length) {
    hits = cases.filter((c) => String(c.data.title).toLowerCase().includes(q) || `${c.data.competition}/${c.data.title}`.toLowerCase().includes(q));
  }
  return hits.sort((a, b) => String(b.data.updatedAt).localeCompare(String(a.data.updatedAt)));
}

export function resolveCase(root, ref) {
  if (!ref) throw new Error('缺少题目引用（题目 ID、标题或"比赛/标题"）');
  const hits = findCaseCandidates(root, ref);
  if (!hits.length) throw new Error(`找不到题目：${ref}。可用 "re case list" 查看已有题目。`);
  if (hits.length > 1) {
    const list = hits.slice(0, 8).map((c) => `${c.data.id}  ${c.data.competition} / ${c.data.title}`).join('\n');
    throw new Error(`题目引用不唯一：${ref}。请改用题目 ID：\n${list}`);
  }
  return hits[0];
}

export function saveCaseData(c, data) {
  data.updatedAt = nowIso();
  writeJsonAtomic(path.join(c.dir, 'case.json'), data);
}

// 任意题目内活动都刷新 case.json.updatedAt（调用方需持有该题写锁）
export function touchCase(root, caseDir) {
  try {
    const file = path.join(caseDir, 'case.json');
    const data = readJson(file, null);
    if (!data) return null;
    data.updatedAt = nowIso();
    writeJsonAtomic(file, data);
    return data;
  } catch { return null; }
}

function eachAttempt(caseDir, caseData) {
  const adir = path.join(caseDir, 'attempts');
  const out = [];
  if (fs.existsSync(adir)) {
    for (const e of fs.readdirSync(adir, { withFileTypes: true })) {
      if (!e.isDirectory()) continue;
      const d = path.join(adir, e.name);
      const meta = readJson(path.join(d, 'attempt.json'), null);
      if (meta) out.push({ dir: d, meta });
    }
  } else {
    out.push({ dir: caseDir, meta: { id: 'att-0001', label: '默认尝试', mode: 'main', isolation: 'normal', status: caseData.status } });
  }
  return out;
}

function rerenderAllAttempts(root, c, data) {
  for (const a of eachAttempt(c.dir, data)) {
    try {
      const p = loadProgress(a.dir, data.id);
      if (p) refreshProgress(root, a.dir, data, a.meta);
    } catch { /* 显示文件重渲染失败不阻断 case 操作 */ }
  }
}

export function listCases(root, { competition, tag, status, query, since, until, includeArchived = false, sort = 'recent' } = {}) {
  const { cases } = scanCases(root);
  const tags = (Array.isArray(tag) ? tag : tag ? [tag] : []).map((t) => String(t).toLowerCase());
  let out = cases.filter((c) => {
    const d = c.data;
    if (status) { if (d.status !== status) return false; }
    else if (!includeArchived && d.status === 'archived') return false;
    if (competition && String(d.competition).toLowerCase() !== String(competition).toLowerCase()) return false;
    if (tags.length && !tags.every((t) => (d.tags || []).map((x) => String(x).toLowerCase()).includes(t))) return false;
    if (since && String(d.updatedAt) < String(since)) return false;
    if (until && String(d.updatedAt) > String(until)) return false;
    if (query) {
      const q = String(query).toLowerCase();
      const hay = [d.id, d.title, d.competition, ...(d.tags || []), ...(d.aliases || [])].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  if (sort === 'title') out.sort((a, b) => String(a.data.title).localeCompare(String(b.data.title), 'zh-Hans-CN'));
  else if (sort === 'created') out.sort((a, b) => String(b.data.createdAt).localeCompare(String(a.data.createdAt)));
  else out.sort((a, b) => String(b.data.updatedAt).localeCompare(String(a.data.updatedAt)));
  return out;
}

export async function renameCase(root, ref, newTitle, { move = true } = {}) {
  const cleanTitle = String(newTitle ?? '').trim();
  if (!cleanTitle) throw new Error('新标题不能为空');
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    const cur = resolveCase(root, hit.data.id);
    const data = cur.data;
    const oldTitle = data.title;
    data.title = cleanTitle;
    let dir = cur.dir;
    if (move) {
      const compDir = path.dirname(dir);
      const titleSafe = safeName(cleanTitle, 80);
      const currentSafe = path.basename(dir);
      if (titleSafe !== currentSafe) {
        let target = path.join(compDir, titleSafe);
        let n = 2;
        while (fs.existsSync(target) && path.resolve(target) !== path.resolve(dir)) target = path.join(compDir, `${titleSafe}-${n++}`);
        if (path.resolve(target) !== path.resolve(dir)) { fs.renameSync(dir, target); dir = target; }
      }
    }
    const c = { dir, data, rel: relPosix(root, dir) };
    saveCaseData(c, data);
    rerenderAllAttempts(root, c, data);
    return { ...c, oldTitle };
  });
}

export async function archiveCase(root, ref) {
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    const cur = resolveCase(root, hit.data.id);
    cur.data.status = 'archived';
    cur.data.archivedAt = nowIso();
    saveCaseData(cur, cur.data);
    rerenderAllAttempts(root, cur, cur.data);
    return cur;
  });
}

export async function setCaseStatus(root, ref, status, { sessionId } = {}) {
  if (!CASE_STATUSES.includes(status)) throw new Error(`未知题目状态：${status}（可选：${CASE_STATUSES.join(', ')}）`);
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    const cur = resolveCase(root, hit.data.id);
    cur.data.status = status;
    cur.data.archivedAt = status === 'archived' ? (cur.data.archivedAt || nowIso()) : null;
    saveCaseData(cur, cur.data);
    // 题目级状态变更事件写入各尝试时间线的主时间线可读位置
    rerenderAllAttempts(root, cur, cur.data);
    return cur;
  });
}

/** 列出原项目 app/cases 下的旧档案（只读来源），标明是否已导入新 cases/。 */
export function listLegacyCases(root) {
  // 本仓库布局：旧档案就在 <root>/cases（无 case.json 的平铺题目）；旧 <root>/app 布局仍兼容。
  const base = [path.join(root, 'app', 'cases'), path.join(root, 'cases')].find((p) => fs.existsSync(p)) || path.join(root, 'app', 'cases');
  if (!fs.existsSync(base)) return [];
  const { cases } = scanCases(root);
  const legacyList = cases.map((c) => ({ id: c.data.id, source: String(c.data.legacy?.source || '') }));
  const out = [];
  for (const e of fs.readdirSync(base, { withFileTypes: true })) {
    if (!e.isDirectory() || e.name.startsWith('_') || e.name.startsWith('.')) continue;
    const dir = path.join(base, e.name);
    const findings = readJson(path.join(dir, 'findings.json'), null);
    const rel = relPosix(root, dir).replace(/\\/g, '/');
    const imported = legacyList.find((c) => c.source && (c.source.replace(/\\/g, '/') === rel || c.source.replace(/\\/g, '/').endsWith(`/app/cases/${e.name}`)));
    out.push({ name: e.name, dir, rel, hasFindings: !!findings, metaTitle: findings?.meta?.title || null, importedId: imported ? imported.id : null });
  }
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

export function caseListLine(c) {
  const d = c.data;
  const n = Array.isArray(d.attempts) ? d.attempts.length : 1;
  return `${d.id}  ${d.status.padEnd(8)} ${d.competition} / ${d.title}  [尝试 ${n}]  (${shortTime(d.updatedAt)})${d.tags?.length ? `  #${d.tags.join(' #')}` : ''}`;
}

// 体检与修复：数据一致性、损坏 JSON、悬空引用、过期锁、索引新鲜度。
// 第三轮：按尝试检查、旧结构迁移、运行记录检查、只读体检不写盘。
import fs from 'node:fs';
import path from 'node:path';
import {
  SCHEMA_VERSION, nowIso, readJson, readText, readJsonl, writeTextAtomic, relPosix,
} from './io.mjs';
import {
  scanCases, rebuildCasesIndex, saveCaseData, CASE_SCHEMA_VERSION, CASE_STATUSES,
} from './cases.mjs';
import { scanAllDocs } from './knowledge.mjs';
import { refreshProgress, findingsFile, timelineFile, sessionsFile, progressFile, loadSessions } from './progress.mjs';
import { cleanStaleLocks, listLocks } from './lock.mjs';
import { indexStatus, rebuildIndex } from './search.mjs';
import { ensureConfig, configFile } from './config.mjs';
import { ensurePrefs, loadPrefs, prefsMdFile, renderPrefsMd } from './knowledge.mjs';
import {
  listAttempts, hasAttemptsLayout, migrateCaseLayout, ATTEMPT_STATUSES, ATTEMPT_MODES,
} from './attempts.mjs';
import { listRunRecords, closeStaleRuns, END_REASONS } from './runs.mjs';

const REQUIRED_ATTEMPT_FILES = ['attempt.json', 'progress.json', 'progress.md', 'findings.json', 'timeline.jsonl', 'sessions.json', 'writeup.md'];
const LEGACY_FILES = ['case.json', 'progress.json', 'progress.md', 'findings.json', 'timeline.jsonl', 'sessions.json', 'writeup.md'];
const REQUIRED_DIRS = ['attachments', 'evidence', 'notes'];

function checkFindings(dir, rel, errors, warnings, caseData) {
  try {
    const findings = readJson(findingsFile(dir), { records: [] });
    const ids = new Set((findings.records || []).map((r) => r.id));
    const byId = new Map((findings.records || []).map((r) => [r.id, r]));
    let branchIds = null;
    try {
      const sess = readJson(sessionsFile(dir), { sessions: [] });
      branchIds = new Set((sess.sessions || []).filter((s) => s.role === 'branch').map((s) => s.sessionId));
    } catch { /* ignore */ }
    for (const r of findings.records || []) {
      for (const eid of r.evidenceIds || []) if (!ids.has(eid)) errors.push(`${rel}：${r.id} 引用不存在的证据 ${eid}`);
      if (r.supersedes && !ids.has(r.supersedes)) errors.push(`${rel}：${r.id} supersedes 不存在的记录 ${r.supersedes}`);
      for (const cid of r.conflictsWith || []) if (!ids.has(cid)) warnings.push(`${rel}：${r.id} conflictsWith 不存在的记录 ${cid}`);
      for (const bid of r.basis || []) {
        if (!ids.has(bid)) errors.push(`${rel}：${r.id} basis 指向不存在的记录 ${bid}`);
        else if (r.status === 'confirmed' && !r.branch) {
          const b = byId.get(bid);
          if (b && (b.status !== 'confirmed' || b.needsReview)) warnings.push(`${rel}：${r.id} 以未确认/待复核记录 ${bid} 为依据`);
        }
      }
      const src = r.sources?.[0]?.file;
      if (r.type === 'Evidence' && r.origin === 'artifact' && src && !fs.existsSync(path.join(dir, src))) {
        errors.push(`${rel}：证据 ${r.id} 的源文件缺失 ${src}`);
      }
      if (r.branch && branchIds && !branchIds.has(r.branch)) warnings.push(`${rel}：${r.id} 标记为分支 ${r.branch}，但该会话不是分支角色`);
    }
  } catch (e) { errors.push(`${rel}：findings.json 损坏（${e.message}）`); }
}

function checkAttempt(root, c, att, errors, warnings, repair, fixed) {
  const caseData = c.data;
  const adir = att.dir;
  const aRel = relPosix(root, adir);
  const meta = att.meta;
  if (!ATTEMPT_STATUSES.includes(meta.status)) warnings.push(`${aRel}：未知尝试状态 ${meta.status}`);
  if (!ATTEMPT_MODES.includes(meta.mode)) warnings.push(`${aRel}：未知尝试模式 ${meta.mode}`);
  for (const f of REQUIRED_ATTEMPT_FILES) {
    if (!fs.existsSync(path.join(adir, f))) warnings.push(`${aRel}：缺少 ${f}`);
  }
  for (const sub of ['evidence', 'notes', 'scripts']) {
    if (!fs.existsSync(path.join(adir, sub))) warnings.push(`${aRel}：缺少目录 ${sub}/`);
  }
  checkFindings(adir, aRel, errors, warnings, caseData);
  try { readJson(progressFile(adir), null); } catch (e) { errors.push(`${aRel}：progress.json 损坏（${e.message}）`); }
  try { readJson(sessionsFile(adir), null); } catch (e) { errors.push(`${aRel}：sessions.json 损坏（${e.message}）`); }
  try { readJsonl(timelineFile(adir)); } catch (e) { warnings.push(`${aRel}：${e.message}`); }

  // 笔记：attempt.json.notes 登记 ↔ notes/*.md 文件
  const noteReg = (meta.notes || []).map((n) => String(n.file || '').replace(/\\/g, '/'));
  const noteSet = new Set(noteReg);
  if (noteReg.length !== noteSet.size) warnings.push(`${aRel}：attempt.json notes 存在重复登记`);
  for (const nf of noteSet) if (!fs.existsSync(path.join(adir, nf))) errors.push(`${aRel}：笔记登记的文件缺失 ${nf}`);
  try {
    const nd = path.join(adir, 'notes');
    if (fs.existsSync(nd)) {
      const files = fs.readdirSync(nd, { withFileTypes: true }).filter((e) => e.isFile() && e.name.endsWith('.md')).map((e) => `notes/${e.name}`);
      const unreg = files.filter((f) => !noteSet.has(f));
      if (unreg.length) warnings.push(`${aRel}：notes/ 有未登记笔记 ${unreg.slice(0, 5).join('、')}${unreg.length > 5 ? ' …' : ''}`);
    }
  } catch { /* ignore */ }

  // 进度显示文件应带生成标记
  const pmd = path.join(adir, 'progress.md');
  if (fs.existsSync(pmd)) {
    const t = readText(pmd);
    if (!/^---[\s\S]*?generated:\s*true/m.test(t)) warnings.push(`${aRel}：progress.md 缺少生成标记（旧版或手改；doctor --repair 会重渲染）`);
  }

  // 运行记录
  try {
    for (const run of listRunRecords(adir)) {
      if (!run.id || !run.startedAt) errors.push(`${aRel}：运行记录缺少 id/startedAt`);
      if (run.status === 'running') {
        if (repair) {
          const closed = closeStaleRuns(adir, caseData.id, meta.id);
          for (const id of closed) fixed.push(`关闭未结束运行（原因记为 unknown，保存快照）：${aRel} ${id}`);
          if (closed.length) meta.activeRunId = null;
        } else warnings.push(`${aRel}：运行 ${run.id} 仍在进行中（无常驻进程时可用于发现异常中断；可 run end 或 doctor --repair 以 unknown 关闭）`);
      } else if (run.status === 'ended') {
        if (run.endedAt && run.startedAt && String(run.endedAt) < String(run.startedAt)) warnings.push(`${aRel}：运行 ${run.id} 结束时间早于开始时间`);
        if (!END_REASONS.includes(run.endReason)) warnings.push(`${aRel}：运行 ${run.id} 结束原因未知格式 ${run.endReason}（应记为 unknown）`);
        if (!run.snapshot) warnings.push(`${aRel}：运行 ${run.id} 缺少历史快照`);
        else if (!fs.existsSync(path.join(adir, run.snapshot))) errors.push(`${aRel}：运行 ${run.id} 快照缺失 ${run.snapshot}`);
      } else warnings.push(`${aRel}：运行 ${run.id} 状态非法 ${run.status}`);
    }
    if (meta.activeRunId) {
      const runs = listRunRecords(adir);
      const active = runs.find((r) => r.status === 'running');
      if (!active || active.id !== meta.activeRunId) warnings.push(`${aRel}：attempt.json activeRunId=${meta.activeRunId} 与运行记录不一致`);
    }
  } catch (e) { errors.push(`${aRel}：运行记录损坏（${e.message}）`); }
}

export async function doctor(root, { repair = false } = {}) {
  const errors = [];
  const warnings = [];
  const fixed = [];

  try { readJson(configFile(root), null); } catch (e) { errors.push(`配置损坏：${e.message}`); }
  const prefsJson = path.join(root, 'preferences', 'preferences.json');
  if (!fs.existsSync(prefsJson)) warnings.push('偏好文件尚未建立（使用默认偏好）');
  else { try { readJson(prefsJson, null); } catch (e) { errors.push(`偏好文件损坏：${e.message}`); } }
  if (repair) {
    try { ensureConfig(root); } catch (e) { errors.push(`配置损坏：${e.message}`); }
    try { ensurePrefs(root); } catch (e) { errors.push(`偏好文件损坏：${e.message}`); }
  }

  if (repair) {
    // 先迁移旧平铺结构，再按 attempts 布局检查
    for (const c of scanCases(root).cases) {
      const legacy = !(c.data.schemaVersion >= CASE_SCHEMA_VERSION && Array.isArray(c.data.attempts) && hasAttemptsLayout(c.dir));
      if (legacy && fs.existsSync(path.join(c.dir, 'case.json'))) {
        try {
          const r = await migrateCaseLayout(root, c.data.id);
          if (r.migrated && r.metadataOnly) fixed.push(`升级 case.json schemaVersion → ${CASE_SCHEMA_VERSION}：${c.rel}`);
          else if (r.migrated) fixed.push(`迁移旧结构到 attempts/att-0001（无损）：${c.rel}`);
        } catch (e) { errors.push(`${c.rel}：迁移失败（${e.message}）`); }
      }
    }
  }

  const { cases, errors: scanErrors } = scanCases(root);
  for (const e of scanErrors) errors.push(`题目目录损坏：${relPosix(root, e.dir)}（${e.error}）`);

  const seenIds = new Map();
  for (const c of cases) {
    const d = c.data;
    const rel = c.rel;
    if (!d.id || !d.title) { errors.push(`${rel}：case.json 缺少 id 或 title`); continue; }
    if (seenIds.has(d.id)) errors.push(`题目 ID 重复：${d.id}（${seenIds.get(d.id)} 与 ${rel}）`);
    else seenIds.set(d.id, rel);
    if (!CASE_STATUSES.includes(d.status)) warnings.push(`${rel}：未知题目状态 ${d.status}`);
    if (d.schemaVersion !== undefined && d.schemaVersion > CASE_SCHEMA_VERSION) errors.push(`${rel}：case.json schemaVersion=${d.schemaVersion} 高于当前支持的 ${CASE_SCHEMA_VERSION}`);
    const legacyLayout = !(d.schemaVersion >= CASE_SCHEMA_VERSION && Array.isArray(d.attempts) && hasAttemptsLayout(c.dir));
    if (legacyLayout) {
      warnings.push(`${rel}：旧平铺结构（schemaVersion=${d.schemaVersion}）；读取兼容，可用 re migrate 或 doctor --repair 无损迁移到 attempts/`);
      for (const f of LEGACY_FILES) if (!fs.existsSync(path.join(c.dir, f))) warnings.push(`${rel}：缺少 ${f}`);
      for (const sub of REQUIRED_DIRS) if (!fs.existsSync(path.join(c.dir, sub))) warnings.push(`${rel}：缺少目录 ${sub}/`);
      checkFindings(c.dir, rel, errors, warnings, d);
      try { readJson(progressFile(c.dir), null); } catch (e) { errors.push(`${rel}：progress.json 损坏（${e.message}）`); }
      try { readJson(sessionsFile(c.dir), null); } catch (e) { errors.push(`${rel}：sessions.json 损坏（${e.message}）`); }
      try { readJsonl(timelineFile(c.dir)); } catch (e) { warnings.push(`${rel}：${e.message}`); }
      const pmd = path.join(c.dir, 'progress.md');
      if (fs.existsSync(pmd) && !/^---[\s\S]*?generated:\s*true/m.test(readText(pmd))) warnings.push(`${rel}：progress.md 缺少生成标记（旧版或手改；doctor --repair 会重渲染）`);
    } else {
      const attempts = listAttempts(root, c);
      if (!attempts.length) errors.push(`${rel}：attempts 目录为空`);
      for (const att of attempts) checkAttempt(root, c, att, errors, warnings, repair, fixed);
      if (d.defaultAttemptId && !attempts.some((a) => a.meta.id === d.defaultAttemptId)) warnings.push(`${rel}：defaultAttemptId=${d.defaultAttemptId} 不存在`);
    }
    // 共享附件完整性
    const attachReg = new Set();
    for (const a of d.attachments || []) {
      attachReg.add(String(a.file || '').replace(/\\/g, '/'));
      if (!fs.existsSync(path.join(c.dir, a.file || ''))) errors.push(`${rel}：附件 ${a.id} 文件缺失 ${a.file}`);
    }
    try {
      const attDir = path.join(c.dir, 'attachments');
      if (fs.existsSync(attDir)) {
        const files = fs.readdirSync(attDir).filter((n) => !n.startsWith('.') && fs.statSync(path.join(attDir, n)).isFile());
        const unreg = files.filter((n) => !attachReg.has(`attachments/${n}`));
        if (unreg.length) warnings.push(`${rel}：attachments/ 有未登记文件 ${unreg.slice(0, 5).join('、')}${unreg.length > 5 ? ' …' : ''}`);
      }
    } catch { /* ignore */ }
  }

  // 资料文件扫描（触发损坏检测；doctor 不深度校验内容）
  try { scanAllDocs(root); } catch (e) { warnings.push(`知识/参考资料扫描警告：${e.message}`); }

  for (const e of listLocks(root)) {
    if (e.stale) { if (repair) fixed.push(`清理过期锁：${e.name}`); }
    else warnings.push(`活跃写锁：${e.name}（pid ${e.info?.pid}）`);
  }
  if (repair) cleanStaleLocks(root);

  const st = indexStatus(root);
  if (!repair) {
    if (!st.meta) warnings.push('检索索引尚未建立');
    else if (!st.fresh || st.meta.schemaVersion !== st.schemaVersion) warnings.push('检索索引已过期/需重建（search 时会自动重建，或运行 doctor --repair；严格只读查询用 search --readonly）');
  }
  if (!st.sqliteAvailable) warnings.push(`node:sqlite 不可用，检索回退 JS 扫描：${st.sqliteError || ''}`);

  if (repair) {
    for (const c of scanCases(root).cases) {
      if (c.data.schemaVersion < CASE_SCHEMA_VERSION || !hasAttemptsLayout(c.dir)) continue;
      for (const att of listAttempts(root, c)) {
        try {
          refreshProgress(root, att.dir, c.data, att.meta);
          fixed.push(`刷新进度摘要：${relPosix(root, att.dir)}`);
        } catch (e) { errors.push(`${relPosix(root, att.dir)}：刷新进度失败（${e.message}）`); }
      }
    }
    try { const prefs = loadPrefs(root); writeTextAtomic(prefsMdFile(root), renderPrefsMd(prefs)); fixed.push('刷新偏好文件'); } catch (e) { errors.push(`刷新偏好失败（${e.message}）`); }
    try { rebuildCasesIndex(root); fixed.push('重建题目索引'); } catch (e) { errors.push(`重建题目索引失败：${e.message}`); }
    if (!st.meta || !st.fresh || st.meta.schemaVersion !== st.schemaVersion) {
      try { rebuildIndex(root); fixed.push('重建检索索引'); } catch (e) { errors.push(`重建检索索引失败（${e.message}）`); }
    }
  }

  return { ok: errors.length === 0, errors, warnings, fixed, caseCount: cases.length, checkedAt: nowIso() };
}

/** 旧结构无损迁移入口（不删旧数据，只复制后提交再清理）；返回报告。 */
export async function migrate(root) {
  const report = { from: 1, to: CASE_SCHEMA_VERSION, changes: [] };
  for (const c of scanCases(root).cases) {
    if (!(c.data.schemaVersion >= CASE_SCHEMA_VERSION && Array.isArray(c.data.attempts) && hasAttemptsLayout(c.dir))) {
      const r = await migrateCaseLayout(root, c.data.id);
      if (r.migrated) report.changes.push(`case ${c.data.id}（${c.data.competition}/${c.data.title}）：平铺结构 → attempts/att-0001（无损）`);
    }
  }
  return report;
}

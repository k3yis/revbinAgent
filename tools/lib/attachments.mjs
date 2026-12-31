// 原始附件（题目级共享）：复制进 case/attachments，只增不改；按 sha256 去重。
// 批量添加三阶段提交（校验全部 → 复制校验 → 时间线+case.json），失败回滚。
// 附件是共享原始资料；事件写入当前尝试的时间线。
import fs from 'node:fs';
import path from 'node:path';
import { nowIso, ensureDir, safeFileName, sha256File, formatBytes } from './io.mjs';
import { withLock } from './lock.mjs';
import { resolveCase, saveCaseData, touchCase } from './cases.mjs';
import {
  ensureAttemptsLayoutLocked, resolveAttemptContext, touchAttempt,
} from './attempts.mjs';
import { appendTimelineEvent, refreshProgress, timelineFile } from './progress.mjs';

function nextAttachmentId(caseData) {
  const nums = (caseData.attachments || [])
    .map((a) => { const m = /^A-(\d+)$/.exec(a.id || ''); return m ? Number(m[1]) : 0; });
  const n = Math.max(0, ...nums) + 1;
  return `A-${String(n).padStart(4, '0')}`;
}

function reserveDest(dir, desiredName, sha256, reserved) {
  const ext = path.extname(desiredName);
  const stem = ext ? desiredName.slice(0, -ext.length) : desiredName;
  let name = desiredName;
  let n = 2;
  for (;;) {
    const dest = path.join(dir, name);
    const takenByOther = reserved.has(name.toLowerCase());
    if (!takenByOther && !fs.existsSync(dest)) { reserved.add(name.toLowerCase()); return { name, dest }; }
    if (!takenByOther && fs.existsSync(dest)) {
      try { if (sha256File(dest) === sha256) return { name, dest, same: true }; } catch { /* ignore */ }
    }
    const suffix = n === 2 ? `-${sha256.slice(0, 8)}` : `-${sha256.slice(0, 8)}-${n}`;
    name = `${stem}${suffix}${ext}`;
    n++;
  }
}

export async function addAttachments(root, ref, sourceFiles, { sessionId, attemptId } = {}) {
  if (!sourceFiles || !sourceFiles.length) throw new Error('缺少附件路径');
  const hit = resolveCase(root, ref);
  return withLock(root, `case:${hit.data.id}`, async () => {
    let cur = resolveCase(root, hit.data.id);
    cur = ensureAttemptsLayoutLocked(root, cur).caseHit;
    const data = cur.data;
    const ctx = resolveAttemptContext(root, cur.data.id, { attemptId, sessionId });
    const dir = path.join(cur.dir, 'attachments');
    data.attachments = data.attachments || [];

    const plans = [];
    const skipped = [];
    const plannedSha = new Map();
    for (const srcRaw of sourceFiles) {
      const src = path.resolve(srcRaw);
      if (!fs.existsSync(src)) throw new Error(`附件不存在：${srcRaw}`);
      const st = fs.statSync(src);
      if (!st.isFile()) throw new Error(`只支持文件附件（不支持目录）：${srcRaw}`);
      const sha = sha256File(src);
      const existing = data.attachments.find((a) => a.sha256 === sha);
      if (existing) { skipped.push({ source: srcRaw, existing }); continue; }
      if (plannedSha.has(sha)) { skipped.push({ source: srcRaw, duplicateOf: plannedSha.get(sha) }); continue; }
      const entry = {
        id: nextAttachmentId({ attachments: [...data.attachments, ...plans.map((p) => p.entry)] }),
        name: path.basename(src), file: '', sha256: sha, size: st.size, addedAt: nowIso(),
        addedByAttempt: ctx.attemptMeta.id,
      };
      plannedSha.set(sha, entry.id);
      plans.push({ src, sha, st, entry });
    }
    if (!plans.length) return { case: cur, added: [], skipped };

    ensureDir(dir);
    const reserved = new Set();
    const createdFiles = [];
    try {
      for (const p of plans) {
        const desired = safeFileName(p.entry.name);
        const placed = reserveDest(dir, desired, p.sha, reserved);
        if (placed.same) { p.entry.file = `attachments/${placed.name}`; continue; }
        const tmp = `${placed.dest}.tmp-${process.pid}-${Date.now()}`;
        fs.copyFileSync(p.src, tmp);
        try {
          if (sha256File(tmp) !== p.sha) throw new Error(`复制后校验失败：${p.entry.name}`);
          fs.renameSync(tmp, placed.dest);
        } catch (e) {
          try { fs.rmSync(tmp, { force: true }); } catch { /* ignore */ }
          throw e;
        }
        createdFiles.push(placed.dest);
        p.entry.file = `attachments/${placed.name}`;
      }
    } catch (e) {
      for (const f of createdFiles) { try { fs.rmSync(f, { force: true }); } catch { /* ignore */ } }
      throw e;
    }

    const tlFile = timelineFile(ctx.attemptDir);
    let prevTlSize = null;
    try { prevTlSize = fs.statSync(tlFile).size; } catch { prevTlSize = 0; }
    const added = plans.map((p) => p.entry);
    try {
      for (const entry of added) {
        appendTimelineEvent(ctx.attemptDir, data.id, {
          type: 'attachment.added',
          summary: `添加共享附件：${entry.name}（${formatBytes(entry.size)}，sha256 ${entry.sha256.slice(0, 12)}…）`,
          actor: 'user', sessionId: sessionId || process.env.DSH_SESSION_ID || null, refs: [entry.id, entry.file],
        });
      }
      data.attachments.push(...added);
      saveCaseData(cur, data);
    } catch (e) {
      for (const f of createdFiles) { try { fs.rmSync(f, { force: true }); } catch { /* ignore */ } }
      try {
        if (fs.existsSync(tlFile)) {
          const now = fs.statSync(tlFile).size;
          if (now > prevTlSize) fs.truncateSync(tlFile, prevTlSize);
        }
      } catch { /* ignore */ }
      throw e;
    }
    touchAttempt(root, cur.dir, ctx.attemptDir);
    touchCase(root, cur.dir);
    const freshCase = resolveCase(root, cur.data.id);
    refreshProgress(root, ctx.attemptDir, freshCase.data, ctx.attemptMeta);
    return { case: freshCase, attempt: ctx.attemptMeta, added, skipped };
  });
}

export function listAttachments(caseData) {
  return (caseData.attachments || []).slice();
}

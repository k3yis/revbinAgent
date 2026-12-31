// 原项目迁移：Wiki → references/original-project（只读参考，未确认）；示例 case → 规范化档案 + 保留冲突。
import fs from 'node:fs';
import path from 'node:path';
import {
  SCHEMA_VERSION, nowIso, ensureDir, readText, readJson, readJsonl, writeJsonAtomic, writeTextAtomic,
  serializeFrontmatter, splitFrontmatter, relPosix, redactLocalPaths, sha256Text, shortTime,
} from './io.mjs';
import { resolveCase, setCaseStatus } from './cases.mjs';
import { newCase, addNote, attemptDirPath, listAttempts } from './attempts.mjs';
import { appendTimelineEvent, defaultProgress, saveProgress, refreshProgress, timelineFile } from './progress.mjs';
import { addFinding } from './findings.mjs';

function extractTitleFromBody(body, fallback) {
  const m = String(body).match(/^#\s+(.+)$/m);
  return m ? m[1].trim() : fallback;
}

function parseTagsLoose(meta) {
  if (!meta) return [];
  let tags = meta.tags;
  if (Array.isArray(tags)) return tags.map(String);
  if (typeof tags === 'string') {
    return tags.replace(/^\[|\]$/g, '').split(',').map((s) => s.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean);
  }
  return [];
}

export function planWikiImport(oldAppDir) {
  let wikiDir = path.join(oldAppDir, 'wiki');
  if (!fs.existsSync(wikiDir) && fs.existsSync(path.join(oldAppDir, 'AI-SEARCH-INDEX.md'))) wikiDir = oldAppDir;
  if (!fs.existsSync(wikiDir)) throw new Error(`找不到原项目 wiki 目录：${wikiDir}`);
  const files = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile() && e.name.toLowerCase().endsWith('.md')) files.push(p);
    }
  };
  walk(wikiDir);
  files.sort();
  const scopeRe = /(绕过|bypass|反调试|anti-?debug|hook|frida|crack|破解|patch|注入)/i;
  const items = files.map((abs) => {
    const rel = relPosix(wikiDir, abs).replace(/\\/g, '/');
    const text = readText(abs);
    const { meta, body } = splitFrontmatter(text);
    const rawFrontmatter = meta ? (text.match(/^---\r?\n[\s\S]*?\r?\n---/) || [''])[0] : '';
    const sub = rel.includes('/') ? rel.split('/')[0] : 'root';
    const title = String(meta?.title || extractTitleFromBody(body, path.basename(abs, '.md')));
    const tags = parseTagsLoose(meta);
    const kind = /method_/.test(rel) ? 'method' : (sub === 'reverse' ? 'writeup' : sub === 'frida' ? 'frida' : sub === 'firmware' ? 'firmware' : 'index');
    const scopeFlag = scopeRe.test(`${rel} ${title} ${tags.join(' ')} ${String(text).slice(0, 4000)}`);
    return { abs, rel, text, meta, body, rawFrontmatter, sub, title, tags, kind, scopeFlag, sha256: sha256Text(text) };
  });
  return { wikiDir, items };
}

export async function importWiki(root, oldAppDir, { apply = false, force = false } = {}) {
  const plan = planWikiImport(oldAppDir);
  const targetBase = path.join(root, 'references', 'original-project', 'wiki');
  const summary = {
    source: plan.wikiDir,
    target: 'references/original-project/wiki',
    total: plan.items.length,
    byKind: {}, flagged: 0,
    items: plan.items.map((it) => ({ rel: it.rel, title: it.title, kind: it.kind, tags: it.tags, scopeFlag: it.scopeFlag })),
  };
  for (const it of plan.items) { summary.byKind[it.kind] = (summary.byKind[it.kind] || 0) + 1; if (it.scopeFlag) summary.flagged++; }
  if (!apply) return { applied: false, summary };

  const manifest = [];
  for (const it of plan.items) {
    const dest = path.join(targetBase, ...it.rel.split('/'));
    if (fs.existsSync(dest) && !force) { manifest.push({ source: it.rel, target: relPosix(root, dest).replace(/\\/g, '/'), skipped: 'exists' }); continue; }
    ensureDir(path.dirname(dest));
    const id = `ref-${sha256Text(`original-wiki:${it.rel}`).slice(0, 8)}`;
    const meta = {
      id,
      type: 'reference',
      title: it.title,
      topic: `original-wiki/${it.sub}`,
      tags: it.tags,
      origin: 'original-project',
      source: `revbin/app/wiki/${it.rel}`,
      status: 'draft',
      confidence: '',
      caseRefs: [],
      createdAt: nowIso(),
      updatedAt: nowIso(),
      importedAt: nowIso(),
      version: 1,
      legacyKind: it.kind,
      legacyFrontmatter: it.rawFrontmatter || null,
      note: '原项目自带资料，未经用户确认；仅作检索参考。',
    };
    writeTextAtomic(dest, serializeFrontmatter(meta, it.body));
    manifest.push({ source: it.rel, target: relPosix(root, dest).replace(/\\/g, '/'), title: it.title, kind: it.kind, sha256: it.sha256, scopeFlag: it.scopeFlag });
  }
  writeJsonAtomic(path.join(targetBase, '.import-manifest.json'), { schemaVersion: SCHEMA_VERSION, importedAt: nowIso(), source: plan.wikiDir, count: manifest.length, items: manifest });
  writeTextAtomic(path.join(root, 'references', 'original-project', 'README.md'),
    `# 原项目自带资料\n\n- 来源：revbin/app/wiki（只读参考）\n- 导入时间：${nowIso()}\n- 状态：全部为 draft / 未确认，属于「原项目自带资料」，不是用户确认过的长期知识。\n- 用途：仅作检索参考；详细内容按需读取，不随会话自动加载。\n\n可用 \`re search "<关键词>" --kind reference --origin original-project\` 检索。\n`);
  return { applied: true, summary, manifest };
}

function legacyConflicts(legacyFindings, rawLogs, legacyTimeline, caseTitle) {
  const conflicts = [];
  const meta = legacyFindings.meta || {};
  const logs = String(rawLogs || '');
  const attachmentMention = /附件：([^\n（]+)（([^）]*)）/.exec(logs);
  if (attachmentMention && !(meta.attachments || []).length) {
    conflicts.push(`原日志声明附件「${attachmentMention[1].trim()}」（${attachmentMention[2]}），但 findings.meta.attachments 为空，原目录中也没有附件文件。`);
  }
  if (meta.fileName && !(meta.attachments || []).length && !attachmentMention) {
    conflicts.push(`findings.meta.fileName=${meta.fileName}，但未记录附件清单。`);
  }
  const saysRunning = /结果：进行中/.test(logs);
  const stopped = (legacyTimeline || []).some((e) => /AI 任务已停止/.test(String(e.message || ''))) || (legacyTimeline || []).some((e) => /已请求停止/.test(String(e.message || '')));
  if (saysRunning && stopped) conflicts.push('原日志标记「结果：进行中」，但时间线记录「已请求停止 / AI 任务已停止」，状态不一致。');
  const structuredEmpty = ['notes', 'evidence', 'flags', 'answers', 'algorithms', 'rejected'].every((k) => !(legacyFindings[k] || []).length);
  if (structuredEmpty && (legacyTimeline || []).length) conflicts.push('findings.json 的 notes/evidence/flags/answers/algorithms/rejected 全部为空，但日志与时间线有实际观察，结构化记录缺失。');
  const dirMention = /CASE 目录:\s*([^\n]+)/.exec(logs);
  if (dirMention) conflicts.push(`原记录中的 CASE 目录来自旧机器绝对路径（已脱敏），与当前工作区路径不同，属正常迁移信息。`);
  if (!conflicts.length) conflicts.push('未检测到明显字段冲突，但仍按未复核导入。');
  return { conflicts, meta, attachmentMention, caseTitle };
}

export async function importLegacyCase(root, oldAppDir, { apply = false, caseDirRel = 'cases/re', competition = '原项目示例', title } = {}) {
  const caseDir = path.join(oldAppDir, caseDirRel);
  if (!fs.existsSync(caseDir)) throw new Error(`找不到原案例目录：${caseDir}`);
  const legacyFindings = readJson(path.join(caseDir, 'findings.json'), {});
  const rawLogs = fs.existsSync(path.join(caseDir, 're_logs.md')) ? readText(path.join(caseDir, 're_logs.md')) : (fs.existsSync(path.join(caseDir, `${path.basename(caseDir)}_logs.md`)) ? readText(path.join(caseDir, `${path.basename(caseDir)}_logs.md`)) : '');
  const legacyTimeline = readJsonl(path.join(caseDir, 'timeline.jsonl'));
  const rawName = title || legacyFindings.meta?.title || path.basename(caseDir);
  const detected = legacyConflicts(legacyFindings, rawLogs, legacyTimeline, rawName);
  const plan = {
    source: caseDir,
    title: rawName,
    competition,
    legacyMeta: legacyFindings.meta || {},
    timelineEvents: legacyTimeline.length,
    conflicts: detected.conflicts,
    legacyEmpty: ['notes', 'evidence', 'flags', 'answers', 'algorithms', 'rejected'].filter((k) => !(legacyFindings[k] || []).length),
  };
  if (!apply) return { applied: false, plan };

  // 如果同名同比赛案例已存在则拒绝重复导入
  const existing = fs.existsSync(path.join(root, 'cases', competition, rawName.replace(/[<>:"/\\|?*]/g, '_')));
  if (existing) throw new Error(`目标位置已存在同名案例：${competition}/${rawName}`);

  const c = await newCase(root, { title: rawName, competition, tags: ['legacy-import', '示例'], status: 'paused' });
  const caseId = c.data.id;
  const attDir = attemptDirPath(c.dir, 'att-0001');

  // 原始记录原样留档（不修改原始资料）；日志文本做本机路径脱敏
  const rawDir = path.join(attDir, 'notes', 'legacy-raw');
  ensureDir(rawDir);
  fs.copyFileSync(path.join(caseDir, 'findings.json'), path.join(rawDir, 'findings.json'));
  if (fs.existsSync(path.join(caseDir, 'timeline.jsonl'))) fs.copyFileSync(path.join(caseDir, 'timeline.jsonl'), path.join(rawDir, 'timeline.jsonl'));
  if (rawLogs) writeTextAtomic(path.join(rawDir, 're_logs.md'), redactLocalPaths(rawLogs));

  // 时间线：保留旧事件 + 来源标记
  for (const e of legacyTimeline) {
    fs.appendFileSync(timelineFile(attDir), `${JSON.stringify({ ts: e.ts || nowIso(), type: `legacy.${e.type || 'info'}`, actor: 'legacy', sessionId: null, summary: redactLocalPaths(String(e.message || '')), refs: [] })}\n`, 'utf8');
  }
  await addNote(root, caseId, {
    title: '原项目分析日志（脱敏）',
    body: `${redactLocalPaths(rawLogs)}\n\n---\n来源：${caseDirRel}（原项目只读导入，未修改原文）\n`,
  });

  // 从旧 meta 提取可确认的硬事实（非 AI 推断；来源为日志）
  const meta = legacyFindings.meta || {};
  const facts = [];
  if (meta.fileType) facts.push([`附件文件类型为 ${meta.fileType}`, 'meta.fileType']);
  if (meta.md5) facts.push([`MD5 为 ${meta.md5}`, 'meta.md5']);
  if (meta.sha256) facts.push([`SHA256 为 ${meta.sha256}`, 'meta.sha256']);
  for (const [st, loc] of facts) {
    await addFinding(root, caseId, {
      type: 'Fact', statement: `原项目记录：${st}`, author: 'legacy',
      sources: [{ file: 'notes/legacy-raw/findings.json', location: loc }],
      tags: ['legacy-import'],
    });
  }

  const p = defaultProgress(caseId);
  p.summary = `原项目导入的示例题目「${rawName}」（${meta.fileType || '未知类型'}${meta.fileName ? `，文件 ${meta.fileName}` : ''}）。原记录状态不一致，已按「暂停」导入并保留冲突说明。`;
  p.currentFocus = '待复核原记录与补充真实附件';
  p.openQuestions = detected.conflicts;
  p.resources = ['notes/legacy-raw/（原 findings.json / timeline.jsonl / 日志副本）'];
  const lastTs = legacyTimeline.length ? legacyTimeline[legacyTimeline.length - 1].ts : null;
  p.lastInterruption = lastTs ? { at: lastTs, reason: '原项目中 AI 任务停止，结构化进度未完成', sessionId: null } : null;
  saveProgress(attDir, p);

  // 记录 legacy 元数据：重新读取 case.json，避免覆盖 addNote/addFinding 写入的 notes/updatedAt
  const fresh = resolveCase(root, caseId);
  fresh.data.legacy = {
    importedAt: nowIso(),
    source: `revbin/app/${caseDirRel}`,
    originalTitle: rawName,
    conflicts: detected.conflicts,
    note: '保留原记录冲突，不自动覆盖；详见 progress.md 与 notes/legacy-raw/。',
  };
  writeJsonAtomic(path.join(fresh.dir, 'case.json'), fresh.data);
  appendTimelineEvent(attDir, caseId, { type: 'legacy.imported', summary: `从原项目导入示例案例（${legacyTimeline.length} 条旧时间线事件，${detected.conflicts.length} 项待复核冲突）`, actor: 'user' });
  await setCaseStatus(root, caseId, 'paused');
  const finalCase = resolveCase(root, caseId);
  const att = listAttempts(root, finalCase)[0];
  refreshProgress(root, att.dir, finalCase.data, att.meta);
  return { applied: true, case: finalCase, attempt: att.meta, plan };
}

// 统一检索：Markdown/JSON 为事实源；index/search.sqlite（FTS5 trigram）为可重建缓存；不可用时回退纯 JS 扫描。
// 第三轮：按尝试隔离（attempt_id），空白尝试强制过滤；search(..., {readonly:true}) 不创建/改写索引文件。
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import {
  nowIso, readText, readJson, readJsonl, sha256Text, relPosix, writeJsonAtomic, shortTime,
} from './io.mjs';
import { loadConfig } from './config.mjs';
import { scanCases } from './cases.mjs';
import { scanAllDocs, parseDocFile } from './knowledge.mjs';
import {
  loadFindings, findingsFile, timelineFile, progressMdFile, progressFile, sessionsFile,
  loadSessions, listTimeline, mainScopeTimeline, isMainScoped,
} from './progress.mjs';
import { listAttempts } from './attempts.mjs';

const require = createRequire(import.meta.url);
let DatabaseSync = null;
let sqliteError = null;
try { ({ DatabaseSync } = require('node:sqlite')); } catch (e) { sqliteError = e.message; }

export const INDEX_DB = 'search.sqlite';
export const INDEX_META = 'search.meta.json';
export const INDEX_SCHEMA_VERSION = 2;

function firstText(text, n = 160) {
  return String(text || '').replace(/^---[\s\S]*?---\s*/, '').replace(/[#>*`\-\[\]()]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n);
}
function readMaybe(file) { try { return readText(file); } catch { return ''; } }
function walkFiles(dir, filter, skipDot = true) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (e.name === '.versions' || (skipDot && e.name.startsWith('.') && e.isDirectory())) continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile() && filter(p)) out.push(p);
    }
  };
  walk(dir);
  return out;
}

/** 索引源文件：共享 case.json/attachments + 每个尝试的原始/生成文件（用于判断缓存是否过期）。 */
export function collectSources(root) {
  const files = new Set();
  for (const c of scanCases(root).cases) {
    const cp = path.join(c.dir, 'case.json');
    if (fs.existsSync(cp)) files.add(cp);
    for (const a of c.data.attachments || []) { const p = path.join(c.dir, a.file); if (fs.existsSync(p)) files.add(p); }
    for (const att of listAttempts(root, c)) {
      for (const rel of ['attempt.json', 'progress.md', 'progress.json', 'findings.json', 'timeline.jsonl', 'sessions.json', 'writeup.md']) {
        const p = path.join(att.dir, rel);
        if (fs.existsSync(p)) files.add(p);
      }
      for (const p of walkFiles(path.join(att.dir, 'notes'), (f) => f.toLowerCase().endsWith('.md'))) files.add(p);
    }
  }
  for (const p of walkFiles(path.join(root, 'knowledge'), (f) => f.toLowerCase().endsWith('.md'))) files.add(p);
  for (const p of walkFiles(path.join(root, 'references'), (f) => f.toLowerCase().endsWith('.md'))) files.add(p);
  const cfg = loadConfig(root);
  const wikiDir = path.join(root, (cfg.paths && cfg.paths.wikiDir) || 'wiki');
  if (fs.existsSync(wikiDir)) for (const p of walkFiles(wikiDir, (f) => f.toLowerCase().endsWith('.md'))) files.add(p);
  return [...files].sort();
}

export function fingerprint(root) {
  const lines = collectSources(root).map((p) => {
    try { const st = fs.statSync(p); return `${relPosix(root, p)}|${st.size}|${Math.round(st.mtimeMs)}`; }
    catch { return `${relPosix(root, p)}|missing`; }
  });
  return sha256Text(lines.join('\n'));
}

/** 收集可检索文档：case 只含共享元数据；attempt/note 按尝试隔离；未合并分支记录不进入主文档。 */
export function collectDocs(root) {
  const cfg = loadConfig(root);
  const maxBody = Number(cfg.search.maxBodyBytes) || 262144;
  const docs = [];
  const add = (d) => docs.push({
    docKey: d.docKey, kind: d.kind, ref: d.ref || '', title: d.title || '', path: d.path || '',
    caseId: d.caseId || '', attemptId: d.attemptId || '', competition: d.competition || '',
    tags: d.tags || [], status: d.status || '', origin: d.origin || '', ext: d.ext || 'md', time: d.time || nowIso(),
    caseRefs: d.caseRefs || [], summary: String(d.summary || '').slice(0, 400), body: String(d.body || '').slice(0, maxBody),
  });

  for (const c of scanCases(root).cases) {
    const data = c.data;
    const attachText = (data.attachments || []).map((a) => `${a.id} ${a.name} ${a.file} ${a.sha256}`).join('\n');
    // 共享题目元数据（不含任何尝试的进度/题解/记录）
    add({
      docKey: `case:${data.id}`, kind: 'case', ref: data.id, caseId: data.id,
      title: `${data.competition} / ${data.title}`, path: c.rel,
      competition: data.competition, tags: data.tags || [], status: data.status, origin: 'user', ext: 'json',
      time: data.updatedAt, summary: (data.aliases || []).join(' ') || `${data.competition} / ${data.title}`,
      body: [data.title, data.competition, ...(data.tags || []), ...(data.aliases || []), attachText].join('\n'),
    });
    for (const a of data.attachments || []) {
      add({
        docKey: `attachment:${data.id}:${a.id}`, kind: 'attachment', ref: a.id, caseId: data.id,
        title: a.name, path: `${c.rel}/${a.file}`, competition: data.competition, tags: data.tags || [],
        status: data.status, origin: 'user', ext: path.extname(a.name).replace(/^\./, '').toLowerCase() || 'bin',
        time: a.addedAt || data.createdAt, summary: `共享附件 ${a.id} · ${a.sha256.slice(0, 12)}…`, body: `${a.name} ${a.sha256}`,
      });
    }
    for (const att of listAttempts(root, c)) {
      const meta = att.meta;
      let findings = { records: [] };
      let timeline = [];
      let progress = {};
      try { findings = loadFindings(att.dir, data.id); } catch { /* doctor 报告 */ }
      try { timeline = listTimeline(att.dir); } catch { /* ignore */ }
      try { progress = readJson(progressFile(att.dir), {}); } catch { /* ignore */ }
      const sessions = loadSessions(att.dir, data.id);
      const main = (findings.records || []).filter(isMainScoped);
      const progressMd = readMaybe(progressMdFile(att.dir));
      const writeup = readMaybe(path.join(att.dir, 'writeup.md'));
      const mainNotes = (meta.notes || []).filter((n) => !n.branch || n.merged);
      const notesText = mainNotes.map((n) => readMaybe(path.join(att.dir, n.file))).join('\n');
      const recText = main.map((r) => `${r.id} [${r.type}/${r.status}] ${r.statement} ${r.key || ''} ${(r.tags || []).join(' ')}`).join('\n');
      const tlText = mainScopeTimeline(timeline, sessions).map((e) => `${e.ts} ${e.type} ${e.summary}`).join('\n');
      add({
        docKey: `attempt:${data.id}:${meta.id}`, kind: 'attempt', ref: `${data.id}/${meta.id}`, caseId: data.id, attemptId: meta.id,
        title: `${data.competition} / ${data.title} · ${meta.label || meta.id} [${meta.id}]`, path: relPosix(root, att.dir),
        competition: data.competition, tags: data.tags || [], status: meta.status, origin: 'user', ext: 'json',
        time: meta.updatedAt || data.updatedAt,
        summary: progress.summary || firstText(progressMd, 200) || `${meta.mode} / ${meta.isolation}`,
        body: [`尝试 ${meta.id} ${meta.label || ''} mode=${meta.mode} isolation=${meta.isolation}`, progressMd, writeup, notesText, recText, tlText].filter(Boolean).join('\n'),
      });
      for (const n of mainNotes) {
        const p = path.join(att.dir, n.file);
        if (!fs.existsSync(p)) continue;
        const text = readMaybe(p);
        add({
          docKey: `note:${data.id}:${meta.id}:${n.file}`, kind: 'note', ref: n.file, caseId: data.id, attemptId: meta.id,
          title: n.title || path.basename(n.file, '.md'), path: relPosix(root, p),
          competition: data.competition, tags: data.tags || [], status: meta.status, origin: 'user', ext: 'md',
          time: n.createdAt || meta.updatedAt, summary: firstText(text, 160), body: text,
        });
      }
    }
  }

  for (const d of scanAllDocs(root)) {
    const caseRefs = d.caseRefs || [];
    add({
      docKey: `${d.kind}:${d.id}`, kind: d.kind, ref: d.id, title: d.title, path: d.path,
      caseId: caseRefs[0] || '', caseRefs, tags: d.tags, status: d.status, origin: d.origin, ext: 'md',
      time: d.updatedAt || nowIso(), summary: d.meta?.summary || firstText(d.body, 180), body: `${d.title}\n${d.body}`,
    });
  }

  const wikiDir = path.join(root, (cfg.paths && cfg.paths.wikiDir) || 'wiki');
  if (fs.existsSync(wikiDir)) {
    const existingPaths = new Set(docs.map((d) => d.path));
    for (const p of walkFiles(wikiDir, (f) => f.toLowerCase().endsWith('.md'))) {
      try {
        const d = parseDocFile(root, 'reference', p);
        if (existingPaths.has(d.path)) continue;
        add({
          docKey: `wiki:${relPosix(root, p)}`, kind: 'reference', ref: `wiki:${relPosix(root, p).replace(/\.md$/i, '')}`,
          title: d.title, path: d.path, tags: d.tags, status: 'draft', origin: 'original-project', ext: 'md',
          time: d.updatedAt || (() => { try { return fs.statSync(p).mtime.toISOString(); } catch { return nowIso(); } })(),
          summary: d.meta?.one_liner || firstText(d.body, 180), body: `${d.title}\n${d.body}`,
        });
      } catch { /* 跳过损坏文件 */ }
    }
  }
  return docs;
}

function createIndexAt(dbFile, docs) {
  const db = new DatabaseSync(dbFile);
  try {
    db.exec(`
      PRAGMA journal_mode = DELETE;
      CREATE TABLE docs (
        id INTEGER PRIMARY KEY, doc_key TEXT UNIQUE, kind TEXT, ref TEXT, title TEXT, path TEXT,
        case_id TEXT, attempt_id TEXT, competition TEXT, tags TEXT, status TEXT, origin TEXT, ext TEXT, time TEXT,
        case_refs TEXT, summary TEXT
      );
      CREATE VIRTUAL TABLE docs_fts USING fts5(title, body, tags_text, summary, tokenize='trigram');
    `);
    const ins = db.prepare(`INSERT INTO docs(doc_key,kind,ref,title,path,case_id,attempt_id,competition,tags,status,origin,ext,time,case_refs,summary)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
    const insFts = db.prepare('INSERT INTO docs_fts(rowid, title, body, tags_text, summary) VALUES (?,?,?,?,?)');
    db.exec('BEGIN');
    let id = 0;
    for (const d of docs) {
      id++;
      ins.run(d.docKey, d.kind, d.ref, d.title, d.path, d.caseId, d.attemptId, d.competition, JSON.stringify(d.tags), d.status, d.origin, d.ext, d.time, JSON.stringify(d.caseRefs || []), d.summary);
      insFts.run(id, d.title, d.body, d.tags.join(' '), d.summary);
    }
    db.exec('COMMIT');
  } finally { db.close(); }
}

export function rebuildIndex(root) {
  const docs = collectDocs(root);
  const fp = fingerprint(root);
  const indexDir = path.join(root, 'index');
  fs.mkdirSync(indexDir, { recursive: true });
  const dbFile = path.join(indexDir, INDEX_DB);
  const tmpFile = path.join(indexDir, `${INDEX_DB}.tmp-${process.pid}-${Date.now()}`);
  let engine = 'sqlite';
  try {
    if (!DatabaseSync) throw new Error(sqliteError || 'node:sqlite 不可用');
    createIndexAt(tmpFile, docs);
    try { fs.renameSync(tmpFile, dbFile); }
    catch {
      try { fs.rmSync(dbFile, { force: true }); fs.renameSync(tmpFile, dbFile); }
      catch { try { fs.rmSync(tmpFile, { force: true }); } catch { /* ignore */ } throw new Error('无法替换索引文件（可能被占用）'); }
    }
  } catch (e) {
    engine = 'js';
    try { fs.rmSync(tmpFile, { force: true }); } catch { /* ignore */ }
  }
  const meta = { schemaVersion: INDEX_SCHEMA_VERSION, engine, builtAt: nowIso(), fingerprint: fp, docCount: docs.length, sqliteError: engine === 'js' ? (sqliteError || 'rebuild failed') : null };
  writeJsonAtomic(path.join(indexDir, INDEX_META), meta);
  return meta;
}

function metaUsable(root, meta) {
  if (!meta || meta.schemaVersion !== INDEX_SCHEMA_VERSION) return false;
  if (meta.fingerprint !== fingerprint(root)) return false;
  const dbFile = path.join(root, 'index', INDEX_DB);
  return meta.engine === 'js' || (!!DatabaseSync && fs.existsSync(dbFile));
}

export function ensureIndex(root) {
  const meta = readJson(path.join(root, 'index', INDEX_META), null);
  if (metaUsable(root, meta)) return meta;
  return rebuildIndex(root);
}

function filterDocs(docs, filters, scope = null) {
  const tags = (Array.isArray(filters.tag) ? filters.tag : filters.tag ? [filters.tag] : []).map((t) => String(t).toLowerCase());
  const blank = !!(scope && scope.blank);
  return docs.filter((d) => {
    // ---- 尝试/隔离可见性（真实数据过滤，不只依赖提示词）----
    const caseRefs = Array.isArray(d.caseRefs) ? d.caseRefs : [];
    if (d.kind === 'attempt' || d.kind === 'note') {
      if (!scope || !scope.caseId) return false; // 无尝试上下文的默认搜索不返回尝试内受限记录
      if (blank) {
        if (d.caseId !== scope.caseId || d.attemptId !== scope.attemptId) return false;
      } else {
        if (d.caseId !== scope.caseId) return false;
        if (!scope.allAttempts && d.attemptId !== scope.attemptId) return false;
      }
    } else if (d.kind === 'case' || d.kind === 'attachment') {
      if (blank && d.caseId !== scope.caseId) return false;
    } else if (d.kind === 'knowledge' || d.kind === 'reference') {
      if (blank && caseRefs.length > 0) return false; // 空白评测隔离与题目绑定的历史经验/知识
    }
    if (filters.kind && filters.kind !== 'all' && d.kind !== filters.kind) return false;
    if (filters.case && d.caseId !== filters.case) return false;
    if (filters.attempt && d.attemptId !== filters.attempt) return false;
    if (filters.competition && String(d.competition).toLowerCase() !== String(filters.competition).toLowerCase()) return false;
    if (filters.ext && String(d.ext).toLowerCase() !== String(filters.ext).toLowerCase().replace(/^\./, '')) return false;
    if (filters.status && String(d.status) !== String(filters.status)) return false;
    if (filters.origin && String(d.origin) !== String(filters.origin)) return false;
    if (filters.since && String(d.time) < String(filters.since)) return false;
    if (filters.until && String(d.time) > String(filters.until)) return false;
    if (tags.length) {
      const dTags = (Array.isArray(d.tags) ? d.tags : []).map((t) => String(t).toLowerCase());
      if (!tags.some((t) => dTags.includes(t))) return false;
    }
    return true;
  });
}

function calcScore(d, tokens) {
  const title = String(d.title || '').toLowerCase();
  const tags = (Array.isArray(d.tags) ? d.tags : []).map(String).join(' ').toLowerCase();
  const summary = String(d.summary || '').toLowerCase();
  const body = String(d.body || '').toLowerCase();
  let score = 0;
  for (const t of tokens) {
    const tl = t.toLowerCase();
    if (title.includes(tl)) score += 8;
    if (tags.includes(tl)) score += 4;
    if (summary.includes(tl)) score += 2;
    if (body.includes(tl)) score += 1;
  }
  return score;
}

function makeSnippet(d, tokens) {
  const body = String(d.body || '');
  const low = body.toLowerCase();
  let idx = -1;
  for (const t of tokens) { const i = low.indexOf(t.toLowerCase()); if (i >= 0 && (idx < 0 || i < idx)) idx = i; }
  if (idx < 0) return String(d.summary || '').slice(0, 160);
  const start = Math.max(0, idx - 60);
  return `${start > 0 ? '…' : ''}${body.slice(start, idx + 140).replace(/\s+/g, ' ')}${idx + 140 < body.length ? '…' : ''}`;
}

function mapRow(r) {
  return {
    kind: r.kind, ref: r.ref, title: r.title, path: r.path, caseId: r.case_id, attemptId: r.attempt_id || '',
    competition: r.competition,
    tags: (() => { try { return JSON.parse(r.tags); } catch { return []; } })(),
    caseRefs: (() => { try { return JSON.parse(r.case_refs || '[]'); } catch { return []; } })(),
    status: r.status, origin: r.origin, ext: r.ext, time: r.time, summary: r.summary,
  };
}

/**
 * 统一检索。
 * @param filters 过滤条件（kind/case/attempt/...）；scope={caseId,attemptId,blank,allAttempts}
 * @param opts {readonly:boolean} readonly=true 时不创建/改写索引文件（缓存不可用则内存 JS 扫描）
 */
export function search(root, query, filters = {}, { scope = null, readonly = false } = {}) {
  const metaFile = path.join(root, 'index', INDEX_META);
  const dbFile = path.join(root, 'index', INDEX_DB);
  let meta;
  if (readonly) {
    meta = readJson(metaFile, null);
    if (!metaUsable(root, meta)) meta = { engine: 'js', readOnly: true, fingerprint: null };
  } else {
    meta = ensureIndex(root);
  }
  const q = String(query ?? '').trim();
  const tokens = q ? q.split(/\s+/).filter(Boolean) : [];
  const limit = Math.max(1, Number(filters.limit) || 30);
  const effectiveFilters = { ...filters };
  const canFts = meta.engine === 'sqlite' && !!DatabaseSync && tokens.length > 0
    && tokens.every((t) => Array.from(t).length >= 3);

  if (meta.engine === 'sqlite' && DatabaseSync && !meta.readOnly && (canFts || tokens.length === 0)) {
    try {
      const db = new DatabaseSync(dbFile, { readOnly: true });
      try {
        let rows;
        const cols = 'kind, ref, title, path, case_id, attempt_id, competition, tags, status, origin, ext, time, case_refs, summary';
        if (canFts) {
          const match = tokens.map((t) => `"${t.replace(/"/g, '""')}"`).join(' AND ');
          rows = db.prepare(`SELECT ${cols.split(', ').map((x) => `d.${x}`).join(', ')} FROM docs_fts JOIN docs d ON d.id = docs_fts.rowid WHERE docs_fts MATCH ? ORDER BY bm25(docs_fts) LIMIT 20000`).all(match);
        } else {
          rows = db.prepare(`SELECT ${cols} FROM docs ORDER BY time DESC LIMIT 20000`).all();
        }
        let mapped = filterDocs(rows.map(mapRow), effectiveFilters, scope);
        if (tokens.length) {
          mapped = mapped.map((d) => ({ ...d, score: calcScore(d, tokens), summary: makeSnippet({ ...d, body: d.summary }, tokens) }));
        }
        return { engine: meta.readOnly ? 'sqlite-readonly' : 'sqlite', results: mapped.slice(0, limit) };
      } finally { db.close(); }
    } catch { /* 回退 JS 扫描 */ }
  }

  // 纯 JS 扫描（只读；不生成索引）
  let docs = collectDocs(root);
  let results = filterDocs(docs, effectiveFilters, scope);
  if (tokens.length) {
    results = results.filter((d) => {
      const hay = `${d.title} ${(d.tags || []).join(' ')} ${d.summary} ${d.body}`.toLowerCase();
      return tokens.every((t) => hay.includes(t.toLowerCase()));
    }).map((d) => ({ ...d, score: calcScore(d, tokens), summary: makeSnippet(d, tokens) })).sort((a, b) => b.score - a.score);
  }
  results = results.slice(0, limit);
  return { engine: readonly ? 'js-readonly' : 'js', results, ...(readonly ? { readOnly: true } : {}) };
}

export function indexStatus(root) {
  const meta = readJson(path.join(root, 'index', INDEX_META), null);
  const fresh = meta ? meta.fingerprint === fingerprint(root) : false;
  return { meta, fresh, sqliteAvailable: !!DatabaseSync, sqliteError, schemaVersion: INDEX_SCHEMA_VERSION };
}

export function resultLine(r) {
  const tags = r.tags?.length ? ` #${r.tags.join(' #')}` : '';
  const att = r.attemptId ? `  attempt=${r.attemptId}` : '';
  return `[${r.kind}] ${r.title}${tags}${att}\n    ${r.path}  (${shortTime(r.time)})`;
}

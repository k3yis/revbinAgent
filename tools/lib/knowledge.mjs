// 长期知识库 / 参考资料 / 用户偏好。Markdown + YAML Frontmatter 是事实源；未经确认的知识保持 draft。
import fs from 'node:fs';
import path from 'node:path';
import {
  SCHEMA_VERSION, nowIso, ensureDir, safeName, readJson, writeJsonAtomic, writeTextAtomic, readText,
  splitFrontmatter, serializeFrontmatter, sha256Text, sha256File, randomHex, relPosix, isInside,
} from './io.mjs';
import { withLock } from './lock.mjs';

export const ORIGINS = ['user', 'ai-summary', 'external', 'original-project'];
export const DOC_STATUSES = ['draft', 'confirmed', 'deprecated'];

function kindDir(root, kind) {
  if (kind === 'knowledge') return path.join(root, 'knowledge');
  if (kind === 'reference') return path.join(root, 'references');
  throw new Error(`未知资料类型：${kind}`);
}

export function historyFile(root) { return path.join(root, 'index', 'knowledge-history.jsonl'); }

function appendHistory(root, obj) {
  try {
    fs.mkdirSync(path.join(root, 'index'), { recursive: true });
    fs.appendFileSync(historyFile(root), `${JSON.stringify(obj)}\n`, 'utf8');
  } catch { /* 历史记录失败不阻塞主流程 */ }
}

export function parseDocFile(root, kind, absPath) {
  const text = readText(absPath);
  const { meta, body } = splitFrontmatter(text);
  const rel = relPosix(root, absPath);
  const m = meta || {};
  const firstHeading = (body.match(/^#\s+(.+)$/m) || [])[1];
  const id = m.id || `${kind === 'knowledge' ? 'kn' : 'ref'}-${sha256Text(rel).slice(0, 8)}`;
  return {
    kind: kind === 'knowledge' ? 'knowledge' : 'reference',
    id,
    title: String(m.title || firstHeading || path.basename(absPath, '.md')),
    topic: String(m.topic || ''),
    tags: Array.isArray(m.tags)
      ? m.tags.map(String)
      : (typeof m.tags === 'string'
        ? m.tags.replace(/^\[|\]$/g, '').split(',').map((s) => s.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean)
        : []),
    origin: String(m.origin || 'external'),
    source: m.source ? String(m.source) : '',
    status: String(m.status || 'draft'),
    confidence: m.confidence ? String(m.confidence) : '',
    caseRefs: Array.isArray(m.caseRefs) ? m.caseRefs.map(String) : [],
    version: Number(m.version || 1),
    createdAt: m.createdAt || null,
    updatedAt: m.updatedAt || null,
    confirmedAt: m.confirmedAt || null,
    confirmedBy: m.confirmedBy || null,
    deprecatedAt: m.deprecatedAt || null,
    deprecationReason: m.deprecationReason || null,
    path: rel,
    absPath,
    body,
    text,
    meta: m,
  };
}

export function scanDocs(root, kind, { includeVersions = false } = {}) {
  const base = kindDir(root, kind);
  const out = [];
  if (!fs.existsSync(base)) return out;
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!includeVersions && (e.name === '.versions' || e.name.startsWith('.'))) continue;
        walk(p);
      } else if (e.isFile() && e.name.toLowerCase().endsWith('.md')) {
        // 顶层 README.md 是目录说明，不作为知识/参考条目
        if (dir === base && e.name.toLowerCase() === 'readme.md') continue;
        try { out.push(parseDocFile(root, kind, p)); } catch { /* 跳过损坏文件，doctor 会报告 */ }
      }
    }
  };
  walk(base);
  return out;
}

export function scanAllDocs(root) {
  return [...scanDocs(root, 'knowledge'), ...scanDocs(root, 'reference')];
}

export function findDoc(root, idOrTitle, kind = null) {
  const kinds = kind ? [kind] : ['knowledge', 'reference'];
  const q = String(idOrTitle ?? '').trim().toLowerCase();
  let hits = [];
  for (const k of kinds) {
    for (const d of scanDocs(root, k)) {
      if (String(d.id).toLowerCase() === q) hits.push(d);
    }
  }
  if (!hits.length) {
    for (const k of kinds) {
      for (const d of scanDocs(root, k)) {
        if (String(d.title).toLowerCase() === q) hits.push(d);
      }
    }
  }
  if (hits.length === 1) return hits[0];
  if (hits.length > 1) throw new Error(`资料引用不唯一：${idOrTitle}（${hits.map((d) => d.id).join(', ')}）`);
  throw new Error(`找不到资料：${idOrTitle}`);
}

function slugFile(title, suffix) {
  return `${safeName(title, 70)}${suffix}.md`;
}

export function normalizeTags(tags) {
  return [...new Set((tags || []).map((t) => String(t).trim()).filter(Boolean))];
}

function normalizeOrigin(kind, origin) {
  const o = String(origin || (kind === 'reference' ? 'external' : 'user')).trim();
  if (!ORIGINS.includes(o)) throw new Error(`未知来源类型：${o}（可选：${ORIGINS.join(', ')}）`);
  if (kind === 'knowledge' && o === 'external') return o; // 外部资料可先入知识库，但保持未确认
  return o;
}

function findDuplicate(root, kind, { title, bodyHash, excludeId = null }) {
  const q = String(title).trim().toLowerCase();
  for (const d of scanDocs(root, kind)) {
    if (excludeId && d.id === excludeId) continue;
    if (String(d.title).trim().toLowerCase() === q) return { dup: d, why: '同名' };
    if (bodyHash && sha256Text(d.body.trim()) === bodyHash) return { dup: d, why: '正文完全相同' };
  }
  return null;
}

export function createDocFile(root, kind, doc) {
  const base = kindDir(root, kind);
  ensureDir(base);
  const topic = doc.topic ? safeName(doc.topic, 40) : '';
  const dir = topic ? path.join(base, topic) : base;
  ensureDir(dir);
  let file = path.join(dir, slugFile(doc.title, doc.extraSuffix || ''));
  let n = 2;
  while (fs.existsSync(file)) { file = path.join(dir, slugFile(doc.title, `-${n++}`)); }
  const rel = relPosix(root, file);
  const now = nowIso();
  const meta = {
    id: doc.id,
    type: kind === 'knowledge' ? 'knowledge' : 'reference',
    title: doc.title,
    topic: topic || null,
    tags: normalizeTags(doc.tags || []),
    origin: doc.origin,
    source: doc.source || '',
    status: doc.status || 'draft',
    confidence: doc.confidence || '',
    caseRefs: doc.caseRefs || [],
    createdAt: now,
    updatedAt: now,
    confirmedAt: doc.confirmedAt || null,
    confirmedBy: doc.confirmedBy || null,
    version: 1,
    bodyHash: doc.bodyHash || null,
  };
  writeTextAtomic(file, serializeFrontmatter(meta, doc.body || ''));
  appendHistory(root, { ts: now, action: 'created', id: doc.id, kind, path: rel, origin: doc.origin });
  return { ...meta, id: doc.id, path: rel, absPath: file, body: doc.body || '', kind: kind === 'knowledge' ? 'knowledge' : 'reference', meta };
}

export async function addDoc(root, kind, opts = {}) {
  const k = kind === 'reference' ? 'reference' : 'knowledge';
  return withLock(root, 'knowledge', async () => {
    const title = String(opts.title ?? '').trim();
    if (!title) throw new Error('缺少标题（--title）');
    const body = String(opts.body ?? '').trim();
    if (!body) throw new Error('缺少正文（--body 或 --body-file）');
    const origin = normalizeOrigin(k, opts.origin);
    const bodyHash = sha256Text(body);
    const dup = findDuplicate(root, k, { title, bodyHash });
    if (dup && !opts.allowDup) {
      throw new Error(`检测到重复资料（${dup.why}）：${dup.dup.id}「${dup.dup.title}」(${dup.dup.path})。如确认要另存，请加 --allow-dup。`);
    }
    let status = opts.status || 'draft';
    let confirmedAt = null;
    let confirmedBy = null;
    if (opts.confirm) {
      if (origin === 'ai-summary') throw new Error('AI 摘要不能直接确认；请用户复核后运行 "re knowledge confirm <id> --by user"。');
      status = 'confirmed';
      confirmedAt = nowIso();
      confirmedBy = 'user';
    }
    if (!DOC_STATUSES.includes(status)) throw new Error(`未知状态：${status}`);
    const id = `${k === 'knowledge' ? 'kn' : 'ref'}-${randomHex(4)}`;
    const rec = createDocFile(root, k, {
      id, title, topic: opts.topic || '', tags: opts.tags || [], origin, source: opts.source || '',
      status, confidence: opts.confidence || '', caseRefs: opts.caseRefs || [], body, bodyHash,
      confirmedAt, confirmedBy,
    });
    return { kind: k, doc: rec };
  });
}

export async function updateDoc(root, idOrTitle, changes = {}) {
  const hit = findDoc(root, idOrTitle);
  return withLock(root, `doc:${hit.id}`, async () => {
    const body = changes.body !== undefined ? String(changes.body) : hit.body;
    const title = changes.title !== undefined ? String(changes.title).trim() : hit.title;
    if (!title) throw new Error('标题不能为空');
    if (!body.trim()) throw new Error('正文不能为空');
    const versionsDir = path.join(kindDir(root, hit.kind), '.versions', hit.id);
    ensureDir(versionsDir);
    const stamp = nowIso().replace(/[:.]/g, '-');
    const versionFile = path.join(versionsDir, `${stamp}.md`);
    fs.copyFileSync(hit.absPath, versionFile);
    const now = nowIso();
    const meta = {
      ...hit.meta,
      id: hit.id,
      type: hit.kind === 'knowledge' ? 'knowledge' : 'reference',
      title,
      topic: changes.topic !== undefined ? changes.topic : hit.meta.topic,
      tags: changes.tags !== undefined ? normalizeTags(changes.tags) : hit.meta.tags,
      source: changes.source !== undefined ? changes.source : hit.meta.source,
      caseRefs: changes.caseRefs !== undefined ? changes.caseRefs : hit.meta.caseRefs,
      origin: hit.meta.origin,
      status: hit.meta.status,
      updatedAt: now,
      version: Number(hit.meta.version || 1) + 1,
      bodyHash: sha256Text(body.trim()),
      lastChangeReason: changes.reason || null,
    };
    writeTextAtomic(hit.absPath, serializeFrontmatter(meta, body));
    appendHistory(root, { ts: now, action: 'updated', id: hit.id, kind: hit.kind, path: hit.path, version: meta.version, from: relPosix(root, versionFile), reason: changes.reason || null });
    return parseDocFile(root, hit.kind, hit.absPath);
  });
}

export async function setDocStatus(root, idOrTitle, status, extra = {}) {
  const hit = findDoc(root, idOrTitle);
  if (!DOC_STATUSES.includes(status)) throw new Error(`未知状态：${status}`);
  return withLock(root, `doc:${hit.id}`, async () => {
    const now = nowIso();
    const meta = { ...hit.meta, status, updatedAt: now };
    if (status === 'confirmed') { meta.confirmedAt = now; meta.confirmedBy = extra.by || 'user'; meta.deprecatedAt = null; meta.deprecationReason = null; }
    if (status === 'deprecated') { meta.deprecatedAt = now; meta.deprecationReason = extra.reason || null; }
    writeTextAtomic(hit.absPath, serializeFrontmatter(meta, hit.body));
    appendHistory(root, { ts: now, action: status === 'confirmed' ? 'confirmed' : 'deprecated', id: hit.id, kind: hit.kind, path: hit.path, by: extra.by || 'user', reason: extra.reason || null });
    return parseDocFile(root, hit.kind, hit.absPath);
  });
}

export async function confirmDoc(root, idOrTitle, { by = 'user' } = {}) {
  return setDocStatus(root, idOrTitle, 'confirmed', { by });
}

export async function deprecateDoc(root, idOrTitle, { reason } = {}) {
  if (!reason) throw new Error('标记过时需要 --reason');
  return setDocStatus(root, idOrTitle, 'deprecated', { reason });
}

export function listDocs(root, kind, { status, origin, tag, topic, query } = {}) {
  const kinds = kind === 'all' ? ['knowledge', 'reference'] : [kind || 'knowledge'];
  let out = [];
  for (const k of kinds) out = out.concat(scanDocs(root, k));
  if (status) out = out.filter((d) => d.status === status);
  if (origin) out = out.filter((d) => d.origin === origin);
  if (topic) out = out.filter((d) => String(d.topic).toLowerCase() === String(topic).toLowerCase());
  if (tag) out = out.filter((d) => d.tags.some((t) => t.toLowerCase() === String(tag).toLowerCase()));
  if (query) {
    const q = String(query).toLowerCase();
    out = out.filter((d) => `${d.title} ${d.tags.join(' ')} ${d.body}`.toLowerCase().includes(q));
  }
  return out.sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
}

export function docListLine(d) {
  const tags = d.tags.length ? ` #${d.tags.join(' #')}` : '';
  return `${d.id}  [${d.status}/${d.origin}] ${d.title}${tags}  (${d.path})`;
}

// ---------- 用户偏好 ----------

export const DEFAULT_PREFS = {
  schemaVersion: SCHEMA_VERSION,
  preferences: {
    language: '中文',
    replyStyle: '直接、简洁；复杂问题再展开；不套固定总结栏目',
    discussionOnly: '用户说"只讨论"时绝不修改任何文件',
    writeupDefaultStyle: 'short',
    obsidianVault: '',
    autoExportToVault: false,
    dateLocale: 'zh-CN',
    memoryPolicy: '重开题目先读 progress.md 与未决问题，不无差别加载全部历史',
  },
};

export function prefsFile(root) { return path.join(root, 'preferences', 'preferences.json'); }
export function prefsMdFile(root) { return path.join(root, 'preferences', 'preferences.md'); }

export function loadPrefs(root) {
  const custom = readJson(prefsFile(root), {});
  const prefs = { ...DEFAULT_PREFS.preferences, ...(custom.preferences || custom || {}) };
  return { schemaVersion: SCHEMA_VERSION, preferences: prefs };
}

export function renderPrefsMd(prefs) {
  const rows = Object.entries(prefs.preferences).map(([k, v]) => `| ${k} | ${String(v).replace(/\|/g, '\\|')} |`).join('\n');
  return `# 用户偏好\n\n> 由 \`tools/re.mjs pref\` 维护；也可以直接编辑本文件对应的 JSON：\`preferences/preferences.json\`。\n\n| 键 | 值 |\n|---|---|\n${rows}\n\n## 说明\n\n- 这些偏好属于用户长期记忆层，跨题目、跨会话生效。\n- 写入个人 Obsidian 笔记库必须由用户明确要求；\`autoExportToVault\` 默认为 false。\n`;
}

export function ensurePrefs(root) {
  const dir = path.join(root, 'preferences');
  ensureDir(dir);
  if (!fs.existsSync(prefsFile(root))) writeJsonAtomic(prefsFile(root), DEFAULT_PREFS);
  const prefs = loadPrefs(root);
  writeTextAtomic(prefsMdFile(root), renderPrefsMd(prefs));
  return prefs;
}

export async function setPref(root, key, value) {
  if (!key || !/^[A-Za-z0-9_.-]+$/.test(key)) throw new Error('偏好键只能是字母数字._-');
  return withLock(root, 'prefs', async () => {
    const prefs = loadPrefs(root);
    let v = value;
    if (v === 'true') v = true; else if (v === 'false') v = false;
    prefs.preferences[key] = v;
    writeJsonAtomic(prefsFile(root), prefs);
    writeTextAtomic(prefsMdFile(root), renderPrefsMd(prefs));
    return prefs;
  });
}

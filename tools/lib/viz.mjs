// 按需可视化：Markdown 表格（聊天内直接可读）+ 独立 HTML（内联 SVG，离线可用，无外部依赖）。
import fs from 'node:fs';
import path from 'node:path';
import { nowIso, ensureDir, safeName, relPosix, formatBytes, shortTime, readText } from './io.mjs';
import { resolveCase, listCases, scanCases } from './cases.mjs';
import { resolveAttemptContext, listAttempts } from './attempts.mjs';
import { loadFindings, loadProgress, loadSessions, isMainScoped, listTimeline, mainScopeTimeline, progressPlain } from './progress.mjs';
import { scanAllDocs } from './knowledge.mjs';

function attemptTitle(caseData, attemptMeta) {
  return `${caseData.title}${attemptMeta ? ` · ${attemptMeta.id}` : ''}`;
}

function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function htmlDoc(title, body) {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: "Segoe UI", "Microsoft YaHei", system-ui, sans-serif; margin: 24px auto; padding: 0 16px; max-width: 1180px; line-height: 1.6; color: #1f2328; background: #ffffff; }
  @media (prefers-color-scheme: dark) { body { color: #e6e6e6; background: #16181c; } .card { background: #1f2328 !important; border-color: #3a3f45 !important; } table th { background: #2a2f36 !important; } }
  h1 { font-size: 22px; } h2 { font-size: 17px; margin-top: 28px; }
  table { border-collapse: collapse; width: 100%; margin: 12px 0; font-size: 14px; }
  th, td { border: 1px solid #d0d7de; padding: 6px 10px; text-align: left; vertical-align: top; }
  th { background: #f6f8fa; }
  code, pre { font-family: Consolas, "Cascadia Mono", monospace; font-size: 13px; }
  pre { background: #f6f8fa; padding: 12px; border-radius: 8px; overflow: auto; }
  .muted { color: #6b7280; font-size: 12px; }
  .card { display: inline-block; border: 1px solid #d0d7de; border-radius: 10px; padding: 12px 16px; margin: 6px 8px 6px 0; background: #fafbfc; }
  .num { font-size: 26px; font-weight: 700; }
  svg { max-width: 100%; height: auto; display: block; margin: 16px 0; }
  .grid { display: flex; flex-wrap: wrap; gap: 8px; }
</style>
</head>
<body>
${body}
<p class="muted">由 RE-Workspace 生成于 ${esc(nowIso())}</p>
</body>
</html>
`;
}

export function writeVizFile(root, kind, title, body) {
  const dir = path.join(root, 'exports');
  ensureDir(dir);
  const name = `viz-${kind}-${nowIso().replace(/[:.]/g, '-')}.html`;
  const file = path.join(dir, name);
  fs.writeFileSync(file, htmlDoc(title, body), 'utf8');
  return file;
}

function table(headers, rows) {
  const head = `| ${headers.join(' | ')} |\n| ${headers.map(() => '---').join(' | ')} |`;
  if (!rows.length) return `${head}\n| （暂无） |${' |'.repeat(headers.length - 1)}`;
  return `${head}\n${rows.map((r) => `| ${r.map((c) => String(c ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ')).join(' | ')} |`).join('\n')}`;
}

function htmlTable(headers, rows) {
  const head = `<tr>${headers.map((h) => `<th>${esc(h)}</th>`).join('')}</tr>`;
  const body = rows.length ? rows.map((r) => `<tr>${r.map((c) => `<td>${esc(c)}</td>`).join('')}</tr>`).join('\n') : `<tr><td colspan="${headers.length}">（暂无）</td></tr>`;
  return `<table>${head}${body}</table>`;
}

// ---------- 题目总览 ----------

export function vizCases(root, filters = {}) {
  const cases = listCases(root, { ...filters, includeArchived: filters.includeArchived !== false });
  const rows = cases.map((c) => {
    const d = c.data;
    const attempts = listAttempts(root, c);
    let ev = 0; let concl = 0;
    for (const a of attempts) {
      const main = (loadFindings(a.dir, d.id).records || []).filter(isMainScoped);
      ev += main.filter((r) => r.type === 'Evidence').length;
      concl += main.filter((r) => r.type === 'Conclusion').length;
    }
    return [d.id, d.title, d.competition, d.status, (d.tags || []).join(', '), attempts.length, ev, concl, shortTime(d.updatedAt)];
  });
  const headers = ['ID', '题目', '比赛', '状态', '标签', '尝试', '证据(主范围)', '结论(主范围)', '最近更新'];
  return {
    markdown: `## 题目列表\n\n${table(headers, rows)}`,
    title: '题目列表',
    body: `<h1>题目列表</h1>${htmlTable(headers, rows)}`,
  };
}

// ---------- 时间线 ----------

function timelineSvg(events) {
  const usable = events.slice(-60);
  if (!usable.length) return '<p>（暂无事件）</p>';
  const rowH = 48;
  const width = 980;
  const height = usable.length * rowH + 30;
  const parts = [`<svg viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="时间线">`];
  parts.push(`<line x1="150" y1="16" x2="150" y2="${height - 16}" stroke="#8b949e" stroke-width="2"/>`);
  usable.forEach((e, i) => {
    const y = 30 + i * rowH;
    parts.push(`<circle cx="150" cy="${y}" r="5" fill="#2f81f7"/>`);
    parts.push(`<text x="20" y="${y + 4}" font-size="12" fill="#57606a">${esc(shortTime(e.ts))}</text>`);
    parts.push(`<text x="168" y="${y + 4}" font-size="13" fill="#1f2328">${esc(`[${e.type}] ${String(e.summary).slice(0, 70)}`)}</text>`);
  });
  parts.push('</svg>');
  return parts.join('\n');
}

export function vizTimeline(root, ref, { attemptId, sessionId, includeBranch = false } = {}) {
  const ctx = resolveAttemptContext(root, ref, { attemptId, sessionId });
  const all = listTimeline(ctx.attemptDir);
  const events = includeBranch ? all : mainScopeTimeline(all, loadSessions(ctx.attemptDir, ctx.caseData.id));
  const rows = events.map((e) => [shortTime(e.ts), e.type, e.summary, (e.refs || []).join(', '), e.sessionId || '']);
  const title = attemptTitle(ctx.caseData, ctx.attemptMeta);
  return {
    markdown: `## 时间线 · ${title}${includeBranch ? '（含分支）' : '（主范围）'}\n\n${table(['时间', '类型', '摘要', '引用', '会话'], rows)}`,
    title: `时间线 · ${title}`,
    body: `<h1>时间线 · ${esc(title)}</h1>${timelineSvg(events)}${htmlTable(['时间', '类型', '摘要'], rows.map((r) => r.slice(0, 3)))}`,
  };
}

// ---------- 目录树 ----------

function dirTree(dir, root, prefix = '') {
  const lines = [];
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }).filter((e) => !e.name.startsWith('.')).sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name)); }
  catch { return lines; }
  entries.forEach((e, i) => {
    const last = i === entries.length - 1;
    const p = path.join(dir, e.name);
    const label = e.isDirectory() ? `${e.name}/` : `${e.name}${e.isFile() ? `  (${formatBytes(fs.statSync(p).size)})` : ''}`;
    lines.push(`${prefix}${last ? '└── ' : '├── '}${label}`);
    if (e.isDirectory() && !['.versions'].includes(e.name)) lines.push(...dirTree(p, root, prefix + (last ? '    ' : '│   ')));
  });
  return lines;
}

export function vizTree(root, ref, { attemptId, sessionId } = {}) {
  const ctx = resolveAttemptContext(root, ref, { attemptId, sessionId });
  const title = attemptTitle(ctx.caseData, ctx.attemptMeta);
  const lines = [`${title}/（尝试 ${ctx.attemptMeta.id}，共享附件在题目根 attachments/）`, ...dirTree(ctx.attemptDir, root)];
  const tree = lines.join('\n');
  return {
    markdown: `## 目录树 · ${title}\n\n\`\`\`text\n${tree}\n\`\`\``,
    title: `目录树 · ${title}`,
    body: `<h1>目录树 · ${esc(title)}</h1><pre>${esc(tree)}</pre>`,
  };
}

// ---------- 证据—结论关系图 ----------

function graphSvg(records, caseData) {
  const main = records.filter((r) => isMainScoped(r) && (r.type !== 'Evidence' || r.origin !== 'ai-summary' || true));
  const evidence = main.filter((r) => r.type === 'Evidence');
  const conclusions = main.filter((r) => r.type === 'Conclusion');
  const facts = main.filter((r) => ['Fact', 'Hypothesis', 'UserCorrection', 'Rejected'].includes(r.type) || (r.type === 'Evidence' && false));
  const nodeW = 240; const nodeH = 42; const gap = 12; const padX = 20;
  const cols = [
    { x: padX, items: evidence },
    { x: padX + (nodeW + 60), items: facts },
    { x: padX + 2 * (nodeW + 60), items: conclusions },
  ];
  const maxRows = Math.max(1, ...cols.map((c) => c.items.length));
  const width = padX * 2 + nodeW * 3 + 120;
  const height = 40 + maxRows * (nodeH + gap) + 20;
  const pos = new Map();
  cols.forEach((c) => c.items.forEach((r, i) => pos.set(r.id, { x: c.x, y: 30 + i * (nodeH + gap), w: nodeW, h: nodeH })));
  const parts = [`<svg viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="证据关系图">`];
  parts.push(`<defs><marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L7,3 L0,6 Z" fill="#8b949e"/></marker></defs>`);
  const link = (fromId, toId, color = '#8b949e', dash = '') => {
    const a = pos.get(fromId); const b = pos.get(toId);
    if (!a || !b) return;
    const x1 = a.x + a.w; const y1 = a.y + a.h / 2;
    const x2 = b.x; const y2 = b.y + b.h / 2;
    const mx = (x1 + x2) / 2;
    parts.push(`<path d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" fill="none" stroke="${color}" stroke-width="1.5" ${dash ? `stroke-dasharray="${dash}"` : ''} marker-end="url(#arrow)"/>`);
  };
  for (const r of main) {
    for (const eid of r.evidenceIds || []) link(eid, r.id);
    if (r.supersedes) link(r.id, r.supersedes, '#cf222e', '5 4');
  }
  const colors = { Evidence: '#0969da', Fact: '#1a7f37', Hypothesis: '#9a6700', Conclusion: '#8250df', UserCorrection: '#bf3989', Rejected: '#cf222e' };
  for (const [id, p] of pos) {
    const r = main.find((x) => x.id === id);
    const color = colors[r?.type] || '#57606a';
    const label = `${id} ${r?.type || ''} ${String(r?.statement || '').slice(0, 16)}`.slice(0, 30);
    parts.push(`<g><rect x="${p.x}" y="${p.y}" width="${p.w}" height="${p.h}" rx="8" fill="#ffffff" stroke="${color}" stroke-width="1.5"/><text x="${p.x + 8}" y="${p.y + 26}" font-size="11" fill="#1f2328">${esc(label)}</text></g>`);
  }
  parts.push('</svg>');
  const legend = `<p class="muted">蓝=证据，绿=事实，黄=假设，紫=结论，粉=用户纠正，红=已否定；箭头表示引用/否定关系。</p>`;
  return legend + parts.join('\n');
}

export function vizGraph(root, ref, { attemptId, sessionId, includeBranch = false } = {}) {
  const ctx = resolveAttemptContext(root, ref, { attemptId, sessionId });
  const title = attemptTitle(ctx.caseData, ctx.attemptMeta);
  const records = (loadFindings(ctx.attemptDir, ctx.caseData.id).records || []);
  const main = includeBranch ? records : records.filter(isMainScoped);
  const lines = [];
  for (const r of main) {
    if ((r.evidenceIds || []).length) lines.push(`- **${r.id}** ${r.type}「${String(r.statement).slice(0, 50)}」← ${r.evidenceIds.join('、')}`);
    if (r.supersedes) lines.push(`- **${r.id}** ${r.type} 否定/替代 ${r.supersedes}`);
    if ((r.conflictsWith || []).length) lines.push(`- **${r.id}** 与 ${r.conflictsWith.join('、')} 冲突`);
  }
  const md = lines.length ? lines.join('\n') : '- （暂无关系）';
  return {
    markdown: `## 证据—结论关系 · ${title}\n\n${md}`,
    title: `证据—结论关系 · ${title}`,
    body: `<h1>证据—结论关系 · ${esc(title)}</h1>${graphSvg(main, ctx.caseData)}`,
  };
}

export function vizMatrix(root, ref, { attemptId, sessionId, includeBranch = false } = {}) {
  const ctx = resolveAttemptContext(root, ref, { attemptId, sessionId });
  const title = attemptTitle(ctx.caseData, ctx.attemptMeta);
  const records = loadFindings(ctx.attemptDir, ctx.caseData.id).records || [];
  const main = includeBranch ? records : records.filter(isMainScoped);
  const ev = main.filter((r) => r.type === 'Evidence');
  const claims = main.filter((r) => ['Fact', 'Conclusion', 'Hypothesis'].includes(r.type));
  const rows = claims.map((r) => {
    const cited = (r.evidenceIds || []).map((id) => {
      const e = main.find((x) => x.id === id);
      return `${id}${e ? `（${e.statement.slice(0, 24)}）` : '（缺失）'}`;
    }).join('；') || '—';
    const basis = (r.basis || []).join('、') || '—';
    return [r.id, r.type, r.statement, cited, basis, r.status];
  });
  const headers = ['判断', '类型', '内容', '引用证据', '判断依据', '状态'];
  const evRows = ev.map((e) => [e.id, e.origin, e.statement, e.independent === false ? '否（AI 摘要）' : '是', e.sources?.[0]?.file || '—']);
  return {
    markdown: `## 证据—结论对应表 · ${title}\n\n${table(headers, rows)}\n\n### 证据清单\n\n${table(['证据', '来源类型', '说明', '独立证据', '文件'], evRows)}`,
    title: `证据—结论对应表 · ${title}`,
    body: `<h1>证据—结论对应表 · ${esc(title)}</h1>${htmlTable(headers, rows)}<h2>证据清单</h2>${htmlTable(['证据', '来源类型', '说明', '独立证据', '文件'], evRows)}`,
  };
}

export function vizProgress(root, ref, { attemptId, sessionId } = {}) {
  const ctx = resolveAttemptContext(root, ref, { attemptId, sessionId });
  const title = attemptTitle(ctx.caseData, ctx.attemptMeta);
  const progress = loadProgress(ctx.attemptDir, ctx.caseData.id);
  const findings = loadFindings(ctx.attemptDir, ctx.caseData.id).records || [];
  const main = findings.filter(isMainScoped);
  const counts = {
    evidence: main.filter((r) => r.type === 'Evidence').length,
    fact: main.filter((r) => r.type === 'Fact').length,
    hyp: main.filter((r) => r.type === 'Hypothesis' && r.status === 'open').length,
    conclusion: main.filter((r) => r.type === 'Conclusion').length,
    rejected: main.filter((r) => r.status === 'rejected').length,
    sessions: (loadSessions(ctx.attemptDir, ctx.caseData.id).sessions || []).length,
  };
  const cards = `<div class="grid">
    <div class="card"><div class="num">${counts.evidence}</div>证据</div>
    <div class="card"><div class="num">${counts.fact}</div>事实</div>
    <div class="card"><div class="num">${counts.hyp}</div>未确认假设</div>
    <div class="card"><div class="num">${counts.conclusion}</div>结论</div>
    <div class="card"><div class="num">${counts.rejected}</div>已否定</div>
    <div class="card"><div class="num">${counts.sessions}</div>关联会话</div>
  </div>`;
  const md = progressPlain(root, ctx.attemptDir, ctx.caseData, ctx.attemptMeta);
  return {
    markdown: `## 进度概览 · ${title}\n\n` + `- 证据 ${counts.evidence} / 事实 ${counts.fact} / 未确认 ${counts.hyp} / 结论 ${counts.conclusion} / 已否定 ${counts.rejected} / 会话 ${counts.sessions}\n\n${md}`,
    title: `进度概览 · ${title}`,
    body: `<h1>进度概览 · ${esc(title)}</h1>${cards}<h2>进度摘要</h2><pre>${esc(md)}</pre>`,
  };
}

export function vizCompare(root, refA, refB, { attemptA, attemptB, sessionId } = {}) {
  const a = resolveAttemptContext(root, refA, { attemptId: attemptA, sessionId });
  const b = resolveAttemptContext(root, refB, { attemptId: attemptB, sessionId });
  const load = (ctx) => {
    const f = loadFindings(ctx.attemptDir, ctx.caseData.id).records || [];
    const main = f.filter(isMainScoped);
    const p = loadProgress(ctx.attemptDir, ctx.caseData.id);
    return {
      data: ctx.caseData, attempt: ctx.attemptMeta, progress: p, main,
      counts: { fact: main.filter((r) => r.type === 'Fact').length, hyp: main.filter((r) => r.type === 'Hypothesis' && r.status === 'open').length, conclusion: main.filter((r) => r.type === 'Conclusion').length, rejected: main.filter((r) => r.status === 'rejected').length },
    };
  };
  const A = load(a); const B = load(b);
  const titleA = `${A.data.title}[${A.attempt.id}]`; const titleB = `${B.data.title}[${B.attempt.id}]`;
  const rows = [
    ['题目', A.data.title, B.data.title],
    ['尝试', `${A.attempt.id} ${A.attempt.label}`, `${B.attempt.id} ${B.attempt.label}`],
    ['比赛', A.data.competition, B.data.competition],
    ['状态（题目/尝试）', `${A.data.status}/${A.attempt.status}`, `${B.data.status}/${B.attempt.status}`],
    ['标签', (A.data.tags || []).join(', '), (B.data.tags || []).join(', ')],
    ['摘要', A.progress.summary || '—', B.progress.summary || '—'],
    ['已确认/结论', `${A.counts.fact + A.counts.conclusion}`, `${B.counts.fact + B.counts.conclusion}`],
    ['未确认假设', `${A.counts.hyp}`, `${B.counts.hyp}`],
    ['已否定', `${A.counts.rejected}`, `${B.counts.rejected}`],
    ['遗留问题', (A.progress.openQuestions || []).join('；') || '—', (B.progress.openQuestions || []).join('；') || '—'],
    ['更新', shortTime(A.data.updatedAt), shortTime(B.data.updatedAt)],
  ];
  return {
    markdown: `## 题目/尝试对比\n\n${table(['项目', titleA, titleB], rows)}`,
    title: '题目/尝试对比',
    body: `<h1>题目/尝试对比</h1>${htmlTable(['项目', titleA, titleB], rows)}`,
  };
}

export function vizKnowledgeMap(root) {
  const docs = scanAllDocs(root).filter((d) => d.kind === 'knowledge');
  const topics = new Map();
  for (const d of docs) {
    const t = d.topic || '未分组';
    if (!topics.has(t)) topics.set(t, []);
    topics.get(t).push(d);
  }
  const rows = [...topics.entries()].map(([t, list]) => [t, list.length, list.map((d) => d.title).join('；')]);
  const tags = new Map();
  for (const d of docs) for (const t of d.tags || []) tags.set(t, (tags.get(t) || 0) + 1);
  const tagRows = [...tags.entries()].sort((a, b) => b[1] - a[1]).map(([t, n]) => [t, n]);
  return {
    markdown: `## 知识库概览\n\n${table(['主题', '数量', '条目'], rows)}\n\n### 标签\n\n${table(['标签', '出现次数'], tagRows)}`,
    title: '知识库概览',
    body: `<h1>知识库概览</h1>${htmlTable(['主题', '数量', '条目'], rows)}<h2>标签</h2>${htmlTable(['标签', '出现次数'], tagRows)}`,
  };
}

export function vizStats(root) {
  const { cases } = scanCases(root);
  const docs = scanAllDocs(root);
  const byStatus = {};
  let attemptCount = 0;
  for (const c of cases) { byStatus[c.data.status] = (byStatus[c.data.status] || 0) + 1; attemptCount += listAttempts(root, c).length; }
  const knowledge = docs.filter((d) => d.kind === 'knowledge');
  const refs = docs.filter((d) => d.kind === 'reference');
  const byOrigin = {};
  for (const d of docs) byOrigin[d.origin] = (byOrigin[d.origin] || 0) + 1;
  const rows = [
    ['题目总数', cases.length],
    ['尝试总数', attemptCount],
    ['题目状态', Object.entries(byStatus).map(([k, v]) => `${k}=${v}`).join(' ') || '—'],
    ['知识条目', knowledge.length],
    ['参考条目', refs.length],
    ['来源分布', Object.entries(byOrigin).map(([k, v]) => `${k}=${v}`).join(' ') || '—'],
  ];
  return {
    markdown: `## 工作区统计\n\n${table(['项目', '数值'], rows)}`,
    title: '工作区统计',
    body: `<h1>工作区统计</h1>${htmlTable(['项目', '数值'], rows)}`,
  };
}

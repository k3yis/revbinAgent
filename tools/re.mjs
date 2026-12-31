#!/usr/bin/env node
// RevBin 工作区 CLI（无 GUI 二开版）。第三轮：独立尝试/空白隔离/生命周期/只读模式。
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs, flagString, flagBool, flagList, requireFlag } from './lib/args.mjs';
import { withLock } from './lib/lock.mjs';
import { readText, writeJsonAtomic } from './lib/io.mjs';
import { loadConfig, setConfigKey, configFile } from './lib/config.mjs';
import {
  listCases, resolveCase, renameCase, archiveCase, setCaseStatus, listLegacyCases, caseListLine,
  CASE_STATUSES, touchCase,
} from './lib/cases.mjs';
import {
  newCase, linkSession, addNote, listAttempts, listAttemptsWithSessions, resolveAttemptContext,
  currentSessionBindings, newAttempt, setAttemptStatus, renameAttempt, ensureAttemptsLayoutLocked,
  touchAttempt, findAttempt, ATTEMPT_STATUSES,
} from './lib/attempts.mjs';
import { addAttachments, listAttachments } from './lib/attachments.mjs';
import {
  addEvidence, addFinding, rejectFinding, confirmFinding, updateFinding, listFindings, showFinding,
  getConflicts, mergeBranchFindings, findingLine, branchScopeFor,
} from './lib/findings.mjs';
import {
  loadProgress, saveProgress, progressPlain, progressBrief, refreshProgress, listTimeline, appendTimelineEvent,
  loadFindings, isMainScoped, loadSessions, mainScopeTimeline,
} from './lib/progress.mjs';
import {
  addDoc, listDocs, findDoc, updateDoc, confirmDoc, deprecateDoc, docListLine, loadPrefs, setPref,
  DEFAULT_PREFS,
} from './lib/knowledge.mjs';
import { search, rebuildIndex, indexStatus, resultLine } from './lib/search.mjs';
import { draftWriteup, exportWriteup, checkWriteup, STYLES } from './lib/writeup.mjs';
import {
  vizCases, vizTimeline, vizTree, vizGraph, vizMatrix, vizProgress, vizCompare, vizKnowledgeMap, vizStats, writeVizFile,
} from './lib/viz.mjs';
import { createBackup, listBackups, verifyBackup, restoreBackup, backupLine, initWorkspace } from './lib/backup.mjs';
import { doctor, migrate } from './lib/doctor.mjs';
import { importWiki, importLegacyCase } from './lib/migration.mjs';
import {
  startRun, recordRunEvent, endRun, snapshotRun, listRuns, showRun, END_REASONS,
} from './lib/runs.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = path.resolve(HERE, '..');

const HELP = `RevBin 工作区 CLI（供 DeepSeek Harness 对话调用，无需 GUI）

用法：node tools/re.mjs <命令> [参数]   （--json 机器可读；--readonly 严格只读；--session 会话ID 默认取 DSH_SESSION_ID）
通用上下文参数：--attempt <尝试ID>（缺省：会话绑定的尝试，否则题目默认尝试）

题目与尝试：
  case new --title <题名> --competition <比赛> [--tags a,b] [--status s] [--session ID]
  case list [--competition 比赛] [--tag t] [--status 题目状态] [--query 词] [--since ISO] [--until ISO] [--all] [--sort recent|created|title]
            默认含 active/paused/solved（不含 archived）；--sort recent 按最近活动
  case open <题目> [--attempt ID] [--session ID] [--label 名] [--detail]   继续：关联会话到尝试（分支角色保留）并输出摘要
  case resume <题目> [--attempt ID] [--detail]                           只读查看指定尝试（不关联会话、不写盘）
  case review <题目> [--attempt ID] [--detail]                           历史复盘（只读，列出全部尝试并查看指定/默认尝试）
  case current [--session ID]                                            当前会话绑定的题目+尝试
  case sessions <题目> [--attempt ID]                                    该尝试的会话列表
  case link <题目> [--attempt ID] [--session ID] [--role main|branch|discussion] [--label 名] [--parent 会话] [--topic 主题]
  case rename <题目> --title <新名> [--no-move] | case archive <题目> | case status <题目> --status active|paused|solved|archived
  case legacy                                                            列出原项目 app/cases 旧档案及是否已导入
  attempt list <题目>                                                    列出全部尝试（不删除任何旧尝试）
  attempt new <题目> --mode redo|blank [--label 名] [--session 新会话ID]   独立重做(redo) / 空白评测(blank)；必须使用新会话
  attempt show <题目> --attempt ID | attempt status <题目> --attempt ID --status active|paused|solved|abandoned
  attempt rename <题目> --attempt ID --label <新名>

记录（按尝试隔离）：
  attach add <题目> <文件...> | attach list <题目>                        共享原始附件（去重/失败回滚）
  note add <题目> --title <标题> --body ... | --body-file <路径> [--session ID]
  evidence add <题目> --file <路径> | --from <尝试内相对路径> --quote "原文" | --note "AI观察" [--label ..] [--location ..]
  evidence list <题目> [--include-branch]
  finding add <题目> --type Fact|Hypothesis|Conclusion|Rejected|UserCorrection --statement ".." [--key k]
              [--evidence E-..] [--basis F-..] [--supersedes F-.. --reason ".."] [--conflicts-with F-..] [--tags ..] [--confidence ..]
  finding list <题目> [--type ..] [--status ..] [--branch 会话] [--include-branch] | finding show <题目> <ID>
  finding conflicts <题目> | finding reject <题目> <ID> --reason ".." [--by user|ai]
  finding confirm <题目> <ID> [--by user] | finding update <题目> <ID> [--statement ..] [--key ..] [--tags ..] [--evidence ..] [--confidence ..] [--reason ..]
  progress show <题目> [--brief] | progress set <题目> [--status 尝试状态] [--summary ..] [--focus ..] [--interruption ..]
  progress add <题目> [--completed ..] [--resource ..] [--question ..] | progress remove <题目> --field F --value V | progress render <题目>
  timeline list <题目> [--limit N] [--include-branch] | timeline add <题目> --type .. --summary .. [--refs ..]
  branch link <题目> --session 会话 --label 名 --parent 主会话 | branch list <题目> | branch merge <题目> --from 会话 --ids F-..
  run start <题目> [--attempt ID] [--note 说明] | run event <题目> --type .. --summary .. | run snapshot <题目>
  run end <题目> --reason user-stop|user-pause|model-error|tool-error|context-limit|budget-exhausted|unknown [--error 详情] [--detail ..]
  run list <题目> | run show <题目> [--run run-0001] | run current <题目>

知识/检索/题解/可视化/运维：
  knowledge add|list|show|update|confirm|deprecate ... | reference add|list|show|update|confirm|deprecate ...
  pref list|get <键>|set <键> <值> | search <词> [--kind case|attempt|note|attachment|knowledge|reference|all]
       [--case ID] [--attempt ID] [--all-attempts] [--tag ..] [--competition ..] [--status ..] [--origin ..] [--limit N]
       默认只返回当前尝试的主范围记录；空白尝试强制只隔离自身；--readonly 不创建索引文件
  index status | index rebuild | writeup draft <题目> --style short|detailed|contest|review|knowledge|handoff [--force]
  writeup check <题目> | writeup export <题目> --to <目录> [--name 文件名] [--force]   （默认只导出当前尝试主范围自包含档案）
  viz cases|timeline|tree|graph|matrix|progress|compare|knowledge|stats ... [--attempt ID] [--include-branch] [--html]
  backup create|list|verify|restore ... | doctor [--repair] | migrate | import wiki|legacy <app 目录> [--apply]
  config show|set|path | init
`;

function printJson(obj) { process.stdout.write(`${JSON.stringify(obj, null, 2)}\n`); }

function formatDoctorReport(rep) {
  const lines = [];
  lines.push(`体检：${rep.ok ? '通过' : '发现问题'}（题目 ${rep.caseCount} 个）`);
  if (rep.errors.length) lines.push('错误：', ...rep.errors.map((e) => `  - ${e}`));
  if (rep.warnings.length) lines.push('警告：', ...rep.warnings.map((w) => `  - ${w}`));
  if (rep.fixed.length) lines.push('已修复：', ...rep.fixed.map((f) => `  - ${f}`));
  return lines.join('\n');
}

function isWriteCommand(cmd, positional, flags) {
  const sub = positional[1];
  switch (cmd) {
    case 'init': return true;
    case 'config': return sub === 'set';
    case 'case': return ['new', 'rename', 'archive', 'status', 'link', 'open'].includes(sub);
    case 'attempt': return ['new', 'status', 'rename'].includes(sub);
    case 'branch': return ['link', 'merge'].includes(sub);
    case 'attach': return sub === 'add';
    case 'note': return sub === 'add';
    case 'evidence': return sub === 'add';
    case 'finding': return ['add', 'reject', 'confirm', 'update'].includes(sub);
    case 'progress': return ['set', 'add', 'remove', 'render'].includes(sub);
    case 'timeline': return sub === 'add';
    case 'knowledge':
    case 'reference': return ['add', 'update', 'confirm', 'deprecate'].includes(sub);
    case 'pref': return sub === 'set';
    case 'index': return sub === 'rebuild';
    case 'writeup': return sub === 'draft' || sub === 'export';
    case 'viz': return flagBool(flags, 'html');
    case 'backup': return sub === 'create' || sub === 'restore';
    case 'doctor': return flagBool(flags, 'repair');
    case 'migrate': return true;
    case 'import': return flagBool(flags, 'apply');
    case 'run': return ['start', 'event', 'end', 'snapshot'].includes(sub);
    default: return false;
  }
}

async function run(argv) {
  const { positional, flags } = parseArgs(argv);
  const cmd = positional[0] || 'help';
  const asJson = flagBool(flags, 'json');
  const readonly = flagBool(flags, 'readonly') || process.env.RE_READONLY === '1';
  // 工作区根：与 bridge.mjs / verify.mjs 一致，两个环境变量都接受（--root 优先）。
  const root = flagString(flags, 'root')
    ? path.resolve(flagString(flags, 'root'))
    : path.resolve(process.env.RE_WORKSPACE_HOME || process.env.CTF_WORKSPACE_ROOT || DEFAULT_ROOT);
  const sessionId = flagString(flags, 'session') || process.env.DSH_SESSION_ID || null;
  const attemptId = flagString(flags, 'attempt');
  const ctxOpts = (extra = {}) => ({ attemptId, sessionId, ...extra });
  let _blankCache;
  const blankContext = () => {
    if (_blankCache === undefined) {
      _blankCache = sessionId ? (currentSessionBindings(root, sessionId).find((b) => b.attempt.meta.isolation === 'blank') || null) : null;
    }
    return _blankCache;
  };

  if (cmd === 'help' || flags.help) { console.log(HELP); return; }
  if (cmd === '__version') { console.log('re-workspace 3'); return; }
  if (readonly && isWriteCommand(cmd, positional, flags)) {
    throw new Error(`只读模式（--readonly）禁止写操作：${cmd} ${positional.slice(1).join(' ')}`.trim());
  }

  switch (cmd) {
    case 'init': {
      if (blankContext()) throw new Error('空白评测隔离：处于空白尝试的会话不能初始化/改写工作区配置。');
      initWorkspace(root);
      if (asJson) printJson({ ok: true, root, config: configFile(root) });
      else console.log(`工作区已就绪：${root}`);
      return;
    }

    case 'config': {
      const sub = positional[1] || 'show';
      if (sub === 'path') { if (asJson) printJson({ file: configFile(root) }); else console.log(configFile(root)); return; }
      if (sub === 'show') { const cfg = loadConfig(root); if (asJson) printJson(cfg); else console.log(JSON.stringify(cfg, null, 2)); return; }
      if (sub === 'set') {
        const key = positional[2]; const value = positional.slice(3).join(' ');
        if (!key || value === '') throw new Error('用法：re config set <键> <值>');
        const v = setConfigKey(root, key, value);
        if (asJson) printJson({ key, value: v }); else console.log(`已设置 ${key} = ${JSON.stringify(v)}`);
        return;
      }
      throw new Error(`未知 config 子命令：${sub}`);
    }

    case 'case': {
      const sub = positional[1];
      if (sub === 'new') {
        if (blankContext()) throw new Error('空白评测隔离：处于空白尝试的会话不能新建题目档案；请在新会话中进行。');
        const c = await newCase(root, {
          title: requireFlag(flags, 'title', '题目名称'), competition: flagString(flags, 'competition'),
          tags: flagList(flags, 'tags'), status: flagString(flags, 'status'), aliases: flagList(flags, 'aliases'),
        });
        let linked = null;
        if (sessionId) linked = await linkSession(root, c.data.id, { sessionId, label: flagString(flags, 'label') || '主会话' });
        const freshCase = resolveCase(root, c.data.id);
        const att = listAttempts(root, freshCase).find((a) => a.meta.mode === 'main') || listAttempts(root, freshCase)[0];
        if (asJson) printJson({ case: freshCase.data, relPath: freshCase.rel, attempt: att.meta, session: linked?.entry || null });
        else console.log(`已创建题目：${freshCase.data.id}\n路径：${freshCase.rel}（尝试 ${att.meta.id}）\n比赛：${freshCase.data.competition}　标题：${freshCase.data.title}　题目状态：${freshCase.data.status}　尝试状态：${att.meta.status}`);
        return;
      }
      if (sub === 'list' || sub === 'find') {
        let list = listCases(root, {
          competition: flagString(flags, 'competition'), tag: flagList(flags, 'tag'), status: flagString(flags, 'status'),
          query: sub === 'find' ? (positional[2] || flagString(flags, 'query')) : flagString(flags, 'query'),
          since: flagString(flags, 'since'), until: flagString(flags, 'until'),
          includeArchived: flagBool(flags, 'all') || flagBool(flags, 'include-archived'), sort: flagString(flags, 'sort', 'recent'),
        });
        const blank = blankContext();
        if (blank) {
          list = list.filter((c) => c.data.id === blank.case.data.id).map((c) => ({ ...c, data: { ...c.data, attempts: [blank.attempt.meta.id] } }));
        }
        if (asJson) printJson(list.map((c) => ({ ...c.data, relPath: c.rel, attempts: listAttempts(root, c).map((a) => a.meta) })));
        else if (!list.length) console.log('（没有匹配的题目）');
        else console.log(list.map(caseListLine).join('\n'));
        return;
      }
      if (sub === 'open' || sub === 'resume') {
        const ref = positional[2] || flagString(flags, 'id') || flagString(flags, 'title');
        if (!ref) throw new Error('用法：re case open <题目ID|标题|比赛/标题>');
        let entry = null;
        if (sub === 'open' && !flagBool(flags, 'no-link') && sessionId) {
          const linked = await linkSession(root, ref, {
            sessionId, attemptId, label: flagString(flags, 'label'),
            role: flagString(flags, 'role'), parentSessionId: flagString(flags, 'parent'), topic: flagString(flags, 'topic'),
          });
          entry = linked.entry;
        }
        const ctx = resolveAttemptContext(root, ref, { attemptId: attemptId || entry?.attemptId, sessionId });
        // 若刚 link 到某尝试，按该尝试显示
        let shown = ctx;
        if (sub === 'open' && entry) {
          const attempts = listAttempts(root, ctx.case);
          const bound = currentSessionBindings(root, sessionId || '').find((b) => b.case.data.id === ctx.caseData.id);
          if (bound) shown = resolveAttemptContext(root, ref, { attemptId: bound.attempt.meta.id });
        }
        const detail = flagBool(flags, 'detail');
        const brief = progressBrief(root, shown.attemptDir, shown.caseData, shown.attemptMeta);
        const progress = detail ? progressPlain(root, shown.attemptDir, shown.caseData, shown.attemptMeta) : null;
        if (asJson) printJson({ case: shown.caseData, relPath: shown.case.rel, attempt: shown.attemptMeta, session: entry, brief, ...(detail ? { progress } : {}) });
        else {
          if (entry) console.log(`【会话】已关联 ${entry.sessionId}（${entry.role}）→ ${shown.attemptMeta.id}${entry.role === 'branch' ? `：${entry.label}` : ''}`);
          console.log(brief);
          if (detail) { console.log(''); console.log(progress); }
          else console.log('（简洁摘要；详细内容用 `case resume <题目> --detail` 或 `progress show <题目>`）');
        }
        return;
      }
      if (sub === 'review') {
        const ref = positional[2] || flagString(flags, 'id') || flagString(flags, 'title');
        if (!ref) throw new Error('用法：re case review <题目> [--attempt ID] [--detail]');
        const blank = blankContext();
        let list = listAttemptsWithSessions(root, ref, sessionId);
        if (blank) list = list.filter((a) => a.id === blank.attempt.meta.id && a.bound);
        const shown = resolveAttemptContext(root, ref, { attemptId, sessionId: (attemptId || blank) ? sessionId : null });
        const detail = flagBool(flags, 'detail');
        const brief = progressBrief(root, shown.attemptDir, shown.caseData, shown.attemptMeta);
        const progress = detail ? progressPlain(root, shown.attemptDir, shown.caseData, shown.attemptMeta) : null;
        if (asJson) printJson({ case: shown.caseData, attempts: list, attempt: shown.attemptMeta, brief, readOnly: true, ...(detail ? { progress } : {}) });
        else {
          console.log('【历史复盘】只读：不改变会话绑定、不写任何文件');
          console.log(list.map((a) => `  ${a.id}  ${a.status.padEnd(8)} ${a.mode}/${a.isolation}  「${a.label}」  session=${a.sessionIds.join(',') || '-'}${a.bound ? '  ← 当前会话' : ''}`).join('\n'));
          console.log('');
          console.log(brief);
          if (detail) { console.log(''); console.log(progress); }
          else console.log('（详细内容用 `case review <题目> --attempt ID --detail`）');
        }
        return;
      }
      if (sub === 'legacy') {
        if (blankContext()) throw new Error('空白评测隔离：处于空白尝试的会话不能查看旧项目档案。');
        const legacy = listLegacyCases(root);
        if (asJson) printJson(legacy);
        else if (!legacy.length) console.log('（app/cases 下没有原项目旧档案）');
        else console.log(legacy.map((x) => `${x.name}  ${x.importedId ? `已导入 ${x.importedId}` : '未导入'}  标题=${x.metaTitle || x.name}  (${x.rel})`).join('\n'));
        return;
      }
      if (sub === 'rename') {
        if (blankContext()) throw new Error('空白评测隔离：处于空白尝试的会话不能重命名题目。');
        const r = await renameCase(root, positional[2], requireFlag(flags, 'title', '新标题'), { move: flagBool(flags, 'move', true) });
        if (asJson) printJson({ case: r.data, relPath: r.rel, oldTitle: r.oldTitle });
        else console.log(`已重命名：「${r.oldTitle}」→「${r.data.title}」\n路径：${r.rel}`);
        return;
      }
      if (sub === 'archive') {
        if (blankContext()) throw new Error('空白评测隔离：处于空白尝试的会话不能归档题目。');
        const r = await archiveCase(root, positional[2]);
        if (asJson) printJson(r.data); else console.log(`已归档（未删除）：${r.data.id} ${r.data.competition} / ${r.data.title}`);
        return;
      }
      if (sub === 'status') {
        if (blankContext()) throw new Error('空白评测隔离：处于空白尝试的会话不能修改题目状态。');
        const r = await setCaseStatus(root, positional[2], requireFlag(flags, 'status', '状态'), { sessionId });
        if (asJson) printJson(r.data); else console.log(`题目状态已更新：${r.data.id} → ${r.data.status}`);
        return;
      }
      if (sub === 'link') {
        const r = await linkSession(root, positional[2], ctxOpts({
          label: flagString(flags, 'label'), role: flagString(flags, 'role'),
          parentSessionId: flagString(flags, 'parent'), topic: flagString(flags, 'topic'),
        }));
        if (asJson) printJson({ case: r.case.data, attempt: r.attempt.meta, entry: r.entry, sessions: r.sessions });
        else console.log(`已关联会话：${r.entry.sessionId} → ${r.case.data.id} ${r.case.data.title} [${r.attempt.meta.id}]（${r.entry.role}${r.entry.role === 'branch' ? `：${r.entry.label}` : ''}）`);
        return;
      }
      if (sub === 'sessions') {
        const ctx = resolveAttemptContext(root, positional[2], ctxOpts());
        const s = loadSessions(ctx.attemptDir, ctx.caseData.id);
        if (asJson) printJson({ ...s, attemptId: ctx.attemptMeta.id });
        else console.log((s.sessions || []).length ? s.sessions.map((x) => `${x.sessionId}  ${x.role}  ${x.label || ''}${x.parentSessionId ? `  parent=${x.parentSessionId}` : ''}  ${x.lastActiveAt || ''}`).join('\n') : '（该尝试尚未关联会话）');
        return;
      }
      if (sub === 'current') {
        const cases = currentSessionBindings(root, sessionId);
        if (asJson) printJson(cases.map((x) => ({ case: x.case.data, attempt: x.attempt.meta, session: x.entry })));
        else if (!cases.length) console.log(`当前会话${sessionId ? `（${sessionId}）` : ''}尚未关联题目。`);
        else console.log(cases.map((x) => `${x.case.data.id}  ${x.case.data.competition} / ${x.case.data.title}  [尝试 ${x.attempt.meta.id} ${x.attempt.meta.label} ${x.attempt.meta.status}]  [${x.entry.role}${x.entry.role === 'branch' ? `:${x.entry.label}` : ''}]`).join('\n'));
        return;
      }
      throw new Error(`未知 case 子命令：${sub || '(空)'}`);
    }

    case 'attempt': {
      const sub = positional[1];
      if (sub === 'list') {
        let list = listAttemptsWithSessions(root, positional[2], sessionId);
        const blank = blankContext();
        if (blank) list = list.filter((a) => a.id === blank.attempt.meta.id);
        if (asJson) printJson(list);
        else console.log(list.length ? list.map((a) => `${a.id}  ${a.status.padEnd(8)} ${a.mode}/${a.isolation}  「${a.label}」  session=${a.sessionIds.join(',') || '-'}${a.bound ? '  ← 当前会话' : ''}${a.legacy ? '  (旧平铺读取)' : ''}`).join('\n') : '（暂无尝试）');
        return;
      }
      if (sub === 'new') {
        const mode = flagString(flags, 'mode', 'redo');
        const r = await newAttempt(root, positional[2], { mode, label: flagString(flags, 'label'), sessionId });
        if (asJson) printJson({ case: r.case.data, attempt: r.attempt.meta, session: r.entry });
        else console.log(`已创建独立尝试：${r.attempt.meta.id}「${r.attempt.meta.label}」（mode=${r.attempt.meta.mode}，isolation=${r.attempt.meta.isolation}）\n题目：${r.case.data.title}　旧尝试均保留\n会话 ${r.entry.sessionId} 已绑定到新尝试`);
        return;
      }
      if (sub === 'show') {
        const ctx = resolveAttemptContext(root, positional[2], ctxOpts());
        const brief = progressBrief(root, ctx.attemptDir, ctx.caseData, ctx.attemptMeta);
        if (asJson) printJson({ case: ctx.caseData, attempt: ctx.attemptMeta, brief });
        else console.log(brief);
        return;
      }
      if (sub === 'status') {
        const r = await setAttemptStatus(root, positional[2], { attemptId, status: requireFlag(flags, 'status', '尝试状态'), sessionId });
        if (asJson) printJson({ case: r.case.data, attempt: r.attempt.meta });
        else console.log(`尝试状态已更新：${r.attempt.meta.id} → ${r.attempt.meta.status}`);
        return;
      }
      if (sub === 'rename') {
        const r = await renameAttempt(root, positional[2], { attemptId, label: requireFlag(flags, 'label', '尝试名称') });
        if (asJson) printJson(r.attempt.meta); else console.log(`已重命名尝试：${r.attempt.meta.id} → ${r.attempt.meta.label}`);
        return;
      }
      throw new Error(`未知 attempt 子命令：${sub || '(空)'}`);
    }

    case 'branch': {
      const sub = positional[1];
      if (sub === 'link') {
        const r = await linkSession(root, positional[2], ctxOpts({
          sessionId: requireFlag(flags, 'session', '会话ID'), label: flagString(flags, 'label'),
          role: 'branch', parentSessionId: flagString(flags, 'parent'), topic: flagString(flags, 'topic'),
        }));
        if (asJson) printJson({ case: r.case.data, attempt: r.attempt.meta, entry: r.entry, sessions: r.sessions });
        else console.log(`已关联讨论分支：${r.entry.label}（${r.entry.sessionId}）→ ${r.attempt.meta.id}，父会话：${r.entry.parentSessionId || '（无）'}`);
        return;
      }
      if (sub === 'list') {
        const ctx = resolveAttemptContext(root, positional[2], ctxOpts());
        const s = loadSessions(ctx.attemptDir, ctx.caseData.id);
        const branches = (s.sessions || []).filter((x) => x.role === 'branch');
        if (asJson) printJson(branches);
        else console.log(branches.length ? branches.map((b) => `${b.sessionId}  ${b.label || ''}  parent=${b.parentSessionId || '-'}  ${b.lastActiveAt || ''}`).join('\n') : '（暂无讨论分支）');
        return;
      }
      if (sub === 'merge') {
        const r = await mergeBranchFindings(root, positional[2], ctxOpts({ fromSession: requireFlag(flags, 'from', '分支会话ID'), ids: flagList(flags, 'ids') }));
        if (asJson) printJson({ attempt: r.attempt, merged: r.merged, skipped: r.skipped, appliedRejections: r.appliedRejections || [], reviewRequired: r.reviewRequired || [] });
        else {
          console.log(`已合并：${r.merged.join('、') || '（无）'}${r.skipped.length ? `\n跳过：${r.skipped.map((s) => `${s.id}（${s.reason}）`).join('；')}` : ''}`);
          if ((r.appliedRejections || []).length) console.log(`已应用否定：${r.appliedRejections.map((x) => `${x.by} → ${x.target}`).join('、')}`);
          if ((r.reviewRequired || []).length) console.log(`⚠ 进入待复核：${r.reviewRequired.join('、')}`);
        }
        return;
      }
      throw new Error(`未知 branch 子命令：${sub || '(空)'}`);
    }

    case 'attach': {
      const sub = positional[1];
      if (sub === 'add') {
        if (blankContext()) throw new Error('空白评测隔离：处于空白尝试的会话不能修改共享附件（共享附件属于题目级，请在主尝试添加或新建题目）。');
        const files = positional.slice(3);
        if (!files.length) throw new Error('用法：re attach add <题目> <文件...>');
        const r = await addAttachments(root, positional[2], files, { sessionId, attemptId });
        if (asJson) printJson({ added: r.added, skipped: r.skipped, attempt: r.attempt });
        else {
          console.log(`已添加共享附件 ${r.added.length} 个（事件记入尝试 ${r.attempt.id}）：`);
          for (const a of r.added) console.log(`  ${a.id}  ${a.file}  (sha256 ${a.sha256.slice(0, 12)}…)`);
          for (const s of r.skipped) console.log(`  跳过（内容相同或重复）：${s.source}${s.existing ? ` → ${s.existing.id}` : s.duplicateOf ? ` → 同批 ${s.duplicateOf}` : ''}`);
        }
        return;
      }
      if (sub === 'list') {
        const ctx = resolveAttemptContext(root, positional[2], ctxOpts());
        const atts = listAttachments(ctx.caseData);
        if (asJson) printJson(atts);
        else console.log(atts.length ? atts.map((a) => `${a.id}  ${a.file}  ${a.name}  sha256=${a.sha256}`).join('\n') : '（暂无共享附件）');
        return;
      }
      throw new Error(`未知 attach 子命令：${sub || '(空)'}`);
    }

    case 'note': {
      const sub = positional[1];
      if (sub === 'add') {
        const body = flagString(flags, 'body') ?? (flagString(flags, 'body-file') ? readText(path.resolve(flagString(flags, 'body-file'))) : null);
        if (body === null) throw new Error('需要 --body 或 --body-file');
        const r = await addNote(root, positional[2], { title: flagString(flags, 'title', '未命名笔记'), body, sessionId, attemptId });
        if (asJson) printJson({ file: r.rel, title: flagString(flags, 'title', '未命名笔记'), attempt: r.attempt.meta.id, branch: r.branch || null });
        else console.log(`已添加笔记：${r.attempt.meta.id}/${r.rel}${r.branch ? `（分支 ${r.branch}，默认不进入主范围）` : ''}`);
        return;
      }
      throw new Error(`未知 note 子命令：${sub || '(空)'}`);
    }

    case 'evidence': {
      const sub = positional[1];
      if (sub === 'add') {
        const r = await addEvidence(root, positional[2], ctxOpts({
          file: flagString(flags, 'file'), from: flagString(flags, 'from'), quote: flagString(flags, 'quote'),
          note: flagString(flags, 'note'), label: flagString(flags, 'label'), kind: flagString(flags, 'kind', 'artifact'),
          location: flagString(flags, 'location'), actor: flagString(flags, 'author', 'ai'),
        }));
        if (asJson) printJson({ record: r.record, duplicate: r.duplicate, attempt: r.attempt });
        else console.log(`${r.duplicate ? '已存在相同证据' : '已记录证据'}：${r.attempt.id}/${r.record.id} ${r.record.statement}（origin=${r.record.origin}${r.record.independent === false ? '，非独立证据' : ''}）`);
        return;
      }
      if (sub === 'list') {
        const r = listFindings(root, positional[2], ctxOpts({ type: 'Evidence', includeBranch: flagBool(flags, 'include-branch') }));
        if (asJson) printJson(r.records);
        else console.log(r.records.length ? r.records.map(findingLine).join('\n') : '（该尝试暂无证据记录）');
        return;
      }
      throw new Error(`未知 evidence 子命令：${sub || '(空)'}`);
    }

    case 'finding': {
      const sub = positional[1];
      if (sub === 'add') {
        const r = await addFinding(root, positional[2], ctxOpts({
          type: requireFlag(flags, 'type', 'Fact|Hypothesis|Conclusion|Rejected|UserCorrection'),
          statement: requireFlag(flags, 'statement', '陈述'), key: flagString(flags, 'key'),
          evidenceIds: flagList(flags, 'evidence'), basis: flagList(flags, 'basis'),
          supersedes: flagString(flags, 'supersedes'), reason: flagString(flags, 'reason'),
          conflictsWith: flagList(flags, 'conflicts-with'), tags: flagList(flags, 'tags'),
          author: flagString(flags, 'author'), status: flagString(flags, 'status'), confidence: flagString(flags, 'confidence'),
        }));
        if (asJson) printJson({ attempt: r.attempt, record: r.record, conflicts: r.conflicts, deferred: !!r.deferred, reviewRequired: r.reviewRequired || [] });
        else {
          console.log(`已记录 ${r.attempt.id}/${r.record.id} [${r.record.type}/${r.record.status}] ${r.record.statement}${r.conflicts.length ? `\n⚠ 与以下记录冲突（未覆盖）：${r.conflicts.join('、')}` : ''}`);
          if (r.deferred) console.log('（分支内纠正，待合并后才影响主档案）');
          if (r.reviewRequired?.length) console.log(`⚠ 上游变化，以下依赖判断进入待复核：${r.reviewRequired.join('、')}`);
        }
        return;
      }
      if (sub === 'list') {
        const r = listFindings(root, positional[2], ctxOpts({
          type: flagString(flags, 'type'), status: flagString(flags, 'status'),
          includeBranch: flagBool(flags, 'include-branch'), branchSession: flagString(flags, 'branch'),
        }));
        if (asJson) printJson(r.records);
        else console.log(r.records.length ? r.records.map(findingLine).join('\n') : '（该尝试暂无记录）');
        return;
      }
      if (sub === 'show') {
        const r = showFinding(root, positional[2], positional[3], ctxOpts());
        if (asJson) printJson(r.record); else console.log(JSON.stringify(r.record, null, 2));
        return;
      }
      if (sub === 'conflicts') {
        const r = getConflicts(root, positional[2], ctxOpts());
        if (asJson) printJson(r.conflicts);
        else if (!r.conflicts.length) console.log('（未发现冲突）');
        else console.log(r.conflicts.map((g) => `[${g.key}] ${g.records.map((x) => `${x.id}：${x.statement}`).join('  ↔  ')}`).join('\n'));
        return;
      }
      if (sub === 'reject') {
        const r = await rejectFinding(root, positional[2], positional[3], ctxOpts({ reason: requireFlag(flags, 'reason', '原因'), by: flagString(flags, 'by', 'user') }));
        if (asJson) printJson({ attempt: r.attempt, target: r.target, correction: r.correction, deferred: !!r.deferred, reviewRequired: r.reviewRequired || [] });
        else {
          console.log(`已否定 ${r.attempt.id}/${r.target.id}，并保留纠正记录 ${r.correction.id}（原因：${flagString(flags, 'reason')}）${r.deferred ? '\n（分支内记录：目标主记录尚未改变，合并该纠正记录后才生效）' : ''}`);
          if (r.reviewRequired?.length) console.log(`⚠ 依赖该判断的记录进入待复核：${r.reviewRequired.join('、')}`);
        }
        return;
      }
      if (sub === 'confirm') {
        const r = await confirmFinding(root, positional[2], positional[3], ctxOpts({ by: flagString(flags, 'by', 'user') }));
        if (asJson) printJson(r.record);
        else console.log(`已确认 ${r.attempt.id}/${r.record.id}：${r.record.statement}`);
        return;
      }
      if (sub === 'update') {
        const changes = {};
        if (flags.statement !== undefined) changes.statement = flagString(flags, 'statement');
        if (flags.key !== undefined) changes.key = flagString(flags, 'key');
        if (flags.tags !== undefined) changes.tags = flagList(flags, 'tags');
        if (flags.evidence !== undefined) changes.evidenceIds = flagList(flags, 'evidence');
        if (flags.confidence !== undefined) changes.confidence = flagString(flags, 'confidence');
        const r = await updateFinding(root, positional[2], positional[3], changes, ctxOpts({
          reason: flagString(flags, 'reason'), by: flagString(flags, 'by', 'ai'),
        }));
        if (asJson) printJson({ attempt: r.attempt, record: r.record, diffs: r.diffs });
        else console.log(r.diffs.length ? `已更新 ${r.attempt.id}/${r.record.id}：${r.diffs.map((d) => d.field).join('、')}` : '（无字段变化）');
        return;
      }
      throw new Error(`未知 finding 子命令：${sub || '(空)'}`);
    }

    case 'progress': {
      const sub = positional[1] || 'show';
      const ref = positional[2];
      if (sub === 'show') {
        const ctx = resolveAttemptContext(root, ref, ctxOpts());
        if (flagBool(flags, 'brief')) {
          const brief = progressBrief(root, ctx.attemptDir, ctx.caseData, ctx.attemptMeta);
          if (asJson) printJson({ case: ctx.caseData, attempt: ctx.attemptMeta, brief });
          else console.log(brief);
          return;
        }
        const md = progressPlain(root, ctx.attemptDir, ctx.caseData, ctx.attemptMeta);
        if (asJson) printJson({ case: ctx.caseData, attempt: ctx.attemptMeta, progress: loadProgress(ctx.attemptDir, ctx.caseData.id), markdown: md });
        else console.log(md);
        return;
      }
      if (sub === 'set') {
        const hit0 = resolveCase(root, ref);
        const fresh = await withLock(root, `case:${hit0.data.id}`, async () => {
          let cur = ensureAttemptsLayoutLocked(root, hit0).caseHit;
          const ctx = resolveAttemptContext(root, cur.data.id, ctxOpts());
          const scope = branchScopeFor(ctx.attemptDir, cur.data.id, sessionId);
          if (scope.branch) throw new Error('分支会话不能修改主进度摘要；请在主会话更新进度，分支仅记录 finding/note/evidence。');
          const p = loadProgress(ctx.attemptDir, cur.data.id);
          if (flags.summary !== undefined) p.summary = flagString(flags, 'summary');
          if (flags.focus !== undefined) p.currentFocus = flagString(flags, 'focus');
          if (flags.interruption !== undefined) p.lastInterruption = { at: new Date().toISOString(), reason: flagString(flags, 'interruption'), sessionId: sessionId || null, attemptId: ctx.attemptMeta.id };
          p.lastSessionId = sessionId || p.lastSessionId;
          p.updatedBy = sessionId || 'cli';
          saveProgress(ctx.attemptDir, p);
          if (flagString(flags, 'status')) {
            const st = flagString(flags, 'status');
            if (!ATTEMPT_STATUSES.includes(st)) throw new Error(`未知尝试状态：${st}（可选：${ATTEMPT_STATUSES.join(', ')}）`);
            const meta = ctx.attemptMeta;
            const old = meta.status;
            meta.status = st; meta.updatedAt = new Date().toISOString();
            writeJsonAtomic(path.join(ctx.attemptDir, 'attempt.json'), meta);
            appendTimelineEvent(ctx.attemptDir, cur.data.id, { type: 'attempt.status', summary: `尝试状态：${old} → ${st}`, actor: 'user', sessionId });
          }
          appendTimelineEvent(ctx.attemptDir, cur.data.id, { type: 'progress.updated', summary: '更新进度摘要', actor: 'ai', sessionId });
          touchAttempt(root, ctx.caseDir, ctx.attemptDir);
          const freshCase = resolveCase(root, cur.data.id);
          const att = findAttempt(listAttempts(root, freshCase), ctx.attemptMeta.id);
          refreshProgress(root, att.dir, freshCase.data, att.meta);
          return { case: freshCase.data, attempt: att.meta, status: att.meta.status, progress: p };
        });
        if (asJson) printJson(fresh); else console.log(`已更新进度：${fresh.case.id} [${fresh.attempt.id}] ${fresh.case.title}（尝试状态 ${fresh.status}）`);
        return;
      }
      if (sub === 'add' || sub === 'remove') {
        const hit0 = resolveCase(root, ref);
        const p = await withLock(root, `case:${hit0.data.id}`, async () => {
          const cur = ensureAttemptsLayoutLocked(root, hit0).caseHit;
          const ctx = resolveAttemptContext(root, cur.data.id, ctxOpts());
          const scope = branchScopeFor(ctx.attemptDir, cur.data.id, sessionId);
          if (scope.branch) throw new Error('分支会话不能修改主进度摘要；请在主会话更新进度。');
          const data = loadProgress(ctx.attemptDir, cur.data.id);
          const fieldMap = { completed: 'completed', resource: 'resources', resources: 'resources', question: 'openQuestions', openQuestions: 'openQuestions' };
          if (sub === 'add') {
            for (const [flag, field] of Object.entries(fieldMap)) {
              for (const v of flagList(flags, flag)) { if (!data[field].includes(v)) data[field].push(v); }
            }
          } else {
            const field = fieldMap[flagString(flags, 'field')] || flagString(flags, 'field');
            const value = requireFlag(flags, 'value');
            if (!Array.isArray(data[field])) throw new Error(`未知列表字段：${field}`);
            data[field] = data[field].filter((x) => x !== value);
          }
          data.lastSessionId = sessionId || data.lastSessionId;
          data.updatedBy = sessionId || 'cli';
          saveProgress(ctx.attemptDir, data);
          appendTimelineEvent(ctx.attemptDir, cur.data.id, { type: 'progress.updated', summary: sub === 'add' ? '补充进度条目' : '移除进度条目', actor: 'ai', sessionId });
          touchAttempt(root, ctx.caseDir, ctx.attemptDir);
          const freshCase = resolveCase(root, cur.data.id);
          const att = findAttempt(listAttempts(root, freshCase), ctx.attemptMeta.id);
          refreshProgress(root, att.dir, freshCase.data, att.meta);
          return data;
        });
        if (asJson) printJson(p); else console.log(`进度已更新：${hit0.data.id}/${attemptId || '默认尝试'}`);
        return;
      }
      if (sub === 'render') {
        const hit0 = resolveCase(root, ref);
        const md = await withLock(root, `case:${hit0.data.id}`, async () => {
          const cur = ensureAttemptsLayoutLocked(root, hit0).caseHit;
          const ctx = resolveAttemptContext(root, cur.data.id, ctxOpts());
          const scope = branchScopeFor(ctx.attemptDir, cur.data.id, sessionId);
          if (scope.branch) throw new Error('分支会话不能渲染主进度摘要。');
          return refreshProgress(root, ctx.attemptDir, cur.data, ctx.attemptMeta);
        });
        if (asJson) printJson({ file: 'progress.md', attemptId: attemptId || 'default', length: md.length }); else console.log(`已重新渲染：${hit0.rel}/attempts/<尝试>/progress.md`);
        return;
      }
      throw new Error(`未知 progress 子命令：${sub || '(空)'}`);
    }

    case 'timeline': {
      const sub = positional[1];
      if (sub === 'list') {
        const ctx = resolveAttemptContext(root, positional[2], ctxOpts());
        const all = listTimeline(ctx.attemptDir);
        const events = flagBool(flags, 'include-branch') ? all : mainScopeTimeline(all, loadSessions(ctx.attemptDir, ctx.caseData.id));
        const limit = Number(flagString(flags, 'limit', '50'));
        const shown = events.slice(-limit);
        if (asJson) printJson(shown);
        else console.log(shown.length ? shown.map((e) => `${e.ts}  [${e.type}] ${e.summary}${e.sessionId ? `  (${e.sessionId})` : ''}`).join('\n') : '（该尝试暂无主范围事件）');
        return;
      }
      if (sub === 'add') {
        const hit = resolveCase(root, positional[2]);
        const evt = await withLock(root, `case:${hit.data.id}`, async () => {
          const cur = ensureAttemptsLayoutLocked(root, hit).caseHit;
          const ctx = resolveAttemptContext(root, cur.data.id, ctxOpts());
          const scope = branchScopeFor(ctx.attemptDir, cur.data.id, sessionId);
          const e = appendTimelineEvent(ctx.attemptDir, cur.data.id, {
            type: flagString(flags, 'type', 'note'), summary: requireFlag(flags, 'summary', '摘要'),
            actor: flagString(flags, 'actor', 'ai'), sessionId, refs: flagList(flags, 'refs'),
            scope: scope.branch ? 'branch' : null,
          });
          touchAttempt(root, ctx.caseDir, ctx.attemptDir);
          refreshProgress(root, ctx.attemptDir, cur.data, ctx.attemptMeta);
          return e;
        });
        if (asJson) printJson(evt); else console.log(`已记录时间线事件：${evt.type} ${evt.summary}`);
        return;
      }
      throw new Error(`未知 timeline 子命令：${sub || '(空)'}`);
    }

    case 'knowledge':
    case 'reference': {
      const kind = cmd === 'reference' ? 'reference' : 'knowledge';
      const sub = positional[1];
      const blank = blankContext();
      if (sub === 'add') {
        const bodyFile = flagString(flags, 'body-file');
        const body = bodyFile ? readText(path.resolve(bodyFile)) : flagString(flags, 'body');
        const caseRef = flagString(flags, 'case');
        if (blank && caseRef) throw new Error('空白评测隔离：处于空白尝试的会话不能创建与题目绑定的知识/参考条目。');
        const r = await addDoc(root, kind, {
          title: requireFlag(flags, 'title', '标题'),
          topic: flagString(flags, 'topic', kind === 'knowledge' ? 'general' : 'external'),
          tags: flagList(flags, 'tags'),
          origin: flagString(flags, 'origin', kind === 'reference' ? 'external' : 'user'),
          source: flagString(flags, 'source', ''), body, confirm: flagBool(flags, 'confirm'), allowDup: flagBool(flags, 'allow-dup'),
          caseRefs: caseRef ? [resolveCase(root, caseRef).data.id] : [], confidence: flagString(flags, 'confidence', ''),
        });
        if (asJson) printJson(r.doc);
        else console.log(`已创建${kind === 'knowledge' ? '知识条目' : '参考条目'}：${r.doc.id}（${r.doc.status}/${r.doc.origin}）\n${r.doc.path}`);
        return;
      }
      if (sub === 'list') {
        let docs = listDocs(root, flagBool(flags, 'all') ? 'all' : kind, {
          status: flagString(flags, 'status'), origin: flagString(flags, 'origin'), tag: flagString(flags, 'tag'),
          topic: flagString(flags, 'topic'), query: flagString(flags, 'query'),
        });
        if (blank) docs = docs.filter((d) => !(d.caseRefs || []).length);
        if (asJson) printJson(docs.map(({ body, text, ...rest }) => rest));
        else console.log(docs.length ? docs.map(docListLine).join('\n') : '（暂无条目）');
        return;
      }
      if (sub === 'show') {
        const d = findDoc(root, positional[2], kind);
        if (blank && (d.caseRefs || []).length) throw new Error('空白评测隔离：该知识/参考条目与题目档案绑定，不能在此尝试中读取。');
        if (asJson) printJson({ ...d, text: undefined, absPath: undefined });
        else {
          console.log(`# ${d.title}\nID：${d.id}　状态：${d.status}　来源：${d.origin}　路径：${d.path}\n`);
          console.log(d.body.trim());
          console.log(`\n---\n元数据：${JSON.stringify({ topic: d.topic, tags: d.tags, source: d.source, caseRefs: d.caseRefs, version: d.version, confirmedBy: d.confirmedBy, confirmedAt: d.confirmedAt }, null, 2)}`);
        }
        return;
      }
      if (sub === 'update') {
        if (blank) throw new Error('空白评测隔离：处于空白尝试的会话不能修改既有知识/参考条目。');
        const changes = {};
        if (flags.title !== undefined) changes.title = flagString(flags, 'title');
        if (flags.tags !== undefined) changes.tags = flagList(flags, 'tags');
        if (flags.topic !== undefined) changes.topic = flagString(flags, 'topic');
        if (flags.source !== undefined) changes.source = flagString(flags, 'source');
        if (flags['body-file'] !== undefined) changes.body = readText(path.resolve(flagString(flags, 'body-file')));
        else if (flags.body !== undefined) changes.body = flagString(flags, 'body');
        changes.reason = flagString(flags, 'reason');
        const d = await updateDoc(root, positional[2], changes);
        if (asJson) printJson({ ...d, body: undefined, text: undefined });
        else console.log(`已更新 ${d.id}（版本 ${d.version}，旧版本已存档到 .versions/${d.id}/）`);
        return;
      }
      if (sub === 'confirm') {
        if (blank) throw new Error('空白评测隔离：处于空白尝试的会话不能确认既有知识/参考条目。');
        const d = await confirmDoc(root, positional[2], { by: flagString(flags, 'by', 'user') });
        if (asJson) printJson({ ...d, body: undefined }); else console.log(`已确认：${d.id} ${d.title}`);
        return;
      }
      if (sub === 'deprecate') {
        if (blank) throw new Error('空白评测隔离：处于空白尝试的会话不能标记既有知识/参考条目。');
        const d = await deprecateDoc(root, positional[2], { reason: requireFlag(flags, 'reason', '原因') });
        if (asJson) printJson({ ...d, body: undefined }); else console.log(`已标记过时：${d.id} ${d.title}`);
        return;
      }
      throw new Error(`未知 ${cmd} 子命令：${sub || '(空)'}`);
    }

    case 'pref': {
      const sub = positional[1] || 'list';
      if (sub === 'list') {
        const prefs = loadPrefs(root);
        if (asJson) printJson(prefs); else console.log(Object.entries(prefs.preferences).map(([k, v]) => `${k} = ${JSON.stringify(v)}`).join('\n'));
        return;
      }
      if (sub === 'get') {
        const prefs = loadPrefs(root);
        const key = positional[2];
        if (!(key in prefs.preferences)) throw new Error(`未知偏好键：${key}`);
        if (asJson) printJson({ key, value: prefs.preferences[key] }); else console.log(JSON.stringify(prefs.preferences[key]));
        return;
      }
      if (sub === 'set') {
        const key = positional[2]; const value = positional.slice(3).join(' ');
        if (!key || value === '') throw new Error('用法：re pref set <键> <值>');
        const prefs = await setPref(root, key, value);
        if (asJson) printJson(prefs); else console.log(`已设置偏好 ${key} = ${JSON.stringify(prefs.preferences[key])}`);
        return;
      }
      throw new Error(`未知 pref 子命令：${sub}`);
    }

    case 'search': {
      const query = positional.slice(1).join(' ');
      const wantAllAttempts = flagBool(flags, 'all-attempts') || flagBool(flags, 'all-attempts');
      let ctx = null;
      const explicitCase = flagString(flags, 'case');
      const explicitAttempt = attemptId;
      const sessionBinding = sessionId ? currentSessionBindings(root, sessionId)[0] : null;
      if (sessionBinding && sessionBinding.attempt.meta.isolation === 'blank') {
        // 空白尝试：强制只允许当前尝试/当前题目的共享资料；显式跨题/跨尝试一律拒绝
        if (explicitCase && explicitCase !== sessionBinding.case.data.id && explicitCase !== sessionBinding.case.data.competition + '/' + sessionBinding.case.data.title) {
          const target = resolveCase(root, explicitCase);
          if (target.data.id !== sessionBinding.case.data.id) throw new Error('空白评测隔离：当前会话处于空白尝试，不能检索其他题目/尝试的记录。');
        }
        if (explicitAttempt && explicitAttempt !== sessionBinding.attempt.meta.id) throw new Error('空白评测隔离：不能切换到其他尝试检索。');
        if (wantAllAttempts) throw new Error('空白评测隔离：不能跨尝试检索。');
        ctx = { case: sessionBinding.case, caseData: sessionBinding.case.data, attemptMeta: sessionBinding.attempt.meta, attemptDir: sessionBinding.attemptDir };
      } else if (explicitAttempt) {
        let caseRef = explicitCase;
        if (!caseRef) {
          if (!sessionBinding) throw new Error('使用 --attempt 时需要 --case，或先通过会话绑定题目');
          caseRef = sessionBinding.case.data.id;
        }
        const c = resolveAttemptContext(root, caseRef, { attemptId: explicitAttempt });
        ctx = { case: c.case, caseData: c.caseData, attemptMeta: c.attemptMeta, attemptDir: c.attemptDir };
      } else if (explicitCase) {
        const c = resolveAttemptContext(root, explicitCase, { sessionId: sessionId || null });
        ctx = { case: c.case, caseData: c.caseData, attemptMeta: c.attemptMeta, attemptDir: c.attemptDir };
      } else if (sessionBinding) {
        ctx = { case: sessionBinding.case, caseData: sessionBinding.case.data, attemptMeta: sessionBinding.attempt.meta, attemptDir: sessionBinding.attemptDir };
      }
      if (wantAllAttempts && !ctx) throw new Error('--all-attempts 需要题目/会话上下文');
      const blank = !!(ctx && ctx.attemptMeta.isolation === 'blank');
      const scope = ctx ? { caseId: ctx.caseData.id, attemptId: ctx.attemptMeta.id, blank, allAttempts: wantAllAttempts && !blank } : null;
      const r = search(root, query, {
        kind: flagString(flags, 'kind', 'all'), tag: flagList(flags, 'tag'), competition: flagString(flags, 'competition'),
        case: explicitCase ? (ctx ? ctx.caseData.id : explicitCase) : undefined,
        ext: flagString(flags, 'ext'), status: flagString(flags, 'status'),
        origin: flagString(flags, 'origin'), since: flagString(flags, 'since'), until: flagString(flags, 'until'),
        limit: Number(flagString(flags, 'limit', '30')),
      }, { scope, readonly });
      if (asJson) printJson({ ...r, scope, readonly });
      else {
        const scopeNote = scope ? `范围：题目 ${scope.caseId} / 尝试 ${scope.attemptId}${blank ? '（空白隔离）' : scope.allAttempts ? '（同题全部尝试）' : ''}` : '范围：仅共享元数据/知识（无尝试上下文，不返回尝试内记录）';
        if (!r.results.length) console.log(`（没有找到匹配内容${query ? `：${query}` : ''}；${scopeNote}${readonly ? '；只读模式未写索引' : ''}）`);
        else console.log(`${r.results.length} 条（引擎：${r.engine}${readonly ? '，只读' : ''}；${scopeNote}）：\n\n` + r.results.map((x) => `${resultLine(x)}${x.summary ? `\n    ${x.summary}` : ''}`).join('\n\n'));
      }
      return;
    }

    case 'index': {
      const sub = positional[1] || 'status';
      if (sub === 'rebuild') {
        if (blankContext()) throw new Error('空白评测隔离：处于空白尝试的会话不能重建全局检索索引。');
        const meta = rebuildIndex(root);
        if (asJson) printJson(meta); else console.log(`索引已重建：${meta.docCount} 个文档，引擎 ${meta.engine}，${meta.builtAt}`);
        return;
      }
      if (sub === 'status') {
        const st = indexStatus(root);
        if (asJson) printJson(st);
        else console.log(`索引：${st.meta ? `${st.meta.docCount} 个文档，引擎 ${st.meta.engine}，${st.fresh ? '最新' : '已过期'}${st.meta.schemaVersion !== st.schemaVersion ? '（schema 旧，需重建）' : ''}` : '尚未建立'}；node:sqlite=${st.sqliteAvailable ? '可用' : `不可用（${st.sqliteError}）`}`);
        return;
      }
      throw new Error(`未知 index 子命令：${sub}`);
    }

    case 'writeup': {
      const sub = positional[1];
      if (sub === 'draft') {
        const r = await draftWriteup(root, positional[2], ctxOpts({ style: flagString(flags, 'style'), force: flagBool(flags, 'force') }));
        if (asJson) printJson({ case: r.case.data, attempt: r.attempt, style: r.style, file: 'writeup.md', content: r.content });
        else console.log(`已生成题解草稿（${STYLES[r.style]}）：${r.attempt.id}/writeup.md\n这是从当前尝试已记录的主范围证据/事实/时间线组装的草稿；正文可继续用自然语言让我补充。`);
        return;
      }
      if (sub === 'check') {
        const r = checkWriteup(root, positional[2], ctxOpts());
        if (asJson) printJson(r);
        else console.log(r.ok ? '题解检查通过。' : `发现 ${r.issues.length} 个问题：\n` + r.issues.map((x) => `  - ${x}`).join('\n'));
        if (!r.ok) process.exitCode = 1;
        return;
      }
      if (sub === 'export') {
        const r = await exportWriteup(root, positional[2], ctxOpts({
          to: requireFlag(flags, 'to', '导出目录'), name: flagString(flags, 'name'),
          copyEvidence: flagBool(flags, 'copy-evidence'), force: flagBool(flags, 'force'),
        }));
        if (asJson) printJson(r);
        else console.log(`已导出：${r.destFile}\n（尝试 ${r.attempt.id}；仅当前尝试主范围；不含其他尝试/未合并分支/分支会话；链接检查${r.linkCheck.ok ? '通过' : `有 ${r.linkCheck.issues.length} 处问题`}）`);
        return;
      }
      throw new Error(`未知 writeup 子命令：${sub || '(空)'}`);
    }

    case 'viz': {
      const kind = positional[1] || 'stats';
      if (blankContext() && ['cases', 'knowledge', 'stats'].includes(kind)) throw new Error('空白评测隔离：处于空白尝试的会话不能生成跨题目视图（可查看本尝试的 timeline/tree/graph/matrix/progress）。');
      const opt = { attemptId, sessionId, includeBranch: flagBool(flags, 'include-branch') };
      let r;
      if (kind === 'cases') r = vizCases(root, { competition: flagString(flags, 'competition'), status: flagString(flags, 'status'), tag: flagList(flags, 'tag'), query: flagString(flags, 'query') });
      else if (kind === 'timeline') r = vizTimeline(root, positional[2], opt);
      else if (kind === 'tree') r = vizTree(root, positional[2], opt);
      else if (kind === 'graph') r = vizGraph(root, positional[2], opt);
      else if (kind === 'matrix') r = vizMatrix(root, positional[2], opt);
      else if (kind === 'progress') r = vizProgress(root, positional[2], opt);
      else if (kind === 'compare') r = vizCompare(root, positional[2], positional[3], { attemptA: attemptId, attemptB: flagString(flags, 'attempt2'), sessionId });
      else if (kind === 'knowledge') r = vizKnowledgeMap(root);
      else if (kind === 'stats') r = vizStats(root);
      else throw new Error(`未知可视化类型：${kind}`);
      const wantHtml = flagBool(flags, 'html');
      if (asJson) printJson({ markdown: r.markdown, html: wantHtml ? writeVizFile(root, kind, r.title, r.body) : null });
      else { console.log(r.markdown); if (wantHtml) console.log(`\nHTML 视图：${writeVizFile(root, kind, r.title, r.body)}`); }
      return;
    }

    case 'backup': {
      const sub = positional[1];
      if (blankContext()) throw new Error('空白评测隔离：处于空白尝试的会话不能查看/备份/恢复整个工作区。');
      if (sub === 'create') {
        const r = await createBackup(root, { label: flagString(flags, 'label') });
        if (asJson) printJson(r); else console.log(`已创建备份（含全部尝试/附件/知识）：${r.name}（${r.manifest.fileCount} 个文件，${r.dir}）`);
        return;
      }
      if (sub === 'list') {
        const list = listBackups(root);
        if (asJson) printJson(list); else console.log(list.length ? list.map(backupLine).join('\n') : '（暂无备份）');
        return;
      }
      if (sub === 'verify') {
        const r = verifyBackup(root, positional[2]);
        if (asJson) printJson(r); else console.log(r.ok ? `备份校验通过：${positional[2]}` : `备份损坏：\n${r.issues.join('\n')}`);
        if (!r.ok) process.exitCode = 1;
        return;
      }
      if (sub === 'restore') {
        const r = await restoreBackup(root, positional[2], { to: flagString(flags, 'to'), force: flagBool(flags, 'force') });
        if (asJson) printJson(r); else console.log(`已恢复到：${r.target}\n（原工作区未被改动；确认无误后可手动切换。）`);
        return;
      }
      throw new Error(`未知 backup 子命令：${sub || '(空)'}`);
    }

    case 'doctor': {
      if (blankContext()) throw new Error('空白评测隔离：处于空白尝试的会话不能执行整个工作区体检/修复（会报告其他题目路径）。');
      const rep = await doctor(root, { repair: flagBool(flags, 'repair') });
      if (asJson) printJson(rep); else console.log(formatDoctorReport(rep));
      if (!rep.ok) process.exitCode = 1;
      return;
    }

    case 'migrate': {
      if (blankContext()) throw new Error('空白评测隔离：处于空白尝试的会话不能执行工作区迁移。');
      const rep = await migrate(root);
      if (asJson) printJson(rep); else console.log(rep.changes.length ? `迁移完成（无损；旧尝试保留）：\n${rep.changes.join('\n')}` : '无需迁移（已是当前 schema 版本/尝试布局）。');
      return;
    }

    case 'import': {
      if (blankContext()) throw new Error('空白评测隔离：处于空白尝试的会话不能导入旧项目资料。');
      const sub = positional[1];
      // 本仓库布局：app 根即工作区根；旧 <root>/app 布局请显式传目录。
      const appDir = positional[2] || root;
      if (sub === 'wiki') {
        const r = await importWiki(root, appDir, { apply: flagBool(flags, 'apply'), force: flagBool(flags, 'force') });
        const s = r.summary;
        if (asJson) printJson(r);
        else {
          console.log(`${r.applied ? '已导入' : '预演（未写入，加 --apply 执行）'}：原始 wiki ${s.total} 篇`);
          console.log(`分类：${Object.entries(s.byKind).map(([k, v]) => `${k}=${v}`).join('，')}；安全关键词提示 ${s.flagged} 篇`);
          console.log(`目标：${s.target}`);
          if (!r.applied) console.log('（Wiki 只作为只读参考资料导入，全部标记为 原项目自带 / 未确认。）');
        }
        return;
      }
      if (sub === 'legacy') {
        const r = await importLegacyCase(root, appDir, {
          apply: flagBool(flags, 'apply'), caseDirRel: flagString(flags, 'case-dir', 'cases/re'),
          competition: flagString(flags, 'competition', '原项目示例'), title: flagString(flags, 'title'),
        });
        if (asJson) printJson(r);
        else if (!r.applied) {
          console.log('预演（未写入，加 --apply 执行）：');
          console.log(`标题：${r.plan.title}　比赛：${r.plan.competition}　旧时间线：${r.plan.timelineEvents} 条`);
          console.log('检测到的冲突/待复核项：');
          for (const c of r.plan.conflicts) console.log(`  - ${c}`);
        } else {
          console.log(`已导入示例案例：${r.case.data.id} ${r.case.data.competition} / ${r.case.data.title}（题目状态 ${r.case.data.status}；尝试 ${r.attempt.id}）\n路径：${r.case.rel}`);
          console.log('保留的待复核项：');
          for (const c of r.plan.conflicts) console.log(`  - ${c}`);
        }
        return;
      }
      throw new Error('用法：re import wiki|legacy <原项目 app 目录> [--apply]');
    }

    case 'run': {
      const sub = positional[1];
      const ref = positional[2];
      if (sub === 'start') {
        const r = await startRun(root, ref, { attemptId, sessionId, note: flagString(flags, 'note'), label: flagString(flags, 'label') });
        if (asJson) printJson(r);
        else console.log(`运行已开始：${r.attempt.id}/${r.run.id}（会话 ${r.run.sessionId || '未知'}，开始 ${r.run.startedAt}）${r.autoClosed.length ? `\n已自动关闭未结束的旧运行（原因记 unknown）：${r.autoClosed.join('、')}` : ''}`);
        return;
      }
      if (sub === 'event') {
        const r = await recordRunEvent(root, ref, { attemptId, sessionId, type: flagString(flags, 'type', 'event'), summary: requireFlag(flags, 'summary', '有效事件摘要'), runId: flagString(flags, 'run') });
        if (asJson) printJson(r);
        else console.log(`已记录有效事件：${r.run.id} ← [${r.run.lastEffectiveEvent.type}] ${r.run.lastEffectiveEvent.summary}`);
        return;
      }
      if (sub === 'end') {
        const r = await endRun(root, ref, { attemptId, sessionId, runId: flagString(flags, 'run'), reason: flagString(flags, 'reason'), error: flagString(flags, 'error'), detail: flagString(flags, 'detail'), note: flagString(flags, 'note') });
        if (asJson) printJson(r);
        else {
          console.log(`运行已结束：${r.attempt.id}/${r.run.id}  原因：${r.run.endReason}${r.run.endReasonDowngraded ? `（请求原因 ${r.run.endReasonRaw} 缺少依据 → unknown）` : ''}`);
          console.log(`最后有效事件：${r.run.lastEffectiveEvent.ts} [${r.run.lastEffectiveEvent.type}] ${r.run.lastEffectiveEvent.summary}`);
          console.log(`历史快照：${r.run.snapshot}（${r.run.snapshotFiles} 个文件）${r.run.error ? `\n异常信息：${r.run.error}` : ''}`);
        }
        return;
      }
      if (sub === 'snapshot') {
        const r = await snapshotRun(root, ref, { attemptId, sessionId });
        if (asJson) printJson(r); else console.log(`已保存快照：${r.run.snapshot}（${r.run.snapshotFiles} 个文件）`);
        return;
      }
      if (sub === 'list') {
        const r = listRuns(root, ref, { attemptId, sessionId });
        if (asJson) printJson(r);
        else console.log(r.runs.length ? r.runs.map((x) => `${x.id}  ${x.status.padEnd(7)} ${x.startedAt}${x.endedAt ? ` → ${x.endedAt}` : ''}  原因=${x.endReason || '-'}  会话=${x.sessionId || '-'}  快照=${x.snapshot || '-'}`).join('\n') : '（该尝试暂无运行记录）');
        return;
      }
      if (sub === 'show' || sub === 'current') {
        const r = showRun(root, ref, { runId: flagString(flags, 'run'), attemptId, sessionId });
        if (asJson) printJson(r);
        else {
          const x = r.run;
          console.log(`运行 ${x.id}（${x.status}） 尝试 ${r.attempt.id} 会话 ${x.sessionId || '未知'}`);
          console.log(`开始：${x.startedAt}　结束：${x.endedAt || '（进行中）'}　结束原因：${x.endReason || '-'}${x.autoClosed ? '（自动关闭）' : ''}`);
          console.log(`最后有效事件：${x.effectiveEvent?.ts || x.lastEffectiveAt} [${x.effectiveEvent?.type || '?'}] ${x.effectiveEvent?.summary || ''}`);
          if (x.error) console.log(`异常信息：${x.error}`);
          if (x.snapshot) console.log(`历史快照：${x.snapshot}（${x.snapshotFiles} 个文件）`);
        }
        return;
      }
      throw new Error(`未知 run 子命令：${sub || '(空)'}（可用：start/event/end/snapshot/list/show/current；原因枚举：${END_REASONS.join(', ')}）`);
    }

    default:
      throw new Error(`未知命令：${cmd}。运行 "node tools/re.mjs help" 查看帮助。`);
  }
}

run(process.argv.slice(2)).catch((e) => {
  console.error(`错误：${e.message}`);
  if (process.env.RE_DEBUG) console.error(e.stack);
  process.exitCode = 1;
});

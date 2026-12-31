'use strict';
// x64dbg（x64dbg_mcp 插件）REST 桥 → 单个 AI 工具 x64dbg 的映射。
//
// 上游 x64dbg-mcp-server 是「MCP stdio → 本机 HTTP 插件」两层结构（23 个 mega-tool / 153 个端点）。
// 本仓库不跑 MCP 会话，直接对插件 REST 端点（默认 http://127.0.0.1:27042）发请求，
// 把动作名打平成 `命名空间.动作`（如 debug.state / mem.read / bp.set_software）。
//
// 响应信封（2026-12 实测 x64dbg_mcp 插件 v2.3.0）：
//   成功：{ "success": true,  "data": {...} }
//   失败：{ "success": false, "error": { "code": 409, "message": "Debugger must be paused" } }
// 常见错误（做错误翻译用）：
//   409 "No active debug session" / 409 "Debugger must be paused" / 409 "Debugger must be running"
//   400 "Invalid register name: xxx"
//   连不上插件：ECONNREFUSED（未启动 x64dbg 或 plugins 里没放 x64dbg_mcp.dp64）
//
// 纯函数 + 原生 http：零 Electron 依赖，可在没有 x64dbg 的环境里单测。

const http = require('http');
const fs = require('fs');
const path = require('path');

const DEFAULT_HOST = '127.0.0.1';
const DEFAULT_PORT = 27042;
// 上游 MCP 默认 0（不限时）；这里给 120s 上限，避免 AI 回合被长操作挂死。
// 设成 0（config.x64dbg.timeoutMs 或 env X64DBG_MCP_TIMEOUT）表示不限时，与上游一致。
const DEFAULT_TIMEOUT_MS = 120000;

// ── 端点表 ───────────────────────────────────────────────────────────
// 字段规则（buildX64DbgCall 解释）：
//   · query / body 的键 = REST 侧参数名；值说明：
//       { req: true }            必填（缺了 precheck 直接给"怎么改"）
//       { def: v }               缺省值（POST body 会带上，GET query 为空时省略）
//       { from: 'k' | ['k','j'] } 输入侧字段名（默认与 REST 键同名）
//       { str: true }            强制转字符串（x64dbg 不少端点只认字符串地址/尺寸）
//       { bool: true }           转布尔（verify / singleshot / silent / fast_resume / bookmark set）
//       { raw: true }            原样透传（数组 / 数字，如 commands[]、breakpoints[]、trace type）
//   · passthrough: [...]       POST body = 从 input 里挑这些键（bp.configure 用）
//   · variants: [...]          按 when 键是否存在选第一个匹配（mem.map：有 address 查单页，否则全表）
//   · local: 'launch'          不走 HTTP：由 dispatch 启动 x64dbg.exe 并等插件上线

const G = (path, query, more) => Object.assign({ method: 'GET', path, query: query || {} }, more || {});
const P = (path, body, more) => Object.assign({ method: 'POST', path, body: body || {} }, more || {});

const ENDPOINTS = {
  // ── 顶层 ──
  'health': G('/api/health'),
  'launch': { local: 'launch' },

  // ── 调试器控制（/api/debug/*）──
  'debug.run': P('/api/debug/run'),
  'debug.pause': P('/api/debug/pause'),
  'debug.force_pause': P('/api/debug/force_pause'),
  'debug.step_into': P('/api/debug/step_into'),
  'debug.step_over': P('/api/debug/step_over'),
  'debug.step_out': P('/api/debug/step_out'),
  'debug.stop': P('/api/debug/stop'),
  'debug.restart': P('/api/debug/restart'),
  'debug.run_to': P('/api/debug/run_to', { address: { req: true } }),
  'debug.state': G('/api/debug/state'),

  // ── 寄存器（/api/registers/*）──
  'regs.all': G('/api/registers/all'),
  'regs.get': G('/api/registers/get', { name: { req: true } }),
  'regs.flags': G('/api/registers/flags'),
  'regs.avx512': G('/api/registers/avx512'),
  'regs.set': P('/api/registers/set', { name: { req: true }, value: { req: true } }),

  // ── 内存（/api/memory/*、/api/memmap/*）──
  'mem.read': G('/api/memory/read', { address: { req: true }, size: { def: '256' } }),
  'mem.write': P('/api/memory/write', { address: { req: true }, bytes: { req: true }, verify: { bool: true, def: false } }),
  'mem.page_info': G('/api/memory/page_info', { address: { req: true } }),
  'mem.is_valid': G('/api/memory/is_valid', { address: { req: true } }),
  'mem.is_code': G('/api/memory/is_code', { address: { req: true } }),
  'mem.allocate': P('/api/memory/allocate', { size: { def: '0x1000' } }),
  'mem.free': P('/api/memory/free', { address: { req: true } }),
  'mem.protect': P('/api/memory/protect', { address: { req: true }, size: { def: '0x1000' }, protection: { req: true } }),
  'mem.map': {
    method: 'GET', path: '/api/memmap/list', query: {},
    variants: [
      { when: 'address', method: 'GET', path: '/api/memmap/at', query: { address: { req: true } } },
      { method: 'GET', path: '/api/memmap/list', query: {} },
    ],
  },
  'mem.update_map': P('/api/memory/update_map'),

  // ── 反汇编（/api/disasm/*）──
  'disasm.at': G('/api/disasm/at', { address: { def: 'cip' }, count: { def: '10' } }),
  'disasm.function': G('/api/disasm/function', { address: { def: 'cip' }, max_instructions: { def: '50', str: true } }),
  'disasm.basic': G('/api/disasm/basic', { address: { def: 'cip' } }),
  'disasm.assemble': P('/api/disasm/assemble', { address: { req: true }, instruction: { req: true } }),

  // ── 断点（/api/breakpoints/*）──
  'bp.list': G('/api/breakpoints/list'),
  'bp.get': G('/api/breakpoints/get', { address: { req: true } }),
  'bp.set_software': P('/api/breakpoints/set', { address: { req: true }, singleshot: { bool: true, def: false } }),
  'bp.set_hardware': P('/api/breakpoints/set_hardware', { address: { req: true }, type: { def: 'x' }, size: { def: '1' } }),
  'bp.set_memory': P('/api/breakpoints/set_memory', { address: { req: true }, type: { def: 'a' } }),
  'bp.delete': P('/api/breakpoints/delete', { address: { req: true }, type: {} }),
  'bp.enable': P('/api/breakpoints/enable', { address: { req: true } }),
  'bp.disable': P('/api/breakpoints/disable', { address: { req: true } }),
  'bp.toggle': P('/api/breakpoints/toggle', { address: { req: true } }),
  'bp.set_condition': P('/api/breakpoints/set_condition', { address: { req: true }, condition: { req: true } }),
  'bp.set_log': P('/api/breakpoints/set_log', { address: { req: true }, text: { req: true } }),
  'bp.reset_hit_count': P('/api/breakpoints/reset_hit_count', { address: { req: true } }),
  'bp.configure': P('/api/breakpoints/configure', {}, {
    needs: ['address'],
    passthrough: ['address', 'bp_type', 'singleshot', 'hw_type', 'hw_size', 'mem_type',
      'break_condition', 'command_condition', 'command_text', 'log_text', 'log_condition',
      'silent', 'fast_resume', 'name'],
  }),
  'bp.configure_batch': P('/api/breakpoints/configure_batch', { breakpoints: { req: true, raw: true } }),

  // ── 栈（/api/stack/*）──
  'stack.trace': G('/api/stack/trace', { max_depth: { def: '50' } }),
  'stack.callstack_thread': G('/api/stack/callstack_thread', { handle: { req: true } }),
  'stack.read': G('/api/stack/read', { address: { def: 'csp' }, size: { def: '256' } }),
  'stack.pointers': G('/api/stack/pointers'),
  'stack.seh_chain': G('/api/stack/seh_chain'),
  'stack.return_address': G('/api/stack/return_address'),
  'stack.comment': G('/api/stack/comment', { address: { req: true } }),

  // ── 线程（/api/threads/*）──
  'threads.list': G('/api/threads/list'),
  'threads.current': G('/api/threads/current'),
  'threads.count': G('/api/threads/count'),
  'threads.get': G('/api/threads/get', { id: { from: ['tid', 'id'], req: true } }),
  'threads.teb': G('/api/threads/teb', { tid: { req: true } }),
  'threads.name': G('/api/threads/name', { tid: { req: true } }),
  'threads.switch': P('/api/threads/switch', { id: { from: ['id', 'tid'], req: true } }),
  'threads.suspend': P('/api/threads/suspend', { id: { from: ['id', 'tid'], req: true } }),
  'threads.resume': P('/api/threads/resume', { id: { from: ['id', 'tid'], req: true } }),

  // ── 模块（/api/modules/*）──
  'modules.list': G('/api/modules/list'),
  'modules.get': G('/api/modules/get', { name: { from: ['module', 'name'], req: true } }),
  'modules.base': G('/api/modules/base', { name: { from: ['module', 'name'], req: true } }),
  'modules.section': G('/api/modules/section', { address: { req: true } }),
  'modules.party': G('/api/modules/party', { base: { req: true } }),

  // ── 搜索（/api/search/*）──
  'search.pattern': P('/api/search/pattern', {
    pattern: { from: 'query', req: true }, max_results: { def: 1000, raw: true }, address: {}, size: {},
  }),
  'search.string': P('/api/search/string', { text: { from: 'query', req: true }, module: { def: '' }, encoding: { def: 'utf8' } }),
  'search.string_at': G('/api/search/string_at', { address: { from: 'query', req: true }, encoding: { def: 'auto' }, max_length: { def: '256', str: true } }),
  'search.auto_complete': P('/api/search/auto_complete', { search: { from: 'query', req: true }, max_results: { def: 256, raw: true } }),
  'search.encode_type': G('/api/search/encode_type', { address: { from: 'query', req: true }, size: { def: '1' } }),

  // ── 命令（/api/command/*）──
  'cmd.exec': P('/api/command/exec', { command: { req: true } }),
  'cmd.script': P('/api/command/script', { commands: { req: true, raw: true } }),
  'cmd.eval': P('/api/command/eval', { expression: { req: true } }),
  'cmd.format': P('/api/command/format', { format: { req: true } }),
  'cmd.init_script': P('/api/command/init_script', { file: { from: ['file', 'path'], req: true } }),
  'cmd.get_init_script': G('/api/command/init_script'),
  'cmd.hash': G('/api/command/hash'),
  'cmd.events': G('/api/command/events'),

  // ── 分析（/api/analysis/*）──
  'analysis.function': G('/api/analysis/function', { address: { from: ['address', 'query'], def: 'cip' } }),
  'analysis.xrefs_to': G('/api/analysis/xrefs_to', { address: { from: ['address', 'query'], def: 'cip' } }),
  'analysis.xrefs_from': G('/api/analysis/xrefs_from', { address: { from: ['address', 'query'], def: 'cip' } }),
  'analysis.basic_blocks': G('/api/analysis/basic_blocks', { address: { from: ['address', 'query'], def: 'cip' } }),
  'analysis.source': G('/api/analysis/source', { address: { from: ['address', 'query'], def: 'cip' } }),
  'analysis.mnemonic_brief': G('/api/analysis/mnemonic_brief', { mnemonic: { from: ['query', 'mnemonic', 'name'], req: true } }),
  'analysis.constants': G('/api/analysis/constants'),
  'analysis.error_codes': G('/api/analysis/error_codes'),
  'analysis.structs': G('/api/analysis/structs'),
  'analysis.strings': G('/api/analysis/strings', { module: { req: true } }),
  'analysis.va_to_file': G('/api/analysis/va_to_file', { address: { req: true } }),
  'analysis.file_to_va': G('/api/analysis/file_to_va', { module: { req: true }, offset: { req: true } }),
  'analysis.watch': G('/api/analysis/watch', { id: { def: '0' } }),

  // ── 控制流（/api/cfg/*）──
  'cf.cfg': G('/api/cfg/function', { address: { def: 'cip' } }),
  'cf.branch_dest': G('/api/cfg/branch_dest', { address: { def: 'cip' } }),
  'cf.is_jump_taken': G('/api/cfg/is_jump_taken', { address: { def: 'cip' } }),
  'cf.loops': G('/api/cfg/loops', { address: { def: 'cip' } }),
  'cf.func_type': G('/api/cfg/func_type', { address: { def: 'cip' } }),
  'cf.add_function': P('/api/cfg/add_function', { start: { req: true }, end: { req: true } }),
  'cf.delete_function': P('/api/cfg/delete_function', { address: { req: true } }),

  // ── 符号/标签/注释（/api/symbols|labels|comments|bookmarks/*）──
  'sym.resolve': G('/api/symbols/resolve', { name: { req: true } }),
  'sym.address': G('/api/symbols/at', { address: { req: true } }),
  'sym.search': G('/api/symbols/search', { pattern: { req: true }, module: {} }),
  'sym.list_module': G('/api/symbols/list', { module: { req: true } }),
  'sym.get_label': G('/api/labels/get', { address: { req: true } }),
  'sym.set_label': P('/api/labels/set', { address: { req: true }, text: { req: true } }),
  'sym.get_comment': G('/api/comments/get', { address: { req: true } }),
  'sym.set_comment': P('/api/comments/set', { address: { req: true }, text: { req: true } }),
  'sym.bookmark': P('/api/bookmarks/set', { address: { req: true }, set: { bool: true, def: true } }),

  // ── 追踪（/api/trace/*）──
  'trace.into': P('/api/trace/into', { condition: { def: '' }, max_steps: { def: '' }, log_text: { def: '' } }),
  'trace.over': P('/api/trace/over', { condition: { def: '' }, max_steps: { def: '' }, log_text: { def: '' } }),
  'trace.run': P('/api/trace/run', { party: { def: '0' } }),
  'trace.stop': P('/api/trace/stop'),
  'trace.status': G('/api/trace/status'),
  'trace.animate': P('/api/trace/animate', { command: { req: true } }),
  'trace.conditional_run': P('/api/trace/conditional_run', {
    type: { def: 'into' }, break_condition: { from: 'condition', def: '' },
    log_text: { def: '' }, log_condition: { def: '' }, command_text: { def: '' }, command_condition: { def: '' },
  }),
  'trace.log': P('/api/trace/log', { file: { from: ['file', 'path'], req: true }, text: { from: 'log_text', def: '' }, condition: { def: '' } }),
  'trace.hitcount': G('/api/trace/record/hitcount', { address: { req: true } }),
  'trace.type': G('/api/trace/record/type', { address: { req: true } }),
  'trace.set_type': P('/api/trace/record/set_type', { address: { req: true }, type: { def: 0, raw: true } }),

  // ── Dump / PE（/api/dump/*、/api/patches/export_file）──
  'dump.pe_header': G('/api/dump/pe_header', { address: { req: true } }),
  'dump.sections': G('/api/dump/sections', { module: { req: true } }),
  'dump.imports': G('/api/dump/imports', { module: { req: true } }),
  'dump.exports': G('/api/dump/exports', { module: { req: true } }),
  'dump.entry_point': G('/api/dump/entry_point', { module: { req: true } }),
  'dump.relocations': G('/api/dump/relocations', { address: { req: true } }),
  'dump.module': P('/api/dump/module', { module: { req: true }, file: { def: '' } }),
  'dump.fix_iat': P('/api/dump/fix_iat', { oep: { req: true } }),
  'dump.export_patch_file': P('/api/patches/export_file', { filename: { from: ['filename', 'path'], req: true } }),

  // ── 反调试（/api/antidebug/*）──
  'antidebug.peb': G('/api/antidebug/peb', { pid: { def: '' } }),
  'antidebug.teb': G('/api/antidebug/teb', { tid: { def: '' } }),
  'antidebug.dep': G('/api/antidebug/dep_status'),
  'antidebug.hide_debugger': P('/api/antidebug/hide_debugger'),

  // ── 异常断点（/api/exceptions/*）──
  'exceptions.set': P('/api/exceptions/set_bp', { code: { req: true }, chance: { def: 'first' } }),
  'exceptions.delete': P('/api/exceptions/delete_bp', { code: { req: true } }),
  'exceptions.list': G('/api/exceptions/list_bps'),
  'exceptions.list_codes': G('/api/exceptions/list_codes'),
  'exceptions.skip': P('/api/exceptions/skip'),

  // ── 进程（/api/process/*）──
  'process.info': G('/api/process/info'),
  'process.details': G('/api/process/details'),
  'process.cmdline': G('/api/process/cmdline'),
  'process.elevated': G('/api/process/elevated'),
  'process.dbversion': G('/api/process/dbversion'),
  'process.set_cmdline': P('/api/process/set_cmdline', { cmdline: { req: true } }),

  // ── 句柄（/api/handles/*）──
  'handles.list': G('/api/handles/list'),
  'handles.tcp': G('/api/handles/tcp'),
  'handles.windows': G('/api/handles/windows'),
  'handles.heaps': G('/api/handles/heaps'),
  'handles.get': G('/api/handles/get', { handle: { req: true } }),
  'handles.close': P('/api/handles/close', { handle: { req: true } }),

  // ── 补丁（/api/patches/*）──
  'patches.list': G('/api/patches/list'),
  'patches.apply': P('/api/patches/apply', { address: { req: true }, bytes: { req: true } }),
  'patches.restore': P('/api/patches/restore', { address: { req: true } }),
  'patches.export': P('/api/patches/export', { path: { req: true }, module: {} }),
  'patches.export_file': P('/api/patches/export_file', { filename: { from: ['filename', 'path'], req: true } }),
};

// 动作清单（source of truth）：schema 的 action enum 由 tests/test_x64dbg_wiring.js
// 与本表逐项锁定；precheck 的必填校验也直接读本表，不存在第二份白名单。
const X64DBG_ACTIONS = Object.keys(ENDPOINTS);

// 按命名空间分组（拼 schema 描述 / 未知 action 报错用）
function listActionNamespaces() {
  const groups = {};
  for (const a of X64DBG_ACTIONS) {
    const ns = a.includes('.') ? a.split('.')[0] : '(顶层)';
    (groups[ns] = groups[ns] || []).push(a);
  }
  return groups;
}

// ── 字段解析 / 调用构造 ─────────────────────────────────────────────

// 必填字段的中文提示（precheck 错误信息用：模型收到"缺什么 + 怎么写"才能一轮改对）
const FIELD_LABELS = {
  address: 'address（地址或 x64dbg 表达式，如 "0x401000" / "cip" / "rax" / "cmd.EntryPoint"）',
  name: 'name（寄存器名如 "rax"；符号名如 "CreateFileW"）',
  value: 'value（新值，字符串，如 "0x1234"）',
  bytes: 'bytes（十六进制字节串，如 "90 90" 或 "C3"）',
  size: 'size（字节数，如 "256" / "0x1000"）',
  module: 'module（模块名，不带扩展名亦可，如 "cmd"）',
  query: 'query（搜索内容 / 地址，按动作含义定）',
  pattern: 'pattern（字节模式，如 "48 89 5C ??"；符号搜索时为名字片段）',
  offset: 'offset（文件偏移，如 "0x400"）',
  code: 'code（异常码，十六进制，如 "C0000005"）',
  condition: 'condition（表达式，如 "eax==0"）',
  text: 'text（多行文本 / 标签 / 注释内容）',
  instruction: 'instruction（汇编指令，如 "nop" / "jmp 0x401000"）',
  expression: 'expression（x64dbg 表达式，如 "cip+0x10"）',
  command: 'command（x64dbg 命令，如 "bp 401000" / "log {rip}"）',
  file: 'file（脚本/日志文件的绝对路径）',
  path: 'path（文件绝对路径）',
  filename: 'filename（输出文件绝对路径）',
  base: 'base（模块基址）',
  start: 'start（起始地址）',
  end: 'end（结束地址）',
  oep: 'oep（OEP 地址）',
  handle: 'handle（线程/句柄句柄值，十六进制字符串）',
  tid: 'tid（线程 ID，十进制）',
  id: 'id（线程 ID / watch ID，十进制）',
  mnemonic: 'mnemonic（助记符片段，如 "mov"）',
  protection: 'protection（如 "PAGE_EXECUTE_READWRITE" / "rwx"）',
  cmdline: 'cmdline（要设置的命令行）',
  commands: 'commands（命令字符串数组）',
  breakpoints: 'breakpoints（断点配置数组）',
};

const ACTION_HINTS = {
  'mem.write': '例：{action:"mem.write", address:"0x401000", bytes:"90 90"}（bytes 是十六进制字节串）。',
  'patches.apply': '例：{action:"patches.apply", address:"0x401000", bytes:"31c0c3"}。',
  'bp.set_software': '例：{action:"bp.set_software", address:"0x401000"}；地址可先用 modules.list / disasm.at 拿到。',
  'bp.set_hardware': '例：{action:"bp.set_hardware", address:"0x401000", type:"w", size:"4"}（type=r|w|x，size=1|2|4|8）。',
  'debug.run_to': '例：{action:"debug.run_to", address:"0x401000"}。',
  'cmd.exec': '例：{action:"cmd.exec", command:"bp 401000"}。',
  'cmd.script': '例：{action:"cmd.script", commands:["bp 401000","run"]}。',
  'regs.set': '例：{action:"regs.set", name:"rax", value:"0x1"}。',
  'disasm.assemble': '例：{action:"disasm.assemble", address:"0x401000", instruction:"nop"}。',
};

function fieldCandidates(spec, rest) {
  if (spec && spec.from) return Array.isArray(spec.from) ? spec.from : [spec.from];
  return [rest];
}

function hasInput(input, key) {
  const v = input[key];
  if (v === undefined || v === null) return false;
  if (typeof v === 'string' && v.trim() === '') return false;
  if (Array.isArray(v) && v.length === 0) return false;
  return true;
}

function fieldLabel(rest, spec) {
  const cands = fieldCandidates(spec, rest);
  for (const c of cands) { if (FIELD_LABELS[c]) return FIELD_LABELS[c]; }
  return cands[0];
}

// 返回 { value } / { missing:true } / { omit:true }
function resolveField(rest, spec, input) {
  const s = spec || {};
  let raw;
  for (const k of fieldCandidates(s, rest)) {
    if (hasInput(input, k)) { raw = input[k]; break; }
  }
  if (raw === undefined) {
    if (s.def !== undefined) raw = s.def;
    else if (s.req) return { missing: true };
    else return { omit: true };
  }
  if (s.raw) return { value: raw };
  if (s.bool) return { value: raw === true || raw === 'true' || raw === 1 || raw === '1' };
  if (s.str) return { value: String(raw) };
  if (typeof raw === 'number' || typeof raw === 'boolean') return { value: raw };
  return { value: String(raw) };
}

function pickVariant(ep, input) {
  if (!Array.isArray(ep.variants)) return ep;
  for (const v of ep.variants) {
    if (v.when) { if (hasInput(input, v.when)) return v; }
    else return v;
  }
  return ep;
}

// 返回 { action, method, path, query, body? } | { local:'launch', path, args } | { error }
function buildX64DbgCall(action, input) {
  const i = input || {};
  const a = String(action == null ? '' : action).trim().toLowerCase();
  if (!a) return { error: '缺少必填参数 action（动作名形如 "debug.state" / "mem.read" / "bp.set_software"）' };
  const entry = ENDPOINTS[a];
  if (!entry) {
    const ns = Object.keys(listActionNamespaces()).join(' / ');
    return { error: `未知的 x64dbg action: "${action}"。动作名是「命名空间.动作」，命名空间有：${ns}；例：debug.state / regs.all / mem.read / disasm.at / bp.set_software / cmd.exec / launch` };
  }
  if (entry.local === 'launch') {
    const p = i.path != null ? i.path : (i.file != null ? i.file : '');
    return { local: 'launch', action: a, path: String(p == null ? '' : p).trim(), args: i.args == null ? '' : String(i.args) };
  }
  const ep = pickVariant(entry, i);
  const method = ep.method || 'GET';
  const query = {};
  const body = {};
  const missing = [];
  for (const [rest, spec] of Object.entries(ep.query || {})) {
    const r = resolveField(rest, spec, i);
    if (r.missing) { missing.push(fieldLabel(rest, spec)); continue; }
    if (r.omit || r.value === undefined || r.value === '') continue;
    query[rest] = String(r.value);
  }
  for (const [rest, spec] of Object.entries(ep.body || {})) {
    const r = resolveField(rest, spec, i);
    if (r.missing) { missing.push(fieldLabel(rest, spec)); continue; }
    if (r.omit) continue;
    body[rest] = r.value;
  }
  if (ep.passthrough) {
    for (const k of ep.passthrough) { if (hasInput(i, k)) body[k] = i[k]; }
  }
  if (Array.isArray(ep.needs)) {
    for (const k of ep.needs) { if (!hasInput(i, k)) missing.push(fieldLabel(k, {})); }
  }
  if (missing.length) {
    const uniq = [...new Set(missing)];
    const hint = ACTION_HINTS[a] || `例：x64dbg({action:"${a}", ...})；地址可写 x64dbg 表达式（cip / rax / 0x401000）。`;
    return { error: `x64dbg(action="${a}") 缺少必填参数：${uniq.join('、')}。${hint}` };
  }
  const out = { action: a, method, path: ep.path, query };
  if (method === 'POST') {
    const hasBodySpec = Object.keys(ep.body || {}).length > 0 || !!ep.passthrough || Array.isArray(ep.needs);
    out.body = hasBodySpec ? body : undefined;
  }
  return out;
}

// ── 输入校验（precheck 用；错误信息必须给"怎么改"）─────────────────

const ENUMS = {
  'bp.set_hardware': { type: ['r', 'w', 'x'], size: ['1', '2', '4', '8'] },
  'bp.set_memory': { type: ['a', 'r', 'w', 'x'] },
  'bp.delete': { type: ['software', 'hardware', 'memory'] },
  'search.string': { encoding: ['utf8', 'ascii', 'unicode'] },
  'search.string_at': { encoding: ['auto', 'ascii', 'unicode'] },
  'exceptions.set': { chance: ['first', 'second', 'all'] },
  'trace.conditional_run': { type: ['into', 'over'] },
};

const ENUM_HINTS = {
  'bp.set_hardware': 'type：r=读 / w=写 / x=执行；size：1/2/4/8 字节（硬件断点最多 4 个）。',
  'bp.set_memory': 'type：a=访问 / r=读 / w=写 / x=执行（内存断点慢但能抓数据访问）。',
  'bp.delete': 'type 不填=按地址删全部；填 software / hardware / memory 只删对应类型。',
  'search.string': 'encoding：utf8 / ascii / unicode（UTF-16LE）。',
  'search.string_at': 'encoding：auto / ascii / unicode。',
  'exceptions.set': 'chance：first=首次机会 / second=二次机会 / all=两者。',
  'trace.conditional_run': 'type：into=单步进入 / over=单步跳过（条件断点式追踪）。',
};

const HEX_BYTES_ACTIONS = ['mem.write', 'patches.apply'];

function checkX64DbgInput(action, input) {
  const i = input || {};
  const a = String(action == null ? '' : action).trim().toLowerCase();
  if (!a) {
    const ns = Object.keys(listActionNamespaces()).join(' / ');
    return '缺少必填参数 action。动作名形如「命名空间.动作」，命名空间：' + ns
      + '；常用：debug.state（看是否已停在断点）/ regs.all / mem.read / disasm.at / bp.set_software / launch（自动启动 x64dbg）。';
  }
  const entry = ENDPOINTS[a];
  if (!entry) {
    const ns = Object.keys(listActionNamespaces()).join(' / ');
    return `未知的 x64dbg action: "${action}"。命名空间有：${ns}；例：debug.state / mem.read / bp.set_software / disasm.at / cmd.exec / launch。`;
  }
  if (entry.local === 'launch') {
    const p = String(i.path != null ? i.path : (i.file != null ? i.file : '')).trim();
    if (p && !fs.existsSync(p)) {
      let hint = '';
      try {
        const dir = require('path').dirname(p);
        if (fs.existsSync(dir)) {
          const base = require('path').basename(p).toLowerCase();
          const near = fs.readdirSync(dir).filter((f) => f.toLowerCase().includes(base.slice(0, 3)))
            .slice(0, 3).map((f) => require('path').join(dir, f));
          if (near.length) hint = '\n同目录相近文件：' + near.join('、');
        }
      } catch (e) { /* 目录不可读则不给提示 */ }
      return `文件不存在：${p}${hint}\nlaunch 的 path 是目标 exe 的绝对路径（可先用 list_dir / glob 确认）。`
        + '不想带目标可省略 path，只启动 x64dbg 界面。';
    }
    return null;
  }
  const call = buildX64DbgCall(a, i);
  if (call.error) return call.error;
  const enums = ENUMS[a];
  if (enums) {
    for (const [k, allowed] of Object.entries(enums)) {
      if (!hasInput(i, k)) continue;
      const v = String(i[k]);
      if (!allowed.includes(v)) {
        return `x64dbg(action="${a}") 的 ${k} 只能是 ${allowed.join(' / ')}，收到：${i[k]}。${ENUM_HINTS[a] || ''}`;
      }
    }
  }
  if (HEX_BYTES_ACTIONS.includes(a)) {
    const b = String(i.bytes == null ? '' : i.bytes).replace(/\s+/g, '');
    if (!/^([0-9a-fA-F]{2})+$/.test(b)) {
      return `x64dbg(action="${a}") 的 bytes 必须是十六进制字节串（如 "90 90" 或 "31c0c3"），收到：${i.bytes}。每字节两位十六进制，可带空格。`;
    }
  }
  if (a === 'cmd.script') {
    if (!Array.isArray(i.commands) || !i.commands.length) {
      return 'cmd.script 的 commands 必须是字符串数组（如 ["bp 401000","run"]）；单条命令用 cmd.exec。';
    }
  }
  if (a === 'bp.configure_batch') {
    if (!Array.isArray(i.breakpoints) || !i.breakpoints.length) {
      return 'bp.configure_batch 的 breakpoints 必须是数组，每项至少含 address（可带 bp_type/singleshot/break_condition/log_text/command_text/...）。';
    }
  }
  return null;
}

// ── 连接与传输 ──────────────────────────────────────────────────────

// 连接参数：config.x64dbg（应用设置页写入） > 环境变量（与上游 MCP 同名）> 默认值
// 宿主 127.0.0.1 / 端口 27042 / token 空（不鉴权）/ 超时 120000ms（0 = 不限时）
function resolveX64DbgConn(cfg) {
  const c = (cfg && typeof cfg === 'object') ? cfg : {};
  const env = process.env || {};
  const host = String(c.host || env.X64DBG_MCP_HOST || DEFAULT_HOST).trim() || DEFAULT_HOST;
  const portRaw = (c.port !== undefined && c.port !== null && c.port !== '') ? c.port : env.X64DBG_MCP_PORT;
  const port = parseInt(portRaw, 10) || DEFAULT_PORT;
  const token = String((c.token !== undefined && c.token !== null && c.token !== '') ? c.token : (env.X64DBG_MCP_TOKEN || '')).trim();
  let timeoutMs;
  if (c.timeoutMs !== undefined && c.timeoutMs !== null && c.timeoutMs !== '') timeoutMs = Number(c.timeoutMs);
  else if (env.X64DBG_MCP_TIMEOUT !== undefined && env.X64DBG_MCP_TIMEOUT !== '') timeoutMs = Number(env.X64DBG_MCP_TIMEOUT);
  else timeoutMs = DEFAULT_TIMEOUT_MS;
  if (!Number.isFinite(timeoutMs) || timeoutMs < 0) timeoutMs = DEFAULT_TIMEOUT_MS;
  return { host, port, token, timeoutMs: Math.floor(timeoutMs) };
}

// ── 可执行文件定位（免手工配置）───────────────────────────────────────
// 优先级：设置页 tools.x64dbg（显式）> env X64DBG_PATH（exe 全路径）
//         > env X64DBG_HOME（安装根目录）> 常见安装目录 > 浅层自动扫描。
// 带 x64dbg_mcp 插件（plugins\x64dbg_mcp.dp64/.dp32）的候选优先——没插件的发行包起不来桥。
// 显式配置了但文件不存在时原样返回，让上层报"路径不存在"，不悄悄换别的安装。
let x64dbgExeCache = null; // 进程内缓存（没找到也缓存，免得每次调用都扫盘）

function hasX64DbgPlugin(exe) {
  try {
    const plug = path.join(path.dirname(exe), 'plugins');
    return fs.readdirSync(plug).some((f) => /^x64dbg_mcp\.dp(64|32)$/i.test(f));
  } catch (e) { return false; }
}

function explicitX64DbgExes() {
  const env = process.env || {};
  const out = [];
  const push = (p) => { const s = String(p || '').trim(); if (s && out.indexOf(s) < 0) out.push(s); };
  const pf = env.ProgramFiles || 'C:\\Program Files';
  const pf86 = env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
  const rels = ['x64dbg.exe', 'x32dbg.exe', 'x64\\x64dbg.exe', 'x32\\x32dbg.exe',
    'release\\x64\\x64dbg.exe', 'release\\x32\\x32dbg.exe'];
  if (env.X64DBG_PATH) push(env.X64DBG_PATH);
  if (env.X64DBG_HOME) for (const rel of rels) push(path.join(env.X64DBG_HOME, rel));
  for (const base of [path.join(pf, 'x64dbg'), path.join(pf86, 'x64dbg'),
    'C:\\x64dbg', 'D:\\x64dbg', 'C:\\tools\\x64dbg', 'D:\\tools\\x64dbg']) {
    for (const rel of rels) push(path.join(base, rel));
  }
  return out;
}

const X64DBG_SCAN_SKIP = new Set(['node_modules', '.git', '$recycle.bin', 'windows', 'winsxs',
  'system32', 'syswow64', 'temp', 'tmp', 'cache', 'logs', 'bin', 'obj']);

function scanX64DbgExes(roots, maxDepth, maxDirs) {
  const found = [];
  const queue = [];
  for (const r of roots) { if (r && fs.existsSync(r)) queue.push({ dir: r, depth: 0 }); }
  let visited = 0;
  while (queue.length && visited < maxDirs && found.length < 3) {
    const cur = queue.shift();
    visited++;
    for (const name of ['x64dbg.exe', 'x32dbg.exe']) {
      const p = path.join(cur.dir, name);
      if (fs.existsSync(p) && found.indexOf(p) < 0) found.push(p);
    }
    if (cur.depth >= maxDepth) continue;
    let subs = [];
    try {
      subs = fs.readdirSync(cur.dir, { withFileTypes: true })
        .filter((d) => d.isDirectory()).map((d) => d.name);
    } catch (e) { subs = []; }
    for (const s of subs) {
      if (X64DBG_SCAN_SKIP.has(s.toLowerCase())) continue;
      queue.push({ dir: path.join(cur.dir, s), depth: cur.depth + 1 });
    }
  }
  return found;
}

// 候选排序：带插件 + x64dbg.exe > 带插件（含 x32dbg.exe）> x64dbg.exe > 第一个。
// 默认优先 64 位版（BFS 里 x32 目录可能先于 x64 被扫到）；32 位目标由 x64DbgExeForTarget 换 x32dbg。
function preferX64DbgExe(cands) {
  const list = (cands || []).filter(Boolean);
  if (!list.length) return '';
  const is64 = (p) => path.basename(p).toLowerCase() === 'x64dbg.exe';
  return list.find((p) => is64(p) && hasX64DbgPlugin(p))
    || list.find(hasX64DbgPlugin)
    || list.find(is64)
    || list[0];
}

function findX64DbgExe(cfgPath) {
  const cfg = String(cfgPath || '').trim();
  if (cfg) return cfg; // 显式配置：原样返回，存在性由调用方判断
  const envPath = String((process.env && process.env.X64DBG_PATH) || '').trim();
  if (envPath && fs.existsSync(envPath)) return envPath;
  if (x64dbgExeCache !== null) return x64dbgExeCache;
  const hit = explicitX64DbgExes().filter((p) => fs.existsSync(p));
  let exe = preferX64DbgExe(hit);
  if (!exe) {
    // 浅层扫描：工具目录（C:\tools 等常见目录、env X64DBG_SCAN_ROOTS）最深 5 层
    // ——快照发行包常见布局是 <快照>\release\x64\x64dbg.exe；Program Files 只扫 2 层。
    const env = process.env || {};
    const roots1 = [];
    String(env.X64DBG_SCAN_ROOTS || '').split(';').forEach((s) => { if (s.trim()) roots1.push(s.trim()); });
    for (const r of ['D:\\tools', 'C:\\tools']) if (roots1.indexOf(r) < 0) roots1.push(r);
    const roots2 = [env.ProgramFiles || 'C:\\Program Files',
      env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)'];
    const scanned = scanX64DbgExes(roots1, 5, 1200).concat(scanX64DbgExes(roots2, 2, 600));
    exe = preferX64DbgExe(scanned);
  }
  x64dbgExeCache = exe;
  return exe;
}

// 32 位 PE（machine 0x14C）目标自动换同发行包的 x32dbg.exe；不是 32 位或没找到就原样返回
function x64DbgExeForTarget(exe, target) {
  if (!exe || !target) return exe;
  let machine = 0;
  try {
    const fd = fs.openSync(target, 'r');
    try {
      const hdr = Buffer.alloc(0x40);
      fs.readSync(fd, hdr, 0, 0x40, 0);
      if (hdr.toString('latin1', 0, 2) !== 'MZ') return exe;
      const peOff = hdr.readUInt32LE(0x3c);
      const b = Buffer.alloc(6);
      fs.readSync(fd, b, 0, 6, peOff);
      if (b.toString('latin1', 0, 4) !== 'PE\0\0') return exe;
      machine = b.readUInt16LE(4);
    } finally { fs.closeSync(fd); }
  } catch (e) { return exe; }
  if (machine !== 0x14c) return exe;
  const dir = path.dirname(exe);
  const cands = [];
  if (path.basename(exe).toLowerCase() === 'x64dbg.exe') cands.push(path.join(dir, 'x32dbg.exe'));
  if (path.basename(dir).toLowerCase() === 'x64') cands.push(path.join(path.dirname(dir), 'x32', 'x32dbg.exe'));
  for (const c of cands) { if (fs.existsSync(c)) return c; }
  return exe;
}

function buildQueryString(query) {
  if (!query) return '';
  const parts = [];
  for (const [k, v] of Object.entries(query)) {
    if (v === undefined || v === null || v === '') continue;
    parts.push(encodeURIComponent(k) + '=' + encodeURIComponent(String(v)));
  }
  return parts.join('&');
}

// 解析插件响应（实测 v2.3.0 信封）：
//   200 { "success": true, "data": {...} }                       → { ok:true, data }
//   409 { "success": false, "error": {"code":409,"message":"..."} } → { ok:false, error }
//   2xx 非 JSON（异常情形）→ 原样当文本数据返回，避免把有效输出吞掉
function parseX64DbgResponse(statusCode, text) {
  const raw = String(text == null ? '' : text);
  let parsed = null;
  try { parsed = raw.trim() ? JSON.parse(raw) : null; } catch (e) { parsed = null; }
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    if (parsed.success === true) {
      return { ok: true, status: statusCode, data: parsed.data === undefined ? null : parsed.data };
    }
    if (parsed.success === false || parsed.error) {
      const e = (parsed.error && typeof parsed.error === 'object')
        ? parsed.error
        : { code: statusCode, message: String(parsed.error || '未知错误') };
      return {
        ok: false, status: statusCode,
        error: { code: e.code != null ? e.code : statusCode, message: String(e.message != null ? e.message : e) },
      };
    }
  }
  if (statusCode >= 200 && statusCode < 300) return { ok: true, status: statusCode, data: raw };
  return { ok: false, status: statusCode, error: { code: statusCode, message: raw.slice(0, 300) || ('HTTP ' + statusCode) } };
}

// 发一次请求。conn: {host,port,token,timeoutMs}；call: buildX64DbgCall 的返回值。
// 永不 reject：连不上 / 超时 / 插件报错都归一成 { ok:false, error, connectionError?, timedOut? }。
function requestX64Dbg(conn, call) {
  return new Promise((resolve) => {
    const c = conn || {};
    const host = c.host || DEFAULT_HOST;
    const port = Number(c.port) || DEFAULT_PORT;
    const timeoutMs = Number(c.timeoutMs) > 0 ? Number(c.timeoutMs) : 0;
    const qs = buildQueryString(call && call.query);
    const payload = (call && call.body !== undefined) ? JSON.stringify(call.body) : null;
    const headers = {};
    if (c.token) headers['Authorization'] = 'Bearer ' + c.token;
    if (payload !== null) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload);
    }
    let done = false;
    const finish = (r) => { if (!done) { done = true; resolve(r); } };
    let req;
    try {
      req = http.request({
        host, port,
        method: (call && call.method) || 'GET',
        path: ((call && call.path) || '/') + (qs ? '?' + qs : ''),
        headers,
      }, (res) => {
        const chunks = [];
        res.on('data', (ch) => chunks.push(ch));
        res.on('end', () => finish(parseX64DbgResponse(res.statusCode, Buffer.concat(chunks).toString('utf8'))));
        res.on('error', (e) => finish({
          ok: false, status: 0, connectionError: true,
          error: { code: 0, message: (e && (e.code || e.message)) || '响应读取失败' },
        }));
      });
    } catch (e) {
      return finish({ ok: false, status: 0, connectionError: true, error: { code: 0, message: String((e && e.message) || e) } });
    }
    req.on('error', (e) => finish({
      ok: false, status: 0, connectionError: true,
      error: { code: 0, message: (e && (e.code || e.message)) || '连接失败' },
    }));
    if (timeoutMs > 0) {
      req.setTimeout(timeoutMs, () => {
        try { req.destroy(); } catch (e) { /* ignore */ }
        finish({
          ok: false, status: 0, timedOut: true,
          error: { code: 0, message: `请求 ${timeoutMs}ms 未返回（超时上限可调：设置页 x64dbg 超时 / X64DBG_MCP_TIMEOUT）` },
        });
      });
    }
    if (payload !== null) req.write(payload);
    req.end();
  });
}

// 等插件上线（launch 后轮询 /api/health）。实测插件 2s 内起来。
async function waitForX64DbgHealth(conn, timeoutMs, intervalMs) {
  const deadline = Date.now() + (Number(timeoutMs) || 20000);
  const gap = Number(intervalMs) || 500;
  let last = null;
  while (Date.now() < deadline) {
    const r = await requestX64Dbg(Object.assign({}, conn, { timeoutMs: 2500 }), { method: 'GET', path: '/api/health', query: {} });
    last = r;
    if (r.ok) return { ok: true, data: r.data };
    await new Promise((res) => setTimeout(res, gap));
  }
  return { ok: false, last };
}

// 插件错误 → 附上"下一步怎么做"的中文说明
function translateX64DbgError(err) {
  const e = err || {};
  const code = Number(e.code) || 0;
  const msg = String(e.message == null ? '' : e.message);
  if (/no active debug session/i.test(msg)) {
    return msg + ' —— 当前没有调试会话：用 x64dbg({action:"launch", path:"<目标exe>"}) 打开目标'
      + '（或 x64dbg({action:"debug.restart"}) 重启已加载的目标）。32 位目标要用 x32dbg + plugins\\x64dbg_mcp.dp32。';
  }
  if (/debugger must be paused/i.test(msg)) {
    return msg + ' —— 目标正在运行：先 x64dbg({action:"debug.pause"})（或下断点后 debug.run 等命中），'
      + '再用 x64dbg({action:"debug.state"}) 确认 state=paused 才查寄存器/内存/反汇编。';
  }
  if (/debugger must be running/i.test(msg)) {
    return msg + ' —— 目标没在运行：先 x64dbg({action:"debug.run"})。';
  }
  if (/invalid register name/i.test(msg)) {
    return msg + ' —— 寄存器名写错：64 位常用 rax/rbx/rcx/rdx/rsi/rdi/rbp/rsp/rip/r8..r15/eflags；'
      + '32 位是 eax/ebx/ecx/edx/esp/ebp/eip，段寄存器 cs/ds/es/fs/gs/ss。';
  }
  if (/invalid expression/i.test(msg)) {
    return msg + ' —— 表达式不被 x64dbg 接受（例如自己编的 mod.name(cip)：x64dbg **没有** 这个函数）。'
      + '能用的写法：寄存器名（cip/rip/rax/rcx/rsp…）、[addr] 或 [reg+off] 读内存、'
      + 'mod.party(addr)（地址属于哪个模块）、mod.base(addr)/mod.size(addr)/mod.entry(addr)；'
      + '只是想看当前模块/函数就直接 x64dbg({action:"debug.state"}) 读它回的 module= 字段，别在表达式里猜。'
      + '查模块基址用 x64dbg({action:"modules.list"})。';
  }
  if (code === 404) return msg + ' —— 端点不存在：检查插件版本（x64dbg_mcp 需较新快照，日志里应有 [MCP] x64dbg MCP Server started）。';
  return msg;
}

// ── 结果格式化（给 AI 看的人话 + 表格；形态不认识就回退 JSON）──────────

function fmtHexdump(hexStr, baseAddr) {
  const bytes = String(hexStr || '').trim().split(/\s+/)
    .map((b) => b.replace(/^0x/i, '')).filter((b) => /^[0-9a-fA-F]{2}$/.test(b));
  if (!bytes.length) return '';
  let base = NaN;
  const m = /^0x([0-9a-fA-F]+)$/.exec(String(baseAddr || '').trim());
  if (m) base = parseInt(m[1], 16);
  const lines = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const seg = bytes.slice(i, i + 16);
    const ascii = seg.map((b) => {
      const n = parseInt(b, 16);
      return n >= 0x20 && n < 0x7f ? String.fromCharCode(n) : '.';
    }).join('');
    const addr = Number.isFinite(base)
      ? '0x' + (base + i).toString(16).padStart(8, '0') + '  '
      : '+' + i.toString(16).padStart(4, '0') + '  ';
    lines.push(addr + seg.join(' ').padEnd(16 * 3 - 1) + '  ' + ascii);
  }
  return lines.join('\n');
}

function fmtDisasmList(list) {
  return (list || []).map((x) => {
    const addr = String(x.address == null ? '' : x.address);
    const ins = String(x.instruction == null ? '' : x.instruction);
    let cm = '';
    if (x.comment) cm = '  ; ' + x.comment;
    else if (x.label) cm = '  ; ' + x.label;
    return addr + '  ' + ins + cm;
  }).join('\n');
}

function fmtRegisters(regs) {
  if (!regs || typeof regs !== 'object') return '';
  const out = [];
  let line = [];
  for (const k of Object.keys(regs)) {
    line.push(k + '=' + regs[k]);
    if (line.length === 4) { out.push(line.join('  ')); line = []; }
  }
  if (line.length) out.push(line.join('  '));
  return out.join('\n');
}

function fmtTable(rows, cols) {
  const out = [];
  for (const r of (rows || [])) {
    if (!r || typeof r !== 'object') { out.push(String(r)); continue; }
    const parts = [];
    for (const c of cols) {
      const v = r[c];
      if (v !== undefined && v !== null && v !== '') parts.push(String(v));
    }
    out.push(parts.join('  '));
  }
  return out.join('\n');
}

function formatX64DbgResult(action, data) {
  const a = String(action || '').toLowerCase();
  try {
    if (data === null || data === undefined) return '（插件返回空数据）';
    if (typeof data === 'string') return data;
    if (typeof data !== 'object') return String(data);
    if (Array.isArray(data)) return JSON.stringify(data, null, 2);
    // 只带一条 message 的动作回执（run / pause / step_* / stop / restart）
    if (Object.keys(data).length === 1 && typeof data.message === 'string'
      && /^debug\.(run|pause|force_pause|step_into|step_over|step_out|stop|restart)$/.test(a)) return data.message;
    switch (a) {
      case 'health':
        return `x64dbg MCP 插件在线：${data.plugin || 'x64dbg MCP Server'} v${data.version || '?'} status=${data.status || 'ok'}`;
      case 'debug.state': {
        const parts = ['state=' + (data.state || '?')];
        if (data.cip) parts.push('cip=' + data.cip);
        if (data.module) parts.push('module=' + data.module);
        if (data.label) parts.push('label=' + data.label);
        return parts.join('  ');
      }
      case 'regs.all': case 'regs.flags': case 'regs.avx512':
        return fmtRegisters(data) || JSON.stringify(data, null, 2);
      case 'disasm.at': case 'disasm.function': {
        if (Array.isArray(data.instructions)) {
          const n = data.count != null ? data.count : data.instructions.length;
          return 'address=' + (data.address || '?') + '  count=' + n + '\n' + fmtDisasmList(data.instructions);
        }
        break;
      }
      case 'mem.read': {
        const hex = data.hex || data.hexdump || '';
        if (hex) {
          return 'address=' + (data.address || '?') + '  size=' + (data.size != null ? data.size : '?')
            + '\n' + fmtHexdump(hex, data.address);
        }
        break;
      }
      case 'mem.map': {
        if (Array.isArray(data.regions)) {
          return 'regions=' + (data.count != null ? data.count : data.regions.length)
            + '\n' + fmtTable(data.regions, ['base', 'size_hex', 'protect', 'state', 'type', 'info']);
        }
        break;
      }
      case 'bp.list': {
        if (Array.isArray(data.breakpoints)) {
          if (!data.breakpoints.length) return '（当前没有断点）';
          return 'breakpoints=' + (data.count != null ? data.count : data.breakpoints.length) + '\n'
            + fmtTable(data.breakpoints, ['type_name', 'address', 'enabled', 'hit_count', 'module', 'label', 'break_condition', 'log_text', 'command_text']);
        }
        break;
      }
      case 'threads.list': {
        if (Array.isArray(data.threads)) {
          return 'threads=' + (data.count != null ? data.count : data.threads.length)
            + '  current=' + (data.current_thread != null ? data.current_thread : '?') + '\n'
            + fmtTable(data.threads, ['number', 'id', 'cip', 'name', 'suspend_count', 'start_address']);
        }
        break;
      }
      case 'stack.trace': {
        if (Array.isArray(data.frames)) {
          return 'frames=' + (data.count != null ? data.count : data.frames.length) + '\n'
            + fmtTable(data.frames, ['index', 'from', 'to', 'module', 'comment', 'label']);
        }
        break;
      }
      case 'modules.list': {
        if (Array.isArray(data.modules)) {
          return 'modules=' + (data.count != null ? data.count : data.modules.length) + '\n'
            + fmtTable(data.modules, ['name', 'base', 'size', 'entry']);
        }
        break;
      }
      case 'cmd.eval':
        if (data.expression !== undefined && data.value !== undefined) {
          return String(data.expression) + ' = ' + String(data.value)
            + (data.decimal != null ? '  (dec ' + data.decimal + ')' : '');
        }
        break;
      case 'cmd.exec':
        if (data.command !== undefined) return '命令已执行：' + String(data.command) + '（success=' + data.success + '）';
        break;
      case 'cmd.script':
        if (Array.isArray(data.results)) {
          return 'script: ' + (data.succeeded != null ? data.succeeded : '?') + '/'
            + (data.total != null ? data.total : data.results.length)
            + ' 成功（失败 ' + (data.failed != null ? data.failed : '?') + '）\n'
            + fmtTable(data.results, ['command', 'success']);
        }
        break;
      case 'process.info':
        return 'pid=' + (data.pid != null ? data.pid : '?')
          + '  debugger_state=' + (data.debugger_state || '?')
          + '  peb=' + (data.peb || '?')
          + '  entry_point=' + (data.entry_point || '?');
      case 'analysis.watch':
        if (data.triggered !== undefined) return 'watch id=' + (data.id != null ? data.id : '?') + '  triggered=' + data.triggered;
        break;
      default:
        break;
    }
    return JSON.stringify(data, null, 2);
  } catch (e) {
    try { return JSON.stringify(data, null, 2); } catch (e2) { return String(data); }
  }
}

module.exports = {
  ENDPOINTS,
  X64DBG_ACTIONS,
  DEFAULT_HOST,
  DEFAULT_PORT,
  DEFAULT_TIMEOUT_MS,
  buildX64DbgCall,
  checkX64DbgInput,
  resolveX64DbgConn,
  findX64DbgExe,
  preferX64DbgExe,
  x64DbgExeForTarget,
  buildQueryString,
  parseX64DbgResponse,
  requestX64Dbg,
  waitForX64DbgHealth,
  translateX64DbgError,
  formatX64DbgResult,
  fmtHexdump,
};


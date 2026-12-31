'use strict';
// goresym_recover —— Go 二进制符号恢复（mandiant/GoReSym）
//
// 为什么需要（Go 题实战）：
//   Go 二进制默认带 gopclntab，函数名/类型/buildinfo 都在里面（即使被 strip 也常保留）。
//   但 IDA 直接打开只会看到 sub_xxx + 一大堆 runtime.xxx，模型就开始"瞎搞"（靠字符串和
//   交叉引用猜哪个是 main.check）。GoReSym 1 秒内就能把 0x49b000 → main.main、
//   0x49ade0 → main._Cfunc_enc、类型重建、go.mod 依赖全吐出来。
//
// 正确顺序：diec_scan 判型 → 有壳先脱壳（upx -d / x64dbg dump.module + fix_iat）
//   → 对**解出的二进制**调 goresym_recover → 符号回填 IDA → 再反编译 main.* 。
//   加壳/加密的 Go 程序 GoReSym 读不到 gopclntab，会直接报错（不会给出似是而非的结果）。
//
// 本模块负责（无 Electron 依赖，纯 Node，可在单测里直接 require）：
//   1. 解析 GoReSym 可执行文件路径（设置项 tools.goresym → 环境变量 GORESYM_PATH → 默认候选目录）
//   2. 调 GoReSym（-t -d -p，可选 -strings）并解析 JSON
//   3. 产出给模型的紧凑摘要（Go 版本/OS/架构/主模块/依赖 + 函数清单）
//   4. 落盘 goresym.json / symbols.txt / ida_rename.py
//   5. 可选：经 IDA MCP py_eval 把函数名/函数边界回填到当前 IDB（先核对 IDB 就是同一个文件）
//   6. goHintForFile：给 diec_scan / scan_crypto / file_digest 的"无感提示"（fail-open，永不抛）

const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawnSync } = require('child_process');

// 默认探测目录（通用候选；设置页「工具路径 → GoReSym (Go)」或环境变量 GORESYM_PATH 可覆盖）
const KNOWN_DIRS = [
  path.join(process.env.ProgramFiles || 'C:\\Program Files', 'GoReSym'),
];
const EXE_NAMES = ['GoReSym.exe', 'goresym.exe', path.join('GoReSym-windows', 'GoReSym.exe')];

// 从"exe 路径或目录"里找出 GoReSym.exe 的实际路径；找不到返回 ''
function pickExe(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  try {
    if (!fs.existsSync(s)) return '';
    if (!fs.statSync(s).isDirectory()) return s;   // 直接填了 exe
    for (const rel of EXE_NAMES) {
      const p = path.join(s, rel);
      if (fs.existsSync(p)) return p;
    }
  } catch (e) { /* 路径不可访问按找不到处理 */ }
  return '';
}

// 配置优先；没配/配错时依次探测 GORESYM_PATH / GORESYM_HOME / 常见目录
function resolveGoresymExe(rawCfg) {
  const fromCfg = pickExe(rawCfg);
  if (fromCfg) return fromCfg;
  for (const d of [process.env.GORESYM_PATH, process.env.GORESYM_HOME, ...KNOWN_DIRS]) {
    const hit = pickExe(d);
    if (hit) return hit;
  }
  return '';
}

// ── Go 二进制指纹（用于"无感提示"，不依赖 diec）──
// 强证据：`\xff Go buildinf:` 魔数（Go 1.13+ buildinfo 节）、`gopclntab`（ELF/Mach-O 节名 / PE 里的符号串）
// 弱证据：runtime.main + runtime.goexit 两个函数名同时出现（pclntab 名字表里几乎必有）
const GO_MARKERS = [
  { id: 'buildinfo', label: 'go buildinfo 魔数', buf: Buffer.from([0xff, 0x20, 0x47, 0x6f, 0x20, 0x62, 0x75, 0x69, 0x6c, 0x64, 0x69, 0x6e, 0x66, 0x3a]) },
  { id: 'pclntab', label: 'gopclntab', buf: Buffer.from('gopclntab', 'latin1') },
  { id: 'note', label: '.note.go.buildid', buf: Buffer.from('.note.go.buildid', 'latin1') },
  { id: 'runtime.main', label: 'runtime.main', buf: Buffer.from('runtime.main', 'latin1') },
  { id: 'runtime.goexit', label: 'runtime.goexit', buf: Buffer.from('runtime.goexit', 'latin1') },
];

function judgeGoHits(ids) {
  const has = (x) => ids.includes(x);
  const strong = has('buildinfo') || has('pclntab') || has('note');
  const pair = has('runtime.main') && has('runtime.goexit');
  return strong || pair;
}

// 对内存缓冲判定（单测用）
function looksLikeGo(buf) {
  const ids = [];
  if (!buf || !buf.length) return { isGo: false, hits: [] };
  for (const m of GO_MARKERS) {
    if (buf.indexOf(m.buf) >= 0) ids.push(m.id);
  }
  return { isGo: judgeGoHits(ids), hits: ids.map((id) => GO_MARKERS.find((m) => m.id === id).label) };
}

// 对磁盘文件判定（分块读，8MB/块 + 64B 重叠；命中即停，不把大二进制整个读进内存）
function scanFileForGo(filePath) {
  let fd = null;
  try {
    const st = fs.statSync(String(filePath || ''));
    if (!st.isFile() || st.size <= 0) return { isGo: false, hits: [] };
    const CHUNK = 8 * 1024 * 1024;
    const OVERLAP = 64;
    const buf = Buffer.alloc(CHUNK + OVERLAP);
    fd = fs.openSync(filePath, 'r');
    const ids = new Set();
    let pos = 0;
    while (pos < st.size) {
      const n = fs.readSync(fd, buf, 0, CHUNK + OVERLAP, pos);
      if (n <= 0) break;
      const slice = buf.subarray(0, n);
      for (const m of GO_MARKERS) {
        if (!ids.has(m.id) && slice.indexOf(m.buf) >= 0) ids.add(m.id);
      }
      const arr = [...ids];
      if (judgeGoHits(arr)) {
        return { isGo: true, hits: arr.map((id) => GO_MARKERS.find((m) => m.id === id).label) };
      }
      if (n < CHUNK + OVERLAP) break;
      pos += CHUNK;
    }
    return { isGo: false, hits: [...ids].map((id) => GO_MARKERS.find((m) => m.id === id).label) };
  } catch (e) {
    return { isGo: false, hits: [] };
  } finally {
    if (fd !== null) { try { fs.closeSync(fd); } catch (e) { /* ignore */ } }
  }
}

// 给 diec_scan / scan_crypto / file_digest 的无感提示（fail-open：任何异常返回 ''）
function goHintForFile(filePath) {
  try {
    const fp = String(filePath || '').trim();
    if (!fp || !fs.existsSync(fp)) return '';
    const r = scanFileForGo(fp);
    if (!r.isGo) return '';
    return `[Go 自动识别] 命中 Go 特征（${r.hits.join(' / ')}）：这是 Go 二进制 → `
      + `若加壳/自解压先脱壳，再对解出的二进制调 goresym_recover({path:"${fp}"}) 恢复函数名/类型`
      + `（别在 IDA 里对着 sub_xxx 硬猜）。`;
  } catch (e) { return ''; }
}

// 拼 GoReSym 命令行：-t 类型 / -d 默认包（BuildInfo.Deps）/ -p 源文件路径；-strings 可选
function buildArgs(filePath, opts) {
  const o = opts || {};
  const args = [];
  if (o.types !== false) args.push('-t');
  args.push('-d', '-p');
  if (o.strings === true) args.push('-strings');
  args.push(String(filePath || ''));
  return args;
}

// 解析 GoReSym 的 JSON 输出。成功 { ok:true, data }；失败 { ok:false, error }（永不抛）。
function parseGoresymJson(stdout) {
  const s = String(stdout || '').trim();
  if (!s) return { ok: false, error: 'GoReSym 无输出' };
  // GoReSym 报错时输出形如 {"error": "Failed to parse file: ... open D:\xxx\y.exe: ..."}：
  // Windows 路径里的单个反斜杠没转义 → 不是合法 JSON，JSON.parse 会失败，先按文本提取 error。
  const mErr = /^\s*\{\s*"error"\s*:\s*"([\s\S]*?)"\s*\}\s*$/.exec(s);
  if (mErr) return { ok: false, error: mErr[1] };
  let data = null;
  try {
    data = JSON.parse(s);
  } catch (e) {
    // 个别版本/包装会在 JSON 前混日志行：截取第一个 { 到最后一个 } 再试一次
    const a = s.indexOf('{');
    const b = s.lastIndexOf('}');
    if (a >= 0 && b > a) {
      try { data = JSON.parse(s.slice(a, b + 1)); } catch (e2) { data = null; }
    }
  }
  if (!data || typeof data !== 'object') {
    return { ok: false, error: 'GoReSym 输出不是合法 JSON：' + s.slice(0, 300) };
  }
  if (data.error) return { ok: false, error: String(data.error) };
  if (!data.Version && !Array.isArray(data.UserFunctions)) {
    return { ok: false, error: 'GoReSym 输出缺少 Version/UserFunctions（不是预期格式）' };
  }
  return { ok: true, data };
}

// IDA 名字里不能有空白 / () * / [] 之类字符：统一换成 _（保持可读且不破坏 IDA 名字规则）
function sanitizeIdaName(name) {
  let n = String(name || '').trim();
  if (!n) return '';
  n = n.replace(/[^A-Za-z0-9_.$?@]/g, '_');
  n = n.replace(/^_+/, '').replace(/_+$/, '');
  if (!n) return '';
  if (/^[0-9]/.test(n)) n = 'go_' + n;
  if (n.length > 200) n = n.slice(0, 200);
  return n;
}

// 汇总 UserFunctions（用户代码，含 main.* / cgo 包装）+ StdFunctions（标准库），按 Start 去重（用户优先）
function collectFunctions(data) {
  const out = [];
  const seen = new Set();
  const push = (arr, user) => {
    for (const f of (Array.isArray(arr) ? arr : [])) {
      if (!f || typeof f !== 'object') continue;
      const start = Number(f.Start);
      if (!Number.isFinite(start) || start <= 0) continue;
      const rawName = String(f.FullName || '').trim();
      if (!rawName) continue;
      if (seen.has(start)) continue;
      seen.add(start);
      const end = Number(f.End);
      out.push({
        start,
        end: Number.isFinite(end) && end > start ? end : start,
        name: sanitizeIdaName(rawName) || ('go_fn_' + start.toString(16)),
        rawName,
        pkg: String(f.PackageName || ''),
        user: !!user,
      });
    }
  };
  push(data && data.UserFunctions, true);
  push(data && data.StdFunctions, false);
  return out;
}

// filter：不区分大小写；优先按正则匹配，非法正则退化为子串匹配
function makeFilterFn(filter) {
  const f = String(filter || '').trim();
  if (!f) return () => true;
  try {
    const re = new RegExp(f, 'i');
    return (e) => re.test(e.rawName) || re.test(e.pkg);
  } catch (e) {
    const low = f.toLowerCase();
    return (e) => e.rawName.toLowerCase().includes(low) || e.pkg.toLowerCase().includes(low);
  }
}

// symbols.txt：每行 `start end user|std 全名`（按地址排序，方便 grep / 给别的工具消费）
function buildSymbolsText(entries) {
  const sorted = [...(entries || [])].sort((a, b) => a.start - b.start);
  const lines = ['# goresym_recover: start end kind fullname'];
  for (const e of sorted) {
    lines.push(`0x${e.start.toString(16)} 0x${e.end.toString(16)} ${e.user ? 'user' : 'std'} ${e.rawName}`);
  }
  return lines.join('\n') + '\n';
}

// 生成 IDAPython 回填脚本（同时用来落盘 ida_rename.py 和经 IDA MCP py_eval 执行）：
//   · 先核对当前 IDB 打开的文件名 == TARGET_FILE（不一致就打印 GORESYM_SKIP，不动任何东西）
//   · 缺失的函数按 GoReSym 的 [start,end] 补建（add_func），再把自动名（sub_xxx 等）改成 Go 名
//   · 已有非自动名（人工重命名 / 符号表原名）一律保留，不覆盖
//   · PIE/重定位差异：start < imagebase 时再试 imagebase+start
//   · 末尾打印 GORESYM_APPLY target=... renamed=N added=N skipped=N missing=N total=N
function buildIdaRenamePy(entries, targetPath) {
  const target = path.basename(String(targetPath || ''));
  const rows = (entries || []).map((e) =>
    `    (0x${e.start.toString(16)}, 0x${e.end.toString(16)}, ${JSON.stringify(e.name)}),`).join('\n');
  const lines = [
    '# GoReSym -> IDA 符号回填脚本（由 goresym_recover 生成，可重复执行）',
    '# 用法：IDA 里 File -> Script file... 选择本文件；或由 goresym_recover 经 IDA MCP py_eval 自动执行。',
    'import os',
    '',
    `TARGET_FILE = ${JSON.stringify(target)}`,
    'ENTRIES = [',
    rows,
    ']',
    '',
    'def _is_auto_name(nm):',
    '    if not nm:',
    '        return True',
    "    for p in ('sub_', 'nullsub_', 'j_', 'loc_', 'locret_', 'unk_', 'dummy_', 'def_', 'off_', 'seg_',",
    "              'asc_', 'byte_', 'word_', 'dword_', 'qword_', 'flt_', 'dbl_', 'stru_', 'algn_', 'xmmword_',",
    "              'ymmword_', 'zmmword_'):",
    '        if nm.startswith(p):',
    '            return True',
    '    return False',
    '',
    'def main():',
    '    import ida_nalt, ida_name, ida_funcs, ida_bytes',
    "    cur = ''",
    '    try:',
    "        cur = ida_nalt.get_input_file_path() or ''",
    '    except Exception:',
    "        cur = ''",
    '    if TARGET_FILE and cur and os.path.basename(cur).lower() != TARGET_FILE.lower():',
    '        print("GORESYM_SKIP reason=db_mismatch current=%s expected=%s" % (os.path.basename(cur), TARGET_FILE))',
    '        return',
    '    base = 0',
    '    try:',
    '        base = ida_nalt.get_imagebase() or 0',
    '    except Exception:',
    '        base = 0',
    '    try:',
    '        flags = ida_name.SN_NOCHECK | ida_name.SN_FORCE',
    '    except Exception:',
    '        flags = 0',
    '    renamed = added = skipped = missing = 0',
    '    for start, end, name in ENTRIES:',
    '        ea = start',
    '        try:',
    '            loaded = ida_bytes.is_loaded(ea)',
    '        except Exception:',
    '            loaded = False',
    '        if not loaded and base and start < base:',
    '            try:',
    '                loaded = ida_bytes.is_loaded(base + start)',
    '            except Exception:',
    '                loaded = False',
    '            if loaded:',
    '                ea = base + start',
    '        if not loaded:',
    '            missing += 1',
    '            continue',
    '        try:',
    '            if ida_funcs.get_func(ea) is None and end > ea:',
    '                if ida_funcs.add_func(ea, end):',
    '                    added += 1',
    '        except Exception:',
    '            pass',
    "        cur_name = ''",
    '        try:',
    "            cur_name = ida_name.get_name(ea) or ''",
    '        except Exception:',
    "            cur_name = ''",
    '        if cur_name == name or (cur_name and not _is_auto_name(cur_name)):',
    '            skipped += 1',
    '            continue',
    '        try:',
    '            if ida_name.set_name(ea, name, flags):',
    '                renamed += 1',
    '            else:',
    '                skipped += 1',
    '        except Exception:',
    '            skipped += 1',
    '    print("GORESYM_APPLY target=%s renamed=%d added=%d skipped=%d missing=%d total=%d"',
    '          % (TARGET_FILE, renamed, added, skipped, missing, len(ENTRIES)))',
    '',
    'main()',
    '',
  ];
  return lines.join('\n');
}

// GoReSym 解析失败时的说明（最常见的两种：不是 Go 程序 / Go 程序加了壳读不到 gopclntab）
function formatFailure(filePath, exe, error, rawStdout) {
  const L = [];
  L.push(`## GoReSym 未能解析（${path.basename(filePath)}）`);
  L.push(`- 错误：${String(error || '').trim() || '（无错误信息）'}`);
  L.push(`- 工具：${exe}`);
  L.push('');
  L.push('可能原因（按顺序排查，不要直接当成"工具坏了"）：');
  L.push('1. **不是 Go 二进制** → 先 `diec_scan({path})` 看 filetype / 编译器指纹（Go 特征：gopclntab / runtime.main / `.note.go.buildid`），');
  L.push('   非 Go 程序别在本工具上耗时间，走 IDA / dnSpy / 解包路线。');
  L.push('2. **是 Go 但加壳 / 加密 / 自解压**（UPX、VMP、自定义 packer、loader 运行时才解出原程序）→ GoReSym 读不到 gopclntab，');
  L.push('   必须先脱壳：`upx -d` 或 x64dbg `dump.module` + `dump.fix_iat`（或先在 0x401000 附近找到 OEP / 原入口 dump），');
  L.push('   然后对**解出的那个二进制**重新调用 `goresym_recover({path:"<解出的文件>"})`。');
  L.push('3. Go 版本过新/过老导致解析失败 → 换新版 GoReSym（设置页「工具路径 → GoReSym (Go)」）。');
  const tail = String(rawStdout || '').trim();
  if (tail && !/^\s*\{/.test(tail)) L.push('', '## GoReSym 原始输出', tail.slice(0, 800));
  return L.join('\n');
}

// 把 GoReSym 结果整理成给模型看的紧凑摘要（不把几 MB 的 JSON 灌进上下文）
function formatReport(p) {
  const d = p.data || {};
  const bi = d.BuildInfo || {};
  const L = [];
  L.push(`## GoReSym 符号恢复（${path.basename(p.filePath)}）`);
  const ver = d.Version ? `Go ${d.Version}` : 'Go 版本未知';
  const osArch = [d.OS ? 'GOOS=' + d.OS : '', d.Arch ? 'GOARCH=' + d.Arch : ''].filter(Boolean).join(' / ');
  L.push(`- 判定：Go 二进制 · ${ver}${osArch ? ' · ' + osArch : ''}${degradedSuffix(p.degradedNote)}`);
  const mainMod = bi.Main && bi.Main.Path ? `${bi.Main.Path}${bi.Main.Version ? '@' + bi.Main.Version : ''}` : '';
  const buildBits = [];
  if (bi.GoVersion) buildBits.push(`GoVersion=${bi.GoVersion}`);
  if (bi.Path) buildBits.push(`Path=${bi.Path}`);
  if (mainMod) buildBits.push(`Main=${mainMod}`);
  for (const s of (Array.isArray(bi.Settings) ? bi.Settings : []).slice(0, 12)) {
    if (s && s.Key && (s.Key === 'CGO_ENABLED' || s.Key === '-compiler' || s.Key === '-trimpath' || s.Key === 'GOEXPERIMENT')) {
      buildBits.push(`${s.Key}=${s.Value}`);
    }
  }
  if (buildBits.length) L.push(`- BuildInfo：${buildBits.join('，')}`);
  const deps = Array.isArray(bi.Deps) ? bi.Deps : [];
  if (deps.length) {
    const show = deps.slice(0, 10).map((x) => `${x.Path}${x.Version ? '@' + x.Version : ''}${x.Replace ? ' → ' + (x.Replace.Path || '?') : ''}`);
    L.push(`- 依赖（${deps.length}）：${show.join('，')}${deps.length > 10 ? ' …' : ''}`);
  } else {
    L.push('- 依赖：无（BuildInfo.Deps 为空：可能是 cgo / 非 module 构建）');
  }
  if (d.BuildId) L.push(`- BuildId：${String(d.BuildId).slice(0, 64)}${String(d.BuildId).length > 64 ? '…' : ''}`);
  const st = p.stats || {};
  L.push(`- 规模：用户函数 ${st.user} 个 / 标准库函数 ${st.std} 个 / 类型 ${st.types} / 接口 ${st.interfaces} / 源文件 ${st.files} / 内嵌字符串 ${st.strings}`);
  if (p.artifacts) {
    L.push(`- 输出目录：${p.artifacts.dir}`);
    L.push('  - goresym.json（完整结果：Types / Interfaces / Files / UserFunctions / StdFunctions）');
    L.push('  - symbols.txt（每行：start end user|std 全名，可 grep）');
    L.push('  - ida_rename.py（IDAPython 回填脚本，可重复执行；人工可在 IDA 里 File → Script file 运行）');
  } else if (p.artifactErr) {
    L.push(`- ⚠ 落盘失败：${p.artifactErr}`);
  }
  L.push('');
  const scope = p.filter
    ? `匹配 filter=${p.filter}（含标准库）`
    : (p.withStd ? '用户 + 标准库' : '仅用户函数');
  L.push(`## 函数（${scope}：命中 ${p.matchCount}，列出 ${p.listed.length}）`);
  if (!p.listed.length) {
    L.push(p.filter ? `- 没有函数名匹配 filter=${p.filter}（可去掉 filter，或改读输出目录的 symbols.txt）` : '- GoReSym 没有报告函数（可能被 strip 得只剩极少 pclntab）');
  }
  for (const e of p.listed) {
    const kind = e.user ? '用户' : 'std';
    L.push(`- 0x${e.start.toString(16)}–0x${e.end.toString(16)}  [${kind}] ${e.rawName}`);
  }
  if (p.matchCount > p.listed.length) {
    L.push(`- … 还有 ${p.matchCount - p.listed.length} 个未列出（用 filter 缩小范围 / 调大 limit / 直接 grep symbols.txt）`);
  }
  L.push('');
  L.push('## IDA 符号回填');
  const a = p.apply || {};
  if (a.ok) {
    const mm = /renamed=(\d+) added=(\d+) skipped=(\d+) missing=(\d+)/.exec(a.summary || '');
    const renamedN = mm ? Number(mm[1]) : 0;
    const addedN = mm ? Number(mm[2]) : 0;
    const missingN = mm ? Number(mm[4]) : 0;
    if (renamedN + addedN === 0 && missingN > 0) {
      // IDB 里一个地址都没命中：多半是 IDA 还没打开/分析这个文件（空 DB 或别的文件）
      L.push(`- ⚠ IDA 回填未命中任何地址：${a.summary}`);
      L.push(`- 当前 IDB 里找不到这些地址 → 先 ida_open_file({path:"${p.filePath}"})（等分析完成），再重调本工具；也可以直接在 IDA 里运行 ${p.artifacts ? p.artifacts.pyPath : 'ida_rename.py'}`);
    } else {
      L.push(`- ✅ 已回填：${a.summary}`);
      const firstNamed = p.listed.find((e) => e.rawName === 'main.main')
        || p.listed.find((e) => e.user) || p.listed[0] || { rawName: 'main.main' };
      L.push(`- 现在可直接按 Go 名字调用：ida_decompile({function_name:"${firstNamed.rawName}"}) / ida_list_functions({queries:{filter:"main."}})`);
    }
  } else if (a.reason === 'db_mismatch') {
    L.push(`- ⚠ 当前 IDB 打开的不是这个文件，未回填：${a.summary}`);
    L.push(`- 先 ida_open_file({path:"${p.filePath}"})，再重新调用 goresym_recover({path:"${p.filePath}"})（或在 IDA 里运行 ${p.artifacts ? p.artifacts.pyPath : 'ida_rename.py'}）`);
  } else if (a.reason === 'ida_unreachable') {
    L.push('- ⏭ 未回填：IDA MCP 未连接（端口未监听）');
    L.push(`- 先 ida_open_file({path:"${p.filePath}"})（会拉起 IDA），再重新调用本工具；或手动在 IDA 里 File → Script file 运行 ${p.artifacts ? p.artifacts.pyPath : 'ida_rename.py'}`);
  } else if (a.reason === 'skipped') {
    L.push('- ⏭ 已跳过 IDA 回填（apply:false）');
    L.push(`- 需要回填时重调本工具（去掉 apply:false），或在 IDA 里运行 ${p.artifacts ? p.artifacts.pyPath : 'ida_rename.py'}`);
  } else if (a.reason) {
    L.push(`- ⚠ IDA 回填失败：${a.summary || a.reason}`);
    L.push(`- 可在 IDA 里手动 File → Script file 运行 ${p.artifacts ? p.artifacts.pyPath : 'ida_rename.py'}；若仍失败，直接 read_file / grep 输出目录的 symbols.txt`);
  }
  L.push('');
  L.push('## 下一步');
  L.push('- Go 函数名是明文：优先看 `main.*`（`main.main` 是入口，校验/加密函数都在用户函数里）；标准库只看 `runtime.*` / `os.*` / `crypto.*` / `fmt.*` 相关（`with_stdlib:true` 或 filter 过滤）。');
  L.push('- Go 字符串是 `{ptr,len}`（不是 null 结尾）：用 `ida_get_bytes` 按 len 取字节，别当 C 字符串读到下一个 0。');
  L.push('- 若 IDA 里还是 `sub_xxx`：说明 IDB 没切到本文件/没回填 → `ida_open_file({path})` 后重调 `goresym_recover({path})`，不要继续对着 sub_xxx 猜。');
  L.push('- 若本文件是脱壳/解包得到的：对**解出的二进制**跑过本工具才算恢复符号；原壳程序读不到 gopclntab。');
  return L.join('\n');
}

function degradedSuffix(note) {
  return note ? ' ' + note : '';
}

/**
 * goresym_recover 的实现：调 GoReSym → 解析 → 落盘 → （可选）回填 IDA → 返回摘要文本。
 * @param {object} input  { path, filter?, with_stdlib?, limit?, strings?, types?, out?, apply? }
 * @param {object} deps   { config, tempDir, callIdaMcp?, spawnSync?, timeoutMs? }
 *                         · callIdaMcp：IDA MCP 可达时才传；不传按"IDA 未连接"处理
 *                         · spawnSync：单测注入用（默认 child_process.spawnSync）
 * @returns {Promise<{ok:boolean, text:string, outDir?:string, stats?:object}>}
 */
async function recoverGoSymbols(input, deps) {
  const d = deps || {};
  const i = input || {};
  const p = String(i.path || '').trim();
  if (!p) return { ok: false, text: '参数错误：path 为空。请传入 Go 二进制绝对路径（加壳的先脱壳，再传解出的文件）。' };
  if (!fs.existsSync(p)) return { ok: false, text: `文件不存在：${p}` };
  try {
    if (fs.statSync(p).isDirectory()) {
      return { ok: false, text: `path 是目录：${p}。本工具只处理单个二进制文件，请先定位目录里的可执行文件。` };
    }
  } catch (e) { /* 交给后面的调用报错 */ }

  const rawCfg = String((d.config && d.config.tools && d.config.tools.goresym) || '').trim();
  const exe = resolveGoresymExe(rawCfg);
  if (!exe) {
    return {
      ok: false,
      text: [
        `## 未找到 GoReSym（${path.basename(p)}）`,
        '- 请在应用「设置 → 工具路径 → GoReSym (Go)」填写 GoReSym.exe 的绝对路径',
        '  （例：<工具目录>\\GoReSym\\GoReSym.exe），或填它所在目录；也可设环境变量 GORESYM_PATH。',
        '- 配置会写进 userData/config.json 的 tools.goresym。',
        '- 配置前只能退回 strings / ida_find_strings 找 main.* 名字，恢复不了类型与函数边界。',
      ].join('\n'),
    };
  }

  const opts = { types: i.types !== false, strings: i.strings === true };
  const runner = typeof d.spawnSync === 'function' ? d.spawnSync : spawnSync;
  const runOnce = (o) => runner(exe, buildArgs(p, o), {
    cwd: path.dirname(exe),
    encoding: 'utf8',
    timeout: Number(d.timeoutMs) > 0 ? Number(d.timeoutMs) : 180000,
    maxBuffer: 256 * 1024 * 1024,
    windowsHide: true,
  });

  let run = runOnce(opts);
  let parsed = run.error ? { ok: false, error: run.error.message || 'spawn error' } : parseGoresymJson(run.stdout);
  let degradedNote = '';

  // 大二进制上 -t（类型枚举）可能超时/超缓冲：退化为不带 -t 再试一次（函数名 / BuildInfo 不依赖 -t）
  const hardNotGo = !parsed.ok
    && /invalid file|unrecognized object file|bad filepath|Failed to parse file/i.test(String(parsed.error || ''));
  if (opts.types && !hardNotGo && !(parsed.ok && run.status === 0)) {
    try {
      const run2 = runOnce(Object.assign({}, opts, { types: false }));
      const parsed2 = run2.error ? { ok: false, error: run2.error.message } : parseGoresymJson(run2.stdout);
      if (parsed2.ok) {
        run = run2;
        parsed = parsed2;
        degradedNote = '（-t 类型枚举失败/超限，已退化为仅函数 + BuildInfo：无 Types/Interfaces）';
      }
    } catch (e) { /* 退化失败就保留原始错误 */ }
  }

  const rawStdout = String(run.stdout || '');
  if (!parsed.ok) {
    return { ok: false, text: formatFailure(p, exe, parsed.error, rawStdout) };
  }

  const data = parsed.data;
  const entries = collectFunctions(data);
  const filter = String(i.filter || '').trim();
  const withStd = i.with_stdlib === true;
  const limit = Math.min(Math.max(Math.floor(Number(i.limit) || 60), 1), 500);
  const match = makeFilterFn(filter);
  const candidates = entries.filter((e) => (filter ? match(e) : (withStd ? true : e.user)));
  const sorted = [...candidates].sort((a, b) => a.start - b.start);
  const listed = sorted.slice(0, limit);

  // 落盘：完整 JSON + symbols.txt + ida_rename.py
  const safeName = path.basename(p).replace(/[^\w.-]+/g, '_') || 'target';
  const tempRoot = d.tempDir || os.tmpdir();
  const outDir = String(i.out || '').trim() || path.join(tempRoot, `goresym_${safeName}_${Date.now().toString(36)}`);
  let artifacts = null;
  let artifactErr = '';
  try {
    fs.mkdirSync(outDir, { recursive: true });
    const jsonPath = path.join(outDir, 'goresym.json');
    fs.writeFileSync(jsonPath, rawStdout, 'utf8');
    const symbolsPath = path.join(outDir, 'symbols.txt');
    fs.writeFileSync(symbolsPath, buildSymbolsText(entries), 'utf8');
    const pyPath = path.join(outDir, 'ida_rename.py');
    fs.writeFileSync(pyPath, buildIdaRenamePy(entries, p), 'utf8');
    artifacts = { dir: outDir, jsonPath, symbolsPath, pyPath };
  } catch (e) {
    artifactErr = String((e && e.message) || e);
  }

  // IDA 回填（默认开；fail-open：没连上也不影响本次符号恢复结果）
  let applyState = { ok: false, reason: '', summary: '' };
  if (i.apply === false) {
    applyState = { ok: false, reason: 'skipped', summary: '' };
  } else if (typeof d.callIdaMcp !== 'function') {
    applyState = { ok: false, reason: 'ida_unreachable', summary: '' };
  } else {
    const py = artifacts ? fs.readFileSync(artifacts.pyPath, 'utf8') : buildIdaRenamePy(entries, p);
    try {
      const out = await d.callIdaMcp('py_eval', { code: py });
      const text = typeof out === 'string' ? out : JSON.stringify(out);
      const mSkip = /GORESYM_SKIP[^\n]*/.exec(text);
      const mApply = /GORESYM_APPLY[^\n]*/.exec(text);
      if (mSkip) applyState = { ok: false, reason: 'db_mismatch', summary: mSkip[0] };
      else if (mApply) applyState = { ok: true, reason: '', summary: mApply[0] };
      else applyState = { ok: false, reason: 'no_marker', summary: text.slice(0, 300) };
    } catch (e) {
      applyState = { ok: false, reason: 'error', summary: String((e && e.message) || e) };
    }
  }

  const stats = {
    user: Array.isArray(data.UserFunctions) ? data.UserFunctions.length : 0,
    std: Array.isArray(data.StdFunctions) ? data.StdFunctions.length : 0,
    types: Array.isArray(data.Types) ? data.Types.length : 0,
    interfaces: Array.isArray(data.Interfaces) ? data.Interfaces.length : 0,
    files: Array.isArray(data.Files) ? data.Files.length : 0,
    strings: Array.isArray(data.Strings) ? data.Strings.filter(Boolean).length : 0,
  };

  const text = formatReport({
    filePath: p, data, stats, degradedNote,
    filter, withStd, listed, matchCount: sorted.length,
    artifacts, artifactErr, apply: applyState,
  });
  return { ok: true, text, outDir, stats };
}

module.exports = {
  resolveGoresymExe,
  looksLikeGo,
  scanFileForGo,
  goHintForFile,
  buildArgs,
  parseGoresymJson,
  sanitizeIdaName,
  collectFunctions,
  makeFilterFn,
  buildSymbolsText,
  buildIdaRenamePy,
  formatFailure,
  formatReport,
  recoverGoSymbols,
};






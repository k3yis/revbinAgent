'use strict';
// 工具优先闸（hand-roll guard）：检测 run_python 里"手搓重造已有工具"的脚本。
//
// 为什么需要：实测（RE1-app-debug 那一轮）系统提示写着「IDA MCP：未连接」，模型就判定本机没有 IDA，
// 整轮 0 次 ida_*，转头用 run_python 一遍遍手写 capstone/unicorn/struct 解析——同样的活，
// 本仓的 emu_trace / so.py / emu_run.py / z3_solve / crypto 早就做好且踩过坑。
// 提示词里加"工具优先"只是软约束；这里在**执行现场**给确定性提示（并进同一条 tool_result，
// 不另造 tool_use_id、不额外烧一轮，与 tool-alternatives.js 同一套接线方式）。
//
// 设计要点：
//   · 只匹配"明显在重造已有能力"的硬特征（import unicorn / import z3 / import androguard …），
//     不做"用了 python 就算手搓"这种泛判——正常的数据处理脚本不该被打扰；
//   · 同一 (规则) 一次会话只提示一次（seen Set），不刷屏；
//   · 纯函数、无 Electron 依赖 → tests/test_handroll_guard.js 可直跑。

// 每条规则：脚本里出现该特征 → 建议改用的专用工具。
// ⚠️ alt 里出现的工具名必须真在 getToolDefinitions 里（测试会对照 main.js 校验）。
const RULES = [
  {
    id: 'unicorn',
    re: /\bimport\s+unicorn\b|\bfrom\s+unicorn\b|\bunicorn\.Uc\s*\(|\bUc\s*\(\s*unicorn/i,
    alt: 'emu_trace / tools/mobile/emu_run.py / ida_dbg',
    why: 'PE/ELF 指令级模拟用 emu_trace；Android so 单函数离线仿真用 tools/mobile/emu_run.py'
      + '（已处理 AArch64 栈对齐、adrp 页基、导入桩、JNI 桩槽位、TLS/stack_chk）；要断点用 ida_dbg / x64dbg',
  },
  {
    id: 'capstone',
    re: /\bimport\s+capstone\b|\bfrom\s+capstone\b|\bCs\s*\(\s*CS_ARCH|\bCs\s*\(/,
    alt: 'so.py disasm / ida_disasm / vm_disasm',
    why: 'so.py disasm（--symbol/--addr/--count）直接反汇编 AArch64 并支持 --grep；'
      + 'IDA 已加载时用 ida_disasm（带注释/符号）；VM opcode 序列用 vm_disasm',
  },
  {
    id: 'elf-parse',
    re: /\bfrom\s+elftools\b|\bimport\s+elftools\b|\bimport\s+lief\b|\bfrom\s+lief\b|\bELF\s*\(\s*open|\bimport\s+pefile\b|\bfrom\s+pefile\b/,
    alt: 'so.py info / file_digest / elf_anomaly / ida_list_functions',
    why: 'so.py info 给 ELF 段/节/依赖/导出/导入/重定位与 --v2o 换算（--json 结构化）；'
      + 'file_digest 已有魔数与指纹；elf_anomaly 给段尾缝隙/TEXTREL 这类结构级异常；'
      + 'ida_open_file 后 ida_list_functions / ida_decompile 更省事',
  },
  {
    id: 'z3',
    re: /\bimport\s+z3\b|\bfrom\s+z3\b|\bz3\s*\.\s*Solver\s*\(/,
    alt: 'z3_solve',
    why: 'z3_solve 是常驻求解通道（带超时/分段提示），不用自己起 subprocess 跑 z3',
  },
  {
    id: 'angr',
    re: /\bimport\s+angr\b|\bfrom\s+angr\b|\bproj\s*=\s*angr\.Project/,
    alt: 'angr_solve',
    why: 'angr_solve 封装了 find/avoid 与结果整理；起不来会直接告诉你缺哪个依赖',
  },
  {
    id: 'frida-py',
    re: /\bimport\s+frida\b|\bfrom\s+frida\b/,
    alt: 'frida_hook',
    why: 'frida_hook 已经管了连接/超时/输出收集；脚本库在 tools/mobile/frida_scripts/'
      + '（用前把 core/utils.js 正文拼在前头）',
  },
  {
    id: 'android-dex',
    re: /\bimport\s+androguard\b|\bfrom\s+androguard\b|\bandroguard\./,
    alt: 'jadx / jeb_get_class_decompiled',
    why: 'androguard 本机未安装（ImportError）；APK 的类与方法走 jeb_*（装了 JEB）或 jadx 命令行反编译',
  },
  {
    id: 'cryptodome',
    re: /\bfrom\s+Crypto\.Cipher\b|\bfrom\s+Cryptodome\b|\bfrom\s+cryptography\.hazmat\b/,
    alt: 'crypto',
    why: 'crypto 工具支持 aes/des/tripledes/rc4/rabbit/sm4 与 md5/sha/sm3/hmac（含 ecb/cbc 模式与 iv），'
      + '先试它；确实要拼自定义结构（如魔改 S 盒）再写 python',
  },
];

/** 命中的规则列表（去重、保序）。script 太短（< 40 字符）直接当无命中——那不是"手搓重造"。 */
function detectHandRoll(script) {
  const s = String(script == null ? '' : script);
  if (s.length < 40) return [];
  const out = [];
  const seen = new Set();
  for (const r of RULES) {
    if (seen.has(r.id)) continue;
    if (r.re.test(s)) { seen.add(r.id); out.push({ id: r.id, alt: r.alt, why: r.why }); }
  }
  return out;
}

/**
 * 给模型看的一行提示（无命中/已提示过 → ''）。
 * @param {string} script run_python 的脚本正文
 * @param {{seen?:Set<string>}} [opts] seen：本会话已提示过的规则 id（同规则只提醒一次）
 */
function handRollHint(script, opts) {
  const hits = detectHandRoll(script);
  if (!hits.length) return '';
  const seen = (opts && opts.seen && typeof opts.seen.has === 'function') ? opts.seen : null;
  const fresh = seen ? hits.filter(h => { if (seen.has(h.id)) return false; seen.add(h.id); return true; }) : hits;
  if (!fresh.length) return '';
  const lines = fresh.map(h => `- 检测到你在脚本里自己实现【${h.id}】：可改用 ${h.alt} —— ${h.why}`);
  return '[工具优先提示] 这件事本机已有专用工具，先试它（确实不可用再回到手写，并在回答里说明原因）：\n'
    + lines.join('\n');
}

// 任务是不是移动端/native 题：看用户消息与工具参数里的强特征词。
// 判据刻意保守（宁可不催，也别对 PE/WASM 题误催"先读 ctf-mobile-re"）。
const MOBILE_RE = /\.(apk|so|dex)\b|\blib\/(arm64-v8a|armeabi-v7a|x86|x86_64)\b|System\.loadLibrary|JNI_OnLoad|RegisterNatives|jeb_get_manifest|\.smali\b/i;

function isMobileTask(text) {
  return MOBILE_RE.test(String(text == null ? '' : text));
}

// 技能闸的催促文案（只催一次；一条 user 消息）。
// ⚠️ 文案里**不写轮次**：轮次/时长配额已经整批取消（见 electron/case-notes.js 的 R4 纪律与
//   tests/test_case_notes.js），残留「第 N 轮」会把模型推回"省着用、早点收工"的行为。
function skillGateText() {
  return '📚 **技能闸**：这道题带 APK / .so（native）特征，'
    + '但你到现在**一次 read_skill 都没调过**。\n'
    + '先花一次调用把方法论装进上下文，再继续动手：\n'
    + '① `read_skill({name:"ctf-reverse-android"})` —— APK 总流程（Java 层/脱壳/jadx·JEB 取舍）；\n'
    + '② `read_skill({name:"ctf-mobile-re"})` —— 带 `lib/*.so` 时必读：so.py / emu_run.py 速查 + Ghidra→IDA 映射；\n'
    + '③ 要动调 → `read_skill({name:"ctf-frida-dynamic"})`；被反调试拦 → `read_skill({name:"ctf-antidebug"})`。\n'
    + '同时守住一条：**同一件事有专用工具就先调它**（ida_* / so.py / emu_run.py / emu_trace / scan_crypto / crypto / z3_solve），'
    + '不要用 run_python 手写一遍替代；`IDA MCP：未连接` 只是此刻没在跑，`ida_open_file` 会自动拉起。';
}

module.exports = { detectHandRoll, handRollHint, isMobileTask, skillGateText, RULES, MOBILE_RE };

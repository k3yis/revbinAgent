'use strict';
// 工具「替代路线」表（借鉴 hexstrike-ai 的 get_alternative_tool / _initialize_tool_alternatives）。
//
// 为什么需要：本仓的工具分好几条通道（IDA MCP / JEB / x64dbg / Kali / 本机 Node 分析），
// 任意一条挂掉时旧行为是——模型对着同一条错误反复换参数重试。FailureLoopGuard 只能提醒
// 「换工具或换假设」，但**不说换成哪个**；这里把「哪条通道挂了 → 走哪条」做成确定性的一行提示，
// 由主循环并进同一条 tool_result（不新增 tool_use_id，也不额外烧一轮）。
//
// 只对「环境/通道级」的失败给建议（ENOENT、MCP 没起、Kali 不可达…）。
// 参数写错 / 函数名找不到这类「模型自己改一下就能过」的错误**不给**——那是噪音，
// 会把「补个参数」误导成「换工具」。
//
// 纯函数、无 Electron 依赖 → 可直接 node 单测（tests/test_tool_alternatives.js）。

// 工具/通道本身不可用才匹配。反例（刻意不匹配）：`未找到函数 main`、`缺少必填参数 path`、
// `读取失败: EACCES`（权限是路径问题，不是工具没装）、`REMOTE_TIMEOUT`（超时是算太久，不是没装）。
// 实测的真实文案（x64dbg 插件"30s 内没上线"、Burp "BURP_DOWN"、Kali "未配置 sshHost"）都已覆盖。
const ENV_FAIL_RE = new RegExp([
  'X64DBG_DOWN',
  'BURP_DOWN',
  'REMOTE_UNCONFIGURED',
  'REMOTE_REFUSED',
  'ENOENT',
  'no such file',
  'not recognized',
  'not installed',
  'not listening',
  'command not found',
  'ECONNREFUSED',
  'ECONNRESET',
  'connection refused',
  'spawn .{0,24}failed',
  '未安装',
  '未配置',
  '未启用',
  '未监听',
  '没上线',
  '连不上',
  '暂未接入',
  '通道不可用',
  '工具不可用',
  '找不到.{0,12}(工具|命令|实例|可执行)',
].join('|'), 'i');

// 每条规则：匹配工具名 → 可替代的工具 + 一句话理由。
// ⚠️ alt 里的名字必须真在 getToolDefinitions 里（tests 会把两张表对照，防"推荐了不存在的工具"）。
const RULES = [
  {
    id: 'ida-static',
    re: /^ida_(?!dbg)/,
    alt: ['func_probe', 'diec_scan', 'jeb_get_class_decompiled', 'remote_exec'],
    why: 'IDA 静态通道此刻不通：先确认目标已载入（ida_open_file 会自动拉起 IDA，后台预热通常已经做好）；'
      + '仍不通再换：func_probe / diec_scan 是本机确定性分析、不依赖 IDA；'
      + 'APK/JAR 走 JEB；PE/ELF 可 remote_exec 跑 objdump / readelf / r2',
  },
  {
    id: 'ida-dbg',
    re: /^ida_dbg(_mem)?$/,
    alt: ['x64dbg', 'emu_trace'],
    why: '换调试通道：x64dbg 是独立插件（REST 桥），emu_trace 是纯静态模拟、不需要调试器',
  },
  {
    id: 'x64dbg',
    re: /^x64dbg$/,
    alt: ['ida_dbg', 'emu_trace'],
    why: '换调试通道：ida_dbg 走 IDA 的调试扩展，emu_trace 是纯静态模拟',
  },
  {
    id: 'jeb',
    re: /^jeb_/,
    alt: ['ida_open_file', 'ida_decompile', 'diec_scan', 'run_python'],
    why: 'JEB 通道不可用（Java/许可/端口）：APK 里的 lib/*.so 直接走 ida_open_file + ida_decompile'
      + '（IDA 会自动拉起，不用先配 JEB）；DEX/Java 层用 jadx 命令行（设置里已配路径）解；'
      + '先 diec_scan / file_digest 看容器类型再决定，别一上来手写 capstone 反汇编 .so',
  },
  {
    id: 'diec',
    re: /^diec_scan$/,
    alt: ['file_digest', 'elf_anomaly'],
    why: 'file_digest 已内建 DIE 指纹（每个目录最多 3 个二进制），elf_anomaly 给结构级异常',
  },
  {
    id: 'kali',
    re: /^remote_exec$/,
    alt: ['bash', 'run_command'],
    why: 'Kali 通道不可用：本机 bash / run_command 仍可直接跑；纯静态结论用本机确定性工具',
  },
  {
    id: 'func-probe',
    re: /^func_probe$/,
    alt: ['ida_decompile', 'jeb_get_class_decompiled', 'emu_trace'],
    why: 'func_probe 起不来时：有 IDA 走 ida_decompile，APK 走 JEB，能跑起来就 emu_trace',
  },
  {
    id: 'riscv',
    re: /^riscv_probe$/,
    alt: ['remote_exec', 'emu_trace'],
    why: 'riscv_probe 依赖 Kali 的 qemu-riscv32 + gdb-multiarch；通了再回来',
  },
  {
    id: 'angr',
    re: /^angr_solve$/,
    alt: ['emu_trace', 'z3_solve', 'rev_solve'],
    why: 'angr 装不上/起不来：emu_trace 单步模拟，z3_solve 约束求解，可逆结构用 rev_solve',
  },
  {
    id: 'z3',
    re: /^z3_solve$/,
    alt: ['rev_solve', 'arx_solve'],
    why: 'z3 不可用时：线性/移位/交换类可逆结构用 rev_solve，ARX（模加/异或/循环移位）用 arx_solve',
  },
  {
    id: 'emu',
    re: /^emu_trace$/,
    alt: ['ida_dbg', 'x64dbg', 'angr_solve'],
    why: 'emu_trace 不可用（unicorn 缺失/目标不是 ELF）：换真调试通道，或 angr_solve 直接搜分支',
  },
  {
    id: 'smc',
    re: /^smc_dump$/,
    alt: ['func_probe', 'run_python'],
    why: 'smc_dump 不可用：func_probe 先看函数级线索，或用 run_python 自己 dump 那段内存',
  },
  {
    id: 'burp',
    re: /^burp_/,
    alt: ['traffic_extract', 'run_python'],
    why: 'Burp 通道不可用：手头有 pcap 就用 traffic_extract，否则 run_python 直接解析报文/重放计算',
  },
];

// 通用兜底：没有专属规则的工具，按系统提示里「缺工具先查现成的」那两条走。
const GENERIC_HINT = '先核对两处：① 设置页「本机已配置工具」里的绝对路径 ② '
  + 'remote_exec({host:"kali"}) 跑 `command -v <工具>`。两处都没有就停下来告诉用户缺什么，别自己 pip/apt 装。';

function ruleFor(toolName) {
  const name = String(toolName || '');
  for (const r of RULES) if (r.re.test(name)) return r;
  return null;
}

/** 该工具在表里登记的替代工具名数组（排查/测试用；不在表里返回 []）。 */
function alternativesFor(toolName) {
  const r = ruleFor(toolName);
  return r ? r.alt.slice() : [];
}

/**
 * 工具环境级失败 → 一行替代建议（无建议返回 ''）。
 * @param {string} toolName
 * @param {string} errorText 工具返回的失败文本
 * @param {{seen?:Set<string>}} [opts] seen：同一会话内已给过建议的 (工具|规则) 集合，命中则不再重复
 * @returns {string}
 */
function suggestAlternatives(toolName, errorText, opts) {
  const o = opts || {};
  const name = String(toolName || '').trim();
  const text = String(errorText == null ? '' : errorText);
  if (!name) return '';
  // 只看错误文本（截断到 2000 字符：失败前缀/关键词都在开头，长 stdout 不必全量跑正则）
  if (!ENV_FAIL_RE.test(text.slice(0, 2000))) return '';
  if (text.indexOf('替代路线') !== -1) return '';   // 已经是带建议的文案，不叠加

  const rule = ruleFor(name);
  const seen = (o.seen && typeof o.seen.has === 'function') ? o.seen : null;
  const key = `${name}\u0000${rule ? rule.id : 'generic'}`;
  if (seen) {
    if (seen.has(key)) return '';
    seen.add(key);
  }
  if (!rule) return `${name} 这条通道当前不可用。${GENERIC_HINT}`;
  return `替代路线：${name} 这条通道当前不可用 → 可改用 ${rule.alt.join(' / ')} —— ${rule.why}。`;
}

module.exports = {
  suggestAlternatives, alternativesFor, ruleFor,
  RULES, ENV_FAIL_RE, GENERIC_HINT,
};

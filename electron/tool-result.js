// 工具结果的可信性层：错误判定、MCP 返回形态解析、以及可在纯 Node 下测试的 case 体。
// 零 Electron 依赖——外部工具（IDA/Burp/JEB/浏览器 MCP）的返回形态差异极大，
// 只有把"什么算失败"和"怎么读出字节"变成纯函数，才能在无 GUI 的环境里钉住这些契约。
const fs = require('fs');
const path = require('path');
const os = require('os');

// 统一的输出截断（唯一实现，main.js 与 tool-result.js 共用）。
// ⚠️ 必须**头尾都留**：旧实现只留前 8000 字符，而 CTF 脚本的结论（解出的 flag /
// 最终校验行）几乎都在最后一行 —— 实测 run_python 打了调试信息后，flag 被这层
// 截断吃掉，AI 只看到"没解出来"从而放弃或重跑同一脚本。
// 比例与 agent-runtime.persistToolResult 的头尾预览对齐（60% 头 / 40% 尾）。
const MAX_OUTPUT_CHARS = 8000;
function truncateOutput(text) {
  const s = String(text || '');
  if (s.length <= MAX_OUTPUT_CHARS) return s;
  const note = `\n...[已截断，原始长度 ${s.length} 字符；已保留开头与结尾]\n`;
  const avail = Math.max(0, MAX_OUTPUT_CHARS - note.length);
  let headEnd = Math.floor(avail * 0.6);
  // 断行对齐：优先切在行尾，但保留量不能少于目标的一半（否则退回硬切）
  const nl = s.lastIndexOf('\n', headEnd);
  if (nl > 0 && nl + 1 >= headEnd * 0.5) headEnd = nl + 1;
  let tailStart = s.length - (avail - headEnd);
  const nl2 = s.indexOf('\n', tailStart);
  if (nl2 !== -1 && s.length - nl2 >= (avail - headEnd) * 0.5) tailStart = nl2 + 1;
  return s.slice(0, headEnd) + note + s.slice(tailStart);
}

// 结构化异常：调用方（executeToolCall / 主循环）据此区分"工具内部失败"与"真正的异常"。
class ToolCallError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ToolCallError';
    this.__toolError = true;
  }
}

// 工具层以字符串返回失败是历史约定；主循环必须能识别它并标记 is_error。
// 只认**行首**的固定前缀：正文里出现"失败"字样的分析结论不能被误判成工具失败。
const FAILURE_PREFIXES = [
  '工具调用失败', 'IDA MCP调用失败', 'Burp MCP调用失败', 'JEB MCP调用失败',
  'Python执行失败', 'Python启动失败', 'Python执行超时', 'Python被信号终止',
  '命令执行失败', '命令执行超时',
  '扫描失败', '读取文件失败', '写入文件失败', '读取技能失败',
  '搜索失败', '浏览器MCP搜索失败', 'ADB命令失败', '读取失败',
  '浏览器MCP打开失败', 'browser_js 失败', '提取失败', '未找到技能',
  '未在文件中找到可提取的载荷', '不支持的编码方式', '未找到自定义分组密码结构',
  '无结构推理输入', '未找到知识页',
  '阶段接力失败', '未知工具', '文件不存在', '参数错误',
  // 远程执行 / Burp 的固定失败前缀：靠行首字符串判定失败，不登记就会 is_error=false
  'REMOTE_TIMEOUT', 'REMOTE_AUTH', 'REMOTE_REFUSED', 'REMOTE_UNCONFIGURED', 'REMOTE_CMD_FAILED',
  // 本地（remote_exec host=local）失败：以前借的是 SSH 文案（"REMOTE_TIMEOUT local:0（SSH 握手超时）"），
  // 模型照着去查 Kali/网络；单独一个前缀才能说清"这是本机命令自己的问题"。
  'LOCAL_EXEC_FAILED',
  'BURP_DOWN',
  // x64dbg：DOWN=插件没起/端口不通（先 launch）；TIMEOUT=长操作超时；ERR=插件返回错误（已附修复建议）
  'X64DBG_DOWN', 'X64DBG_TIMEOUT', 'X64DBG_ERR',
];

// 前缀表列不全时兜底：行首 16 字符内出现「失败/错误」且紧跟冒号的，是工具报错而不是分析结论。
// 阈值刻意取短：真正的分析文本不会在开头这么写，而工具侧的错误文案几乎都长这样
// （`搜索失败: EPERM`、`读取失败: EACCES`、`ADB命令失败: device offline`）。
const FAILURE_LINE_PATTERN = /^[^\n:：]{0,16}(?:失败|错误)\s*[:：]/;

function hasText(v) {
  if (v == null) return false;
  if (Array.isArray(v)) return v.length > 0;
  if (typeof v === 'object') return Object.keys(v).length > 0;
  return String(v).trim() !== '';
}

// error 字段的"有值"判定：0 / false / '0' 在多数 MCP 实现里表示"没有错误"，
// 用 hasText 会把它们当失败（实测 {success:true,error:0} 曾被判 isError:true）。
function hasErrorValue(v) {
  if (v == null || v === false) return false;
  if (typeof v === 'number') return v !== 0;
  if (typeof v === 'boolean') return v;
  if (typeof v === 'object') return hasText(v);
  const s = String(v).trim();
  if (!s || s === '0' || s === 'false' || s === 'null' || s === 'undefined') return false;
  return true;
}

// 返回 null 表示"没有失败证据"；返回字符串表示失败原因（可直接喂给模型/日志）。
// opts.pythonExec：{result,stdout,stderr} 形态的执行结果——退出码 0 但 stderr 非空且无任何
// stdout/result 时，实际是把错误写进了 stderr，不能当成"成功但无输出"。
function toolFailureReason(value, opts) {
  const o = opts || {};
  if (value == null) return null;

  if (Array.isArray(value)) {
    if (!value.length) return null;
    // 数组项的 error 用了值域判定（error:0 表示成功）；data===null 不再单独判失败——
    // "多段返回里有一段为空"是正常形态，由 parseBytesReply 跳过即可。
    // 只有**整组都没有可用数据**才由调用方（idaGetBytes / parseBytesReply）判失败。
    for (const item of value) {
      if (item == null) continue;
      if (typeof item !== 'object') continue;
      if (hasErrorValue(item.error)) return String(item.error);
      if (item.success === false) return 'success=false';
    }
    return null;
  }

  if (typeof value === 'string') {
    const head = value.replace(/^\s+/, '');
    const hit = FAILURE_PREFIXES.find(p => head.startsWith(p));
    if (hit) return head.split('\n')[0];
    if (FAILURE_LINE_PATTERN.test(head)) return head.split('\n')[0];
    return null;
  }

  if (typeof value === 'object') {
    if (value.__toolError) return String(value.message || '工具调用失败');
    if (value.success === false) return hasErrorValue(value.error) ? String(value.error) : 'success=false';
    if (hasErrorValue(value.error)) return String(value.error);
    if (o.pythonExec) {
      const stderr = value.stderr == null ? '' : String(value.stderr);
      if (stderr.trim() && !hasText(value.stdout) && !hasText(value.result)) {
        return stderr.trim().split('\n')[0];
      }
    }
  }
  return null;
}

// get_bytes 的真实 schema 在不同 ida-pro-mcp 版本间差异很大：
// 地址键有 addr/address、长度键有 size/count/无 两种；regions 的元素既可能是
// {addr,size} 对象（新版）也可能只是"起始地址"裸字符串（旧版）。
// 按"最贴近实测"到"旧兼容"排序，逐个尝试；参数被拒时换下一个，而不是把整次调用判死。
function buildGetBytesAttempts(addr, size) {
  const raw = String(addr == null ? '' : addr).trim();
  const addrNum = /^[0-9a-fA-Fx]+$/.test(raw) ? '0x' + raw.replace(/^0x/i, '') : raw;
  return [
    { regions: [{ addr: addrNum, size }] },   // 新版：对象形态
    { regions: [{ addr: addrNum }] },         // 新版但 size 由服务端默认
    { regions: [addrNum] },                   // 旧版：裸字符串形态
    { address: addrNum, size },
    { address: addrNum, count: size },
  ];
}

function pyExecArgs(filePath) {
  return { file_path: filePath };
}

// 从一段文本里提出字节。必须能分辨 hexdump 的三种列：
//   地址列（00401000 / 0x00401000 / 00401000:）、字节列（55 8b ec / 0x55 0x8b）、ASCII 列（.@..U...）。
// 早期实现把"任意偶数长度十六进制 token"一律当字节，于是 hexdump 的地址列被前置到数据里
// （`00401000  55 8b ec 83` 被解析成 00 40 10 00 55 8b ec 83），取证取字节时静默错位。
function bytesFromData(data) {
  if (data == null) return null;
  const text = String(data).trim();
  if (!text) return null;

  // 形态 A：标准 hexdump 行（地址 + 若干 2 位字节 + 可选 ASCII 列）。
  // 逐行解析：只取"地址后面、ASCII 列之前"的那些字节。
  const hexdumpLine = /^\s*(?:0x)?[0-9a-fA-F]{4,16}\s*[:|]?\s+((?:[0-9a-fA-F]{2}\s+)*[0-9a-fA-F]{2})\s*(?:\|.*\||\s{2,}.*)?$/;
  const lines = text.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  const dumpBytes = [];
  let dumpLines = 0;
  for (const line of lines) {
    const m = line.match(hexdumpLine);
    if (!m) continue;
    const seg = m[1].trim().split(/\s+/);
    // 所有 token 都必须是 2 位；否则这行不是字节行
    if (!seg.every(t => /^[0-9a-fA-F]{2}$/.test(t))) continue;
    for (const t of seg) dumpBytes.push(parseInt(t, 16));
    dumpLines++;
  }
  if (dumpLines && dumpBytes.length) return Buffer.from(dumpBytes);

  // 形态 B：单行或多行，只有字节（无地址列）："0x55 0x8b" / "55 8b ec" / "558bec"
  const tokens = text.split(/[\s,]+/).filter(Boolean);
  const out = [];
  for (const tok of tokens) {
    // "0x401000:" 这类显式地址标签不是数据
    if (/^0x?[0-9a-fA-F]+:$/i.test(tok)) continue;
    // "0x401000"（无冒号、且值域明显超出单字节）是地址，不是字节
    if (/^0x[0-9a-fA-F]{5,}$/i.test(tok)) continue;
    const t = tok.replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]+$/.test(t)) return null;
    if (t.length === 2) { out.push(parseInt(t, 16)); continue; }
    // 无分隔的连续十六进制串（部分实现直接返回 "558bec"）
    if (t.length > 2 && t.length % 2 === 0) { out.push(...Buffer.from(t, 'hex')); continue; }
    return null;
  }
  return out.length ? Buffer.from(out) : null;
}

function formatHexdump(buf) {
  const lines = [];
  for (let i = 0; i < buf.length; i += 16) {
    const seg = buf.slice(i, i + 16);
    const ascii = [...seg].map(b => (b >= 0x20 && b < 0x7f) ? String.fromCharCode(b) : '.').join('');
    lines.push(('0000' + i.toString(16)).slice(-4) + '  ' + seg.toString('hex').replace(/(..)/g, '$1 ').trim() + '  ' + ascii);
  }
  return lines.join('\n');
}

// get_bytes 的主形态是数组 [{addr, data:'0x55 0x8b'}]（可能多段）。
// 多段必须**按返回顺序**拼接：它们是同一段内存的不同区间，顺序即地址顺序。
function parseBytesReply(reply) {
  if (reply == null) return null;

  if (typeof reply === 'string') {
    const buf = bytesFromData(reply);
    return buf && buf.length ? formatHexdump(buf) : null;
  }

  const items = Array.isArray(reply) ? reply : [reply];
  const chunks = [];
  for (const item of items) {
    if (typeof item === 'string') {
      const b = bytesFromData(item);
      if (b && b.length) chunks.push(b);
      continue;
    }
    if (!item || typeof item !== 'object') continue;
    const b = bytesFromData(item.data);
    if (b && b.length) chunks.push(b);
  }
  if (!chunks.length) return null;
  return formatHexdump(Buffer.concat(chunks));
}

// py_exec_file 的返回是 {result, stdout, stderr}（stdout 不一定是字符串，按需取用）。
// 只认 BYTES 标记：没有标记就说明脚本没走到打印那一步，stderr 才是真实原因。
function parsePyExecReply(reply) {
  if (reply == null) return null;
  const readBytes = (s) => {
    if (typeof s !== 'string') return null;
    const m = s.match(/BYTES\s+([0-9a-fA-F]+)/);
    return m ? Buffer.from(m[1], 'hex') : null;
  };
  if (typeof reply === 'string') return readBytes(reply);
  if (typeof reply !== 'object') return null;

  const fromStdout = readBytes(reply.stdout);
  if (fromStdout && fromStdout.length) return fromStdout;
  const resultText = typeof reply.result === 'string'
    ? reply.result
    : (reply.result == null ? '' : JSON.stringify(reply.result));
  const fromResult = readBytes(resultText);
  if (fromResult && fromResult.length) return fromResult;
  return null;
}

// 把工具返回值归一成 {text,isError}。字符串失败（历史约定）与结构化 __toolError
// 都必须变成 is_error，否则模型会把错误当成"工具成功了但结果是这句话"。
function toToolResult(value) {
  if (value && typeof value === 'object' && value.__toolError) {
    return { text: String(value.message || '工具调用失败'), isError: true };
  }
  // Error 实例必须单独处理：JSON.stringify(new Error('x')) === '{}'，
  // 消息与栈全被丢掉、还被判成"成功"，AI 只收到一个 "{}"。
  // 这是实测抓到的：dispatch 里若有分支 return 一个 Error，整条链路静默失效。
  if (value instanceof Error) {
    const msg = String(value.message || value.name || '工具调用失败');
    const head = value.name && value.name !== 'Error' ? `${value.name}: ${msg}` : msg;
    return { text: head, isError: true };
  }
  if (typeof value === 'string') {
    return { text: value, isError: !!toolFailureReason(value) };
  }
  let text;
  if (value === undefined) text = '';
  else if (typeof value === 'object') {
    try { text = JSON.stringify(value, null, 2); } catch (e) { text = String(value); }
  } else text = String(value);
  // 空文本块对 AI 毫无信息量，且部分协议实现对空 content 不友好。
  // 给一句明确的"无输出"说明，让 AI 知道是工具没产出而不是自己被截断。
  if (!text || !String(text).trim()) {
    return { text: '（工具无输出：返回值为空。请检查是否漏了 return，或改传更具体的参数）', isError: false };
  }
  return { text, isError: !!toolFailureReason(value) };
}

// ida_get_bytes 的可注入 case 体：callMcp 与 writeTemp 由调用方提供，
// 因此纯 Node 就能断言"参数形态的试探顺序"和"终兜底 py_exec_file"。
async function idaGetBytes(deps, input) {
  const { callMcp, writeTemp, topLevelDir } = deps || {};
  const i = input || {};
  const addr = String(i.address == null ? '' : i.address).trim();
  const size = Math.min(parseInt(i.size, 10) || 256, 65536);

  let lastResp = '';
  for (const args of buildGetBytesAttempts(addr, size)) {
    try {
      const r = await callMcp('get_bytes', args);

      // 先把能读出来的字节取走，再看是否算失败。
      // 顺序很关键：多段返回里"某段 data 为 null、其余段有数据"是正常形态
      //（实测 [{data:null},{data:'0x55 0x8b'}]），若先判失败就会整体拒绝、
      // 永远走不到下面的跳过逻辑，把已经拿到的字节也丢掉。
      const parsed = parseBytesReply(r);
      if (parsed) return parsed;

      const failReason = toolFailureReason(r);
      lastResp = failReason || (typeof r === 'string' && r.trim() ? r.trim().slice(0, 200) : '返回结构不含字节数据');
      // 参数被拒（schema 不匹配）时 MCP 可能以普通文本返回，不是我们的失败前缀，
      // 但也不能当字节数据接受——继续换下一个形态。
      if (typeof r === 'string' && /missing|required param|invalid|Expected/i.test(r.slice(0, 300))) continue;
    } catch (e) {
      lastResp = e && e.message ? e.message : String(e);
    }
  }

  // 终兜底：走 IDAPython，返回形态是 {result,stdout,stderr}，与 get_bytes 完全不同。
  let tmp = null;
  try {
    const py = `import ida_bytes
ea=${/^[0-9a-fA-F]+$/.test(addr.replace(/^0x/i, '')) ? '0x' + addr.replace(/^0x/i, '') : JSON.stringify(addr)}
n=${size}
data=ida_bytes.get_bytes(ea,n) or b''
print('BYTES '+data.hex())
`;
    tmp = writeTemp(`ctf_get_bytes_${Date.now()}_${Math.random().toString(36).slice(2, 7)}.py`, py);
    const r = await callMcp('py_exec_file', pyExecArgs(tmp));
    const buf = parsePyExecReply(r);
    if (buf && buf.length) return formatHexdump(buf);
    const reason = toolFailureReason(r, { pythonExec: true });
    if (reason) lastResp = reason;
  } catch (e2) {
    lastResp = e2 && e2.message ? e2.message : String(e2);
  } finally {
    // 兜底脚本是每次调用现生成的，留着只会攒垃圾（复核指出从未删除）。
    if (tmp) { try { fs.unlinkSync(tmp); } catch (e) { /* 清理失败不影响结果 */ } }
  }

  throw new ToolCallError('ida_get_bytes 全部形态失败（最后错误: ' + String(lastResp || '').slice(0, 150)
    + '）。替代方案：用 run_python 直接解析本地 ELF 文件读该地址（文件在 ' + (topLevelDir || '(未知)') + '）');
}

// scan_crypto 的可注入 case 体。结构推理必须读**文件原始字节**：
// 早期实现引用了不存在的 buf/size，导致每个带常量分析的样本都在此处抛
// "buf is not defined"，整条扫描结果被 catch 改写成一行错误文本。
function scanCryptoCase(deps, input) {
  const { fs: fsDep, scanCrypto, inferCipherStructure, elfAnomaly } = deps || {};
  const i = input || {};
  const f = String(i.path == null ? '' : i.path).trim();
  if (!f) return '参数错误：path 为空';
  if (!fsDep.existsSync(f)) return `文件不存在: ${f}`;

  let raw;
  try { raw = fsDep.readFileSync(f); } catch (e) { return `读取文件失败: ${e.message}`; }
  const r = scanCrypto(f);
  if (!r || !r.success) return `扫描失败: ${r && r.error}`;
  const size = r.size || raw.length;

  const lines = [];
  lines.push(`文件: ${f}  (${size} 字节)`);
  lines.push('');
  lines.push('## 主结论');
  for (const s of (r.summary || [])) {
    lines.push(`- 【${s.algo}】置信度 ${s.confidence}`);
    if (s.evidence) lines.push(`  证据: ${s.evidence}`);
    if (s.note) lines.push(`  建议: ${String(s.note).replace(/\n/g, '\n        ')}`);
  }
  if ((r.payloads || []).length) {
    lines.push('');
    lines.push('## 内嵌载荷（可用 extract_payload 提取）');
    for (const p of r.payloads) {
      const e = p.encode || {};
      lines.push(`- ${String(p.type).toUpperCase()} @0x${p.offset.toString(16)}` +
        ` 编码=${e.kind || 'none'}${e.key != null ? ' key=0x' + Number(e.key).toString(16) : ''}` +
        `${e.stride ? ' stride=' + e.stride : ''}${p.length ? ' len=' + p.length : ''}` +
        ` 置信度=${p.confidence || 'high'}`);
    }
  }
  const ca = (r.fingerprints || []).map(x => x.constantAnalysis).filter(Boolean);
  if (ca.length) {
    lines.push('');
    lines.push('## 常量差分分析（确定性推导）');
    for (const c of ca) {
      for (const n of (c.notes || [])) lines.push(`- ${n}`);
      if (c.decryptScript) {
        lines.push(`- 已生成 SM4 变体解密脚本（可用 gen_sm4_solver 取用）`);
        lines.push(`  密文候选: ${(c.decryptScript.ciphertextCandidates || []).map(x => x.offset + '(' + x.length + 'B)').join('、')}`);
      }
    }
    // 结构推理（Phase B）：给 AI 一个"骨架假设 + 置信度"，由 AI 决定路线
    const structs = inferCipherStructure(raw, size, ca[0]);
    if (structs.length) {
      lines.push('');
      lines.push('## 结构推理（假设，按证据强度排序——最终判断由你做）');
      for (const st of structs) {
        lines.push(`- 【${st.skeleton} 骨架】置信度 ${st.confidence}`);
        lines.push(`  证据: ${st.evidence}`);
        lines.push(`  建议: ${st.advice}`);
      }
    }
  }
  if ((r.fingerprints || []).length) {
    lines.push('');
    lines.push('## 原始命中（前 20）');
    lines.push((r.fingerprints || []).slice(0, 20).map(x => `${x.fp || x.algo}@${x.offset}${x.stride ? '(stride' + x.stride + ')' : ''}`).join('  '));
  }
  if ((r.highEntropy || []).length) {
    lines.push('');
    lines.push('## 高熵常量块（疑似 key/密文）');
    lines.push((r.highEntropy || []).map(h => `${h.offset}(${h.len}B) ${h.hex}`).join('\n'));
  }
  // ELF 结构级异常：与"算法指纹"是两条正交的线索。
  // 实测教训（elfstudy）：算法扫描报"未发现指纹"是完全正确的——因为真正的校验逻辑
  // 是**加密后藏在 LOAD 段页尾缝隙**、靠 Rela/COPY/IFUNC 在加载期自解密的。
  // 只有结构异常检测能把"有东西藏在映射区但不属于任何段/节"这件事说出来。
  if (elfAnomaly && typeof elfAnomaly === 'function') {
    try {
      const an = elfAnomaly(raw);
      if (an && an.text) {
        lines.push('');
        lines.push('## ELF 结构级异常（确定性推导，与算法指纹正交）');
        lines.push(`- 架构 ${an.arch} / ${an.elfType} / entry ${an.entry}` +
          `；TEXTREL=${an.flags.TEXTREL}；RELASZ=${an.relacount.relasz} 条` +
          `（.rela.dyn ${an.relacount.relaDyn} + .rela.plt ${an.relacount.relaPlt}）`);
        const hi = (an.findings || []).filter((x) => x.severity === 'high').map((x) => x.kind);
        if (hi.length) lines.push(`- 高危信号：${hi.join('、')}`);
        lines.push('');
        lines.push(an.text);
        lines.push('');
        lines.push('> 这些是**结构事实**而非猜测：按上面的偏移去取数即可。'
          + '若同时"算法扫描未发现指纹"，说明校验逻辑可能被加密/藏在映射区，'
          + '先去提取这些区块，再对提取出的数据重新分析。');
      }
    } catch (e) {
      lines.push('');
      lines.push(`## ELF 结构级异常（分析失败：${e && e.message}）`);
    }
  }
  return lines.join('\n');
}

// 多行 `python -c "..."` 在 cmd.exe 下经常出现 err=null / stdout='' / stderr=''：
// 换行被 cmd 当成命令分隔，脚本实际没跑起来。识别这种形态并改写成临时 .py 文件执行。
// 前导 `cd /d X &&` 原样保留（cwdPrefix），否则相对路径的语义会丢。
//
// ⚠️ 只在「整条命令就是一个 python -c、后面没有任何东西」时才改写。
// 早期版本用"首个引号到末个引号"截取脚本体，于是
//   python -c "..." && echo DONE   → DONE 被静默丢弃
//   python -c "..." > out.txt      → 重定向被静默丢弃（文件没写，却报成功）
//   python -c "..." alpha beta     → 位置参数被丢弃（sys.argv[1:] 为空）
// 这些都会让模型以为"文件已写出/参数已传入"。宁可退回 shell 模式（保持原有行为），
// 也不能给出语义被悄悄改过的"成功"。
function rewriteMultilinePython(command) {
  const cmd = String(command == null ? '' : command);
  const shellMode = { mode: 'shell', script: null, cwdPrefix: '', command: cmd, interpreter: null };

  const cd = cmd.match(/^(\s*cd\s+(?:\/d\s+)?("[^"]+"|'[^']+'|[^&]*?)\s*&&\s*)/i);
  const cwdPrefix = cd ? cd[1] : '';
  const rest = (cd ? cmd.slice(cwdPrefix.length) : cmd).trim();

  const m = rest.match(/^(\S+)\s+-c\s+([\s\S]*)$/);
  if (!m) return shellMode;
  const exe = m[1].replace(/^["']|["']$/g, '');
  if (!/^(?:.*[\\/])?(?:python3?|py)(?:\.exe)?$/i.test(exe)) return shellMode;

  const body = m[2];
  const q = body[0];
  if (q !== '"' && q !== "'") return shellMode;

  // 找与开头配对的那个引号（尊重反斜杠转义），而不是最后一个引号。
  let end = -1;
  for (let i = 1; i < body.length; i++) {
    if (body[i] === '\\') { i++; continue; }
    if (body[i] === q) { end = i; break; }
  }
  if (end < 0) return shellMode;

  const script = body.slice(1, end);
  // 引号之后的东西（&&、|、>、位置参数）**原样保留**：改写成临时文件后接回同样的尾部，
  // 语义才等价。早期实现直接丢弃尾部，导致 `&& echo DONE` 消失、
  // `> out.txt` 报成功但文件不存在、`alpha beta` 的 sys.argv 变空。
  const tail = body.slice(end + 1);
  if (!script.includes('\n')) return shellMode;

  return { mode: 'file', script, cwdPrefix, command: cmd, interpreter: exe, tail };
}

// bash 的可注入 case 体：exec/tempDir/cwd 注入后可在纯 Node 下真实跑命令。
// 空 stdout 必须仍带 exit 码与 stderr——"无输出"不等于"命令成功"。
//
// ⚠ Windows 常见坑（实测 Obfuscating Macros II 一轮里 run_command 失败 7 次）：
// 模型习惯写 `wsl --status 2>&1 | head -5` 这类 POSIX 管道，但 exec 走 cmd.exe，
// `head`/`tail`/`grep`/`wc` 都不存在 → 整条命令失败，AI 误判环境缺失而绕圈。
// 这里在 Windows 上把常见 POSIX 片段换成等价的纯 Node 处理：截断/过滤自己做，
// 命令只保留真正的执行部分。
const POSIX_TOOLS = /\b(head|tail|wc|grep|egrep|fgrep|cut|sort|uniq|tr|sed|awk)\b/;

function adaptPosixPipeline(cmd) {
  if (process.platform !== 'win32') return { cmd, note: '' };
  const s = String(cmd);
  if (!POSIX_TOOLS.test(s)) return { cmd: s, note: '' };

  // 只处理"单管道 + 单个简单 POSIX 工具"的情况；复杂管道原样放行（避免改错语义）
  // 形如: base | head -N  /  base 2>&1 | tail -N  /  base | grep -i X  /  base | wc -l
  // 注意 cmd.exe 下 `2>&1` 位置在管道前，且可能带空格，正则要宽松。
  const m = s.match(/^([\s\S]+?)\s*(?:2\s*>&\s*1)?\s*\|\s*(head|tail|wc|grep|egrep|fgrep)\b([^|]*)$/i);
  if (!m) return { cmd: s, note: '' };

  const base = m[1].trim();
  const tool = m[2].toLowerCase();
  const args = (m[3] || '').trim();

  if (tool === 'head' || tool === 'tail') {
    const n = Number((args.match(/-n?\s*(\d+)/) || [])[1]) || Number((args.match(/^-(\d+)/) || [])[1]) || 10;
    return {
      cmd: base,
      note: `[已适配] Windows 无 ${tool}，改为执行原命令后在结果里${tool === 'head' ? '截取前' : '截取后'} ${n} 行`,
      post: { kind: tool, n },
    };
  }
  if (tool === 'grep' || tool === 'egrep' || tool === 'fgrep') {
    const pat = (args.match(/^-[a-zA-Z]*\s+(.+)$/) || args.match(/^(.+)$/) || [])[1] || '';
    return {
      cmd: base,
      note: `[已适配] Windows 无 ${tool}，改为执行原命令后用 JS 过滤含 ${JSON.stringify(pat)} 的行`,
      post: { kind: 'grep', pattern: pat.replace(/^['"]|['"]$/g, '') },
    };
  }
  if (tool === 'wc') {
    return {
      cmd: base,
      note: '[已适配] Windows 无 wc，改为执行原命令后用 JS 统计',
      post: { kind: 'wc', lines: /-\w*l/.test(args) },
    };
  }
  return { cmd: s, note: '' };
}

function applyPostFilter(text, post) {
  if (!post) return text;
  // 先剥掉尾部换行再分行：exec 的 stdout 通常以 \n 结尾，
  // 直接 split 会多出一个空元素，导致 `tail -1` 拿到空串。
  const raw = String(text).replace(/(\r?\n)+$/, '');
  const lines = raw.split(/\r?\n/);
  if (post.kind === 'head') return lines.slice(0, post.n).join('\n');
  if (post.kind === 'tail') return lines.slice(-post.n).join('\n');
  if (post.kind === 'grep') {
    if (!post.pattern) return text;
    let re;
    try { re = new RegExp(post.pattern, 'i'); } catch (e) { re = null; }
    const hit = re ? lines.filter(l => re.test(l)) : lines.filter(l => l.includes(post.pattern));
    return hit.length ? hit.join('\n') : '（过滤后无匹配行）';
  }
  if (post.kind === 'wc') {
    return post.lines ? String(lines.filter(l => l.length).length) : String(text.length);
  }
  return text;
}

// ── 探测式多命令（cmd 的 `&` 串联）──────────────────────────────
// 实测（驱动逆向）：AI 写
//   where idat64.exe idat.exe 2>nul & dir /b "C:\Program Files\IDA*" 2>nul
// 期望是"哪个能找到就报哪个"（探测式用法）。但 cmd 里 `&` 串联时，
// **整体退出码取最后一条**；只要有一条（这里是 where）失败、且没有输出，
// exec 就带着非零码回来 → 被判定为"命令执行失败"，
// 即使后面的 dir 其实成功了。AI 于是误判"本机没有 IDA"，转去手工静态分析。
//
// 处理：把 `A 2>nul & B 2>nul & C` 拆成逐条独立执行，
// 任一条有输出即视为整体成功（并标注哪几条失败）。只在 Windows 生效，
// 且要求**每条都带 2>nul**（这是"我不关心这条失败"的明确信号），
// 避免把真正的 `&&` 逻辑链（有依赖关系）也拆开。
function splitProbeChain(cmd) {
  if (process.platform !== 'win32') return null;
  const s = String(cmd);
  // 只处理 & 分隔（不是 &&），且段数 2~6，每段都含 2>nul / 2>&1
  if (/\&\&/.test(s)) return null;
  const parts = s.split(/\s+\&\s+/).map(x => x.trim()).filter(Boolean);
  if (parts.length < 2 || parts.length > 6) return null;
  if (!parts.every(p => /2\s*>\s*nul|2\s*>&\s*1/i.test(p))) return null;
  return parts;
}

// ── Windows 控制台输出解码（GBK → UTF-8）────────────────────────────
// 中文 Windows 下 tasklist / netstat / findstr 等按系统代码页（GBK/936）往管道写字节，
// 而 exec 默认按 utf8 解码 → 中文全成乱码（"信息: 没有运行的任务匹配指定标准" → 一堆替换符），
// 模型会把乱码当结论、抄错 PID。处理：拿 Buffer，先按**严格** UTF-8 试解（成功就是 UTF-8
// 输出，如 python/node 打的），失败再回退 GBK。只影响解码，不改任何命令语义。
const _gbkDecoder = (() => { try { return new TextDecoder('gbk'); } catch (e) { return null; } })();
function decodeWinOutput(buf) {
  if (buf == null) return '';
  if (typeof buf === 'string') return buf;
  let b;
  try { b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf); } catch (e) { return String(buf); }
  if (!b.length) return '';
  try { return new TextDecoder('utf-8', { fatal: true }).decode(b); } catch (e) { /* 不是合法 UTF-8 → 试 GBK */ }
  if (_gbkDecoder) { try { return _gbkDecoder.decode(b); } catch (e) { /* 回退 utf8 */ } }
  return b.toString('utf8');
}

// ── GUI 启动别放在 exec 的管道里（`start "" gui.exe` 的 300s 假挂起）──────────
// 实测：run_command 里 `start "" charmap.exe & echo hi` 会一直挂到超时（默认 300s），
// 而且 Node 的 exec 超时**不报错**（回 err=null），看着像"命令成功了只是没输出"。
// 原因：`start` 起的新进程继承了 exec 的 stdout/stderr 管道句柄；它不退出，管道就不
// 关闭 → exec 的 close 永不触发。
// ⚠️ 先试过的办法（**实测无效**，留作记录）：给 start 那一段补 `>nul 2>&1` ——
// cmd 交给 start 子进程的是它自己启动时的原始 std 句柄，不是重定向后的：
//   start "" /b python -c "time.sleep(9)" >nul 2>&1 & echo hi  → 仍然挂满 6s（err=null）
// 现在：把 `start` 段从命令行摘出来，用 detached + stdio:'ignore' 单独起、不等它；
// 其余段照旧交给 exec（输出正常回显）。带 /wait 的 start 留在原位（它就是要等结束）。
function splitTopLevelCmd(cmd) {
  const s = String(cmd == null ? '' : cmd);
  const parts = [];
  let cur = '';
  let inQ = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '"') { inQ = !inQ; cur += ch; continue; }
    if (!inQ && (ch === '&' || ch === '|')) {
      let sep = ch;
      if (s[i + 1] === ch) { sep += ch; i++; }
      parts.push({ text: cur, sep });
      cur = '';
      continue;
    }
    cur += ch;
  }
  parts.push({ text: cur, sep: '' });
  return parts;
}

function isBackgroundStart(seg) {
  return /^start(\s|$)/i.test(seg) && !/\/wait\b/i.test(seg);
}

// 摘出 `start` 段：launches=[要后台起的段]，rest=剩下要照常 exec 的命令行。
function detachGuiStarts(cmd) {
  const s = String(cmd == null ? '' : cmd);
  if (process.platform !== 'win32') return { launches: [], rest: s };
  if (!/\bstart\s+/i.test(s)) return { launches: [], rest: s };
  const parts = splitTopLevelCmd(s);
  const launches = [];
  const kept = [];
  for (const p of parts) {
    const t = p.text.trim();
    if (t && isBackgroundStart(t)) { launches.push(t); continue; }
    if (t) kept.push(p);
  }
  if (!launches.length) return { launches: [], rest: s };
  let rest = '';
  for (let i = 0; i < kept.length; i++) {
    rest += kept[i].text.trim();
    if (i < kept.length - 1) rest += ' ' + (kept[i].sep || '&') + ' ';
  }
  return { launches, rest };
}

// detached + stdio:'ignore' + unref：新进程不占本进程的任何句柄，exec 立刻能收工。
// shell:true 时 Windows 上 Node 自己用 `cmd.exe /d /s /c "…"` 包一层（引号转义不用我们操心）。
function launchDetachedSegment(spawnFn, segment, cwd) {
  try {
    const child = spawnFn(String(segment), [], {
      shell: true, detached: true, stdio: 'ignore', windowsHide: false, cwd: cwd || undefined,
    });
    if (child && typeof child.on === 'function') child.on('error', () => { /* 起没起来由后续 tasklist 复核暴露 */ });
    if (child && typeof child.unref === 'function') child.unref();
    return { ok: true };
  } catch (e) {
    return { ok: false, error: (e && e.message) ? e.message : String(e) };
  }
}

function runBash(deps, command) {
  const { exec, tempDir, cwd } = deps || {};
  const cmd = String(command == null ? '' : command);
  const rw = rewriteMultilinePython(cmd);
  // 超时可注入：Unicorn 模拟 / 大规模枚举常需 5-10 分钟，
  // 固定 120s 会把正在收敛的正确解法误杀（同一轮里 AI 因此换路重试、烧光预算）。
  const timeoutMs = Math.min(Math.max(Number(deps && deps.timeoutMs) || Number(process.env.CTF_BASH_TIMEOUT_MS) || 300000, 1000), 1800000);
  // encoding:'buffer' —— 拿原始字节自己解（见 decodeWinOutput：中文 Windows 下
  // tasklist 等工具是 GBK 输出，按 utf8 解会全成乱码）
  const opts = { timeout: timeoutMs, maxBuffer: 32 * 1024 * 1024, windowsHide: true, encoding: 'buffer' };
  if (cwd) opts.cwd = cwd;

  let tmpFile = null;
  let finalCmd = cmd;
  let post = null;
  let adaptNote = '';
  let detachedCount = 0;

  // 探测式多命令：先尝试拆分（多行 Python 已改写为脚本文件，走 file 模式，不在这里处理）
  let probeParts = null;
  if (rw.mode !== 'file') {
    probeParts = splitProbeChain(cmd);
    if (probeParts) {
      return runProbeChain(exec, probeParts, opts, timeoutMs);
    }
  }

  if (rw.mode === 'file') {
    tmpFile = path.join(tempDir || os.tmpdir(), `ctf_bash_${Date.now()}_${Math.random().toString(36).slice(2, 7)}.py`);
    try {
      fs.writeFileSync(tmpFile, rw.script, 'utf8');
    } catch (e) {
      return Promise.resolve(`命令执行失败: 无法写入临时脚本 ${tmpFile}（${e.message}）`);
    }
    finalCmd = rw.cwdPrefix + '"' + (rw.interpreter || 'python') + '" "' + tmpFile + '"' + (rw.tail || '');
  } else {
    const ad = adaptPosixPipeline(cmd);
    finalCmd = ad.cmd;
    post = ad.post || null;
    adaptNote = ad.note || '';
    // GUI/后台启动（`start "" xxx.exe`）：从命令行里摘出来 detached 起，
    // 否则 GUI 子进程占住 exec 的管道 → 整条命令挂到超时才返回（而且 err=null，看着像成功）。
    const gd = detachGuiStarts(finalCmd);
    if (gd.launches.length) {
      const spawnFn = (deps && deps.spawn) || require('child_process').spawn;
      const fails = [];
      for (const seg of gd.launches) {
        const lr = launchDetachedSegment(spawnFn, seg, cwd);
        if (!lr.ok) fails.push(lr.error);
      }
      finalCmd = gd.rest;
      detachedCount = gd.launches.length;
      const note = `[已适配] 检测到 ${gd.launches.length} 处 \`start\`（后台/GUI 启动）：已改成独立进程在后台起、不等它结束。`
        + '旧行为是 GUI 子进程占住 exec 的管道 → 整条命令挂到超时（300s）才返回，还看着像成功。'
        + '该段自己的输出不会回收；要确认它真起来了，接着用 tasklist / netstat 复核（别把"返回了"当成"起来了"）。'
        + (fails.length ? `\n⚠️ 其中 ${fails.length} 处启动调用本身报错：${fails.join('; ')}` : '');
      adaptNote = adaptNote ? adaptNote + '\n' + note : note;
    }
  }

  // 整条命令只有后台启动段：没有要 exec 的东西，直接回执（别拿空串去 exec）
  if (detachedCount && !finalCmd.trim()) {
    return Promise.resolve(adaptNote + '\n（这条命令只有后台启动段，没有其余要执行的部分，已立刻返回。）');
  }

  return new Promise((resolve) => {
    exec(finalCmd, opts, (error, stdoutBuf, stderrBuf) => {
      if (tmpFile) { try { fs.unlinkSync(tmpFile); } catch (e) { /* 清理失败不影响结果 */ } }
      const stdout = decodeWinOutput(stdoutBuf);
      const stderr = decodeWinOutput(stderrBuf);
      const pre = adaptNote ? adaptNote + '\n' : '';
      if (error) {
        const timedOut = error.killed || /timed out|ETIMEDOUT/i.test(error.message || '');
        if (timedOut) {
          resolve(pre + `命令执行超时（${Math.round(timeoutMs / 1000)}s 上限，已终止）。请改用更省时的命令或拆分执行。\n${truncateOutput(stderr)}`);
          return;
        }
        // 非零退出：**stdout 也要回显**（旧实现只回 stderr，而 cmd 的很多失败命令
        // —— findstr 无匹配、dir 部分成功、python 断言前的 print —— 结论都写在
        // stdout 里，模型看不到就会以为"什么都没跑"，再重试一遍同一命令）。
        const code = (typeof error.code === 'number') ? error.code : null;
        const out = String(stdout || '').trim();
        const errTxt = String(stderr || '').trim();
        const L = [`命令执行失败（exit=${code === null ? '?' : code}）: ${error.message}`];
        if (out) L.push('--- stdout（失败时同样回显：先看它是否已经算出了结果）---\n' + truncateOutput(out));
        if (errTxt) L.push('--- stderr ---\n' + truncateOutput(errTxt));
        if (!out && !errTxt) L.push('（stdout/stderr 都为空：多半是命令/路径不存在，或输出被重定向进了文件）');
        resolve(pre + L.join('\n'));
        return;
      }
      if (stdout && stdout.trim()) {
        resolve(pre + truncateOutput(applyPostFilter(stdout, post)));
        return;
      }
      resolve(pre + `命令执行结束（exit=0，无输出；stderr=${stderr && stderr.trim() ? truncateOutput(stderr) : '(空)'}；mode=${rw.mode}）`);
    });
  });
}

// 逐条执行探测链：任一条有输出即成功。
function runProbeChain(exec, parts, opts, timeoutMs) {
  const runOne = (c) => new Promise((res) => {
    exec(c, opts, (err, stdout, stderr) => {
      res({ cmd: c, err, out: decodeWinOutput(stdout), errOut: decodeWinOutput(stderr) });
    });
  });
  return (async () => {
    const results = [];
    for (const c of parts) results.push(await runOne(c));
    const hit = results.filter(r => r.out.trim());
    const head = `[已适配] ${parts.length} 条探测命令已逐条执行（任一条有输出即视为成功；` +
      `原写法用 cmd 的 & 串联，会因某条失败而整体被判失败）`;
    if (hit.length) {
      const body = hit.map(r => r.out.trimEnd()).join('\n');
      const failedN = results.filter(r => r.err && !r.out.trim()).length;
      return head + (failedN ? `（另有 ${failedN} 条无结果）` : '') + '\n' + truncateOutput(body);
    }
    // 全都没有输出：如实说"都没找到"，而不是笼统的"命令执行失败"
    const detail = results.map(r => `- \`${r.cmd}\` → ` +
      (r.err ? '无结果/失败' : '无输出')).join('\n');
    return head + '\n没有一条命令产生输出（这本身是有效结论：所查的东西都不存在）\n' + detail;
  })();
}

module.exports = {
  ToolCallError,
  MAX_OUTPUT_CHARS,
  truncateOutput,
  toolFailureReason,
  hasErrorValue,
  bytesFromData,
  buildGetBytesAttempts,
  pyExecArgs,
  parseBytesReply,
  parsePyExecReply,
  toToolResult,
  rewriteMultilinePython,
  idaGetBytes,
  scanCryptoCase,
  runBash,
  splitProbeChain,
  decodeWinOutput,
  splitTopLevelCmd,
  detachGuiStarts,
  launchDetachedSegment,
};

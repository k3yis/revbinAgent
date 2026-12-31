'use strict';
// Pure helpers extracted from the original renderer (app/src/js/app.js) for headless use.
// Sources: flag helpers, [VERIFY] contract parser, buildSolvePython, extractFlags.

const DECOY_FLAG_RE = /(fake|decoy|dummy|placeholder|not[\s_-]*(the[\s_-]*)?real|try[\s_-]*again|wrong[\s_-]*flag|假\s*flag|这不是|诱饵)/i;

function isDecoyFlag(s) {
  return DECOY_FLAG_RE.test(String(s || ''));
}

// 常见哈希的"退化输入"摘要：空串/全零/单字符等，说明输入根本没取到，不是解出 flag。
// 实测（findKey）：工具算出 `d41d8cd98f00b204e9800998ecf8427e` 并当成 flag 提交，
// 而那是**空字符串的 MD5**——真实含义是"待哈希的输入为空"。
const DEGENERATE_DIGESTS = new Set([
  'd41d8cd98f00b204e9800998ecf8427e',   // md5("")
  'da39a3ee5e6b4b0d3255bfef95601890afd80709', // sha1("")
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', // sha256("")
  '00000000000000000000000000000000',
  '0cc175b9c0f1b6a831c399e269772661',   // md5("a")
  '900150983cd24fb0d6963f7d28e17f72',   // md5("abc") —— 常被用作占位
]);


function isDegenerateDigest(s) {
  const t = String(s || '').toLowerCase();
  // 同时接受 flag{...} 包裹的形态
  const inner = (t.match(/\{([^}]+)\}/) || [, t])[1];
  return DEGENERATE_DIGESTS.has(inner.trim());
}

// ===== 本地枚举纪律（纯函数；与 electron/verify-discipline.js 语义一致） =====
// 只要存在假设就必须执行：与 vr 是否为 null 无关（无 [VERIFY] 时 vr=null）。
function shouldRunHypotheses(vr, hypothesisCount) {
  return Number(hypothesisCount) > 0;
}

const CIPHERTEXT_ALGOS_RE = /^(aes|des|3des|blowfish|sm4|rc4|tea|xtea|xxtea|chacha|salsa|camellia|twofish|present|aria|base64|hex)/i;

// 仅三种 invalid：(a) 算法需密文但密文为空；(b) 输入非空输出为空；(c) 退化摘要输出。
// 无 key 的合法变换（algo=custom/node_js 且带 code）必须放行。
function validateCandidateAttempt(a) {
  const att = a || {};
  const algo = String(att.algo || '').trim();
  const ct = String(att.ciphertext == null ? '' : att.ciphertext).trim();
  const out = String(att.output == null ? '' : att.output).trim();
  if (CIPHERTEXT_ALGOS_RE.test(algo) && !ct) {
    return { ok: false, reason: `algo=${algo} 需要密文，但 ciphertext 为空` };
  }
  if (ct && !out) return { ok: false, reason: '输入非空但输出为空（解密/变换未真正执行）' };
  if (out && isDegenerateDigest(out)) return { ok: false, reason: `输出是退化摘要 ${out}（说明输入没取到）` };
  return { ok: true, reason: '' };
}

function looksLikeFlag(v) {
  const s = String(v == null ? '' : v).trim();
  if (!s || s.length < 5 || s.length > 300) return false;
  if (isDecoyFlag(s)) return false;                       // 诱饵串不进 flag 库
  if (isDegenerateDigest(s)) return false;                // 退化哈希（空输入）不是 flag
  // LaTeX 下标 / 单字母变量形态（S_{i-1}、x_{k}、a_{n+1}、S{1}）：模型从公式里抄出来的，不是 flag。
  // 实测 S_{i-1} 会被下面那条通用正则收进 flags，把真答案挤掉（flags 里混进数学符号）。
  if (/^[A-Za-z]_\s*\{[^}]{1,16}\}$/.test(s)) return false;
  if (/^[A-Za-z]\{[^{}]{1,16}\}$/.test(s)) return false;
  // 标准 flag 形态：prefix{...}
  if (/^[A-Za-z][A-Za-z0-9_]*\{[^}]{1,250}\}$/.test(s)) return true;
  // 带明确 flag 前缀（flag/ctf/NCTF/SCTF...）
  if (/^(flag|ctf|nctf|nssctf|sctf|dasctf|hgame|iscc|sictf|moectf|hnctf|bjdctf|gwht|picoctf|cyberpeace)/i.test(s) && /\{/.test(s)) return true;
  return false;
}

function parseVerifyContracts(text) {
  const src = String(text || '');
  const out = [];
  const starts = [];
  const reStart = /\[VERIFY\]/gi;
  let m;
  while ((m = reStart.exec(src)) !== null) starts.push(m.index);
  for (let i = 0; i < starts.length; i++) {
    const from = starts[i] + '[VERIFY]'.length;
    const nextStart = (i + 1 < starts.length) ? starts[i + 1] : src.length;
    // 在该段内找第一个 '{'，然后用大括号配对定位 JSON 结束
    const seg = src.slice(from, nextStart);
    const braceStart = seg.indexOf('{');
    if (braceStart < 0) continue;
    let depth = 0, end = -1, inStr = false, esc = false;
    for (let k = braceStart; k < seg.length; k++) {
      const ch = seg[k];
      if (inStr) {
        if (esc) { esc = false; }
        else if (ch === '\\') { esc = true; }
        else if (ch === '"') { inStr = false; }
        continue;
      }
      if (ch === '"') { inStr = true; continue; }
      if (ch === '{') depth++;
      else if (ch === '}') { depth--; if (depth === 0) { end = k + 1; break; } }
    }
    let jsonStr = end > 0 ? seg.slice(braceStart, end) : null;
    if (!jsonStr) {
      // 兜底：大括号没配对（被截断）→ 尝试去掉尾部闭标签后强行解析
      jsonStr = seg.slice(braceStart).replace(/\[\/VERIFY\][\s\S]*$/, '').trim();
    }
    try { out.push(JSON.parse(jsonStr)); } catch (e) { /* 坏 JSON 跳过 */ }
  }
  return out;
}

// 从 AI 文本提取 [HYPOTHESES][...][...] 候选组合（同样匹配到闭合标签）
function parseHypotheses(text) {
  const out = [];
  const re = /\[HYPOTHESES\]\s*([\s\S]*?)\s*\[\/HYPOTHESES\]/gi;
  let m;
  while ((m = re.exec(String(text || ''))) !== null) {
    for (const cand of jsonCandidates(m[1])) {
      try {
        const arr = JSON.parse(cand);
        if (Array.isArray(arr)) { out.push(...arr); break; }
        if (arr && typeof arr === 'object') { out.push(arr); break; }
      } catch (e) { /* 试下一个候选 */ }
    }
  }
  return out;
}

// 从"夹了围栏/说明文字"的块里提取出可 JSON.parse 的片段。
//
// 实测（NaughtyBoy）：AI 输出的是
//     [HYPOTHESES]
//     json
//     [
//       {...}
//     ]
//     [/HYPOTHESES]
// 中间那行 `json` 是 markdown 语言标记（AI 习惯性加的），旧实现直接
// JSON.parse 整段 → 失败 → 记成"AI 未给 [HYPOTHESES]" → 本地枚举被判"
// 无可枚举候选"，把 AI 已经给出的 2 条假设整批丢掉。
//
// 顺序：原文 → 去掉 ```围栏``` → 从第一个 [ / { 截到最后一个 ] / } 。
function jsonCandidates(raw) {
  const s = String(raw == null ? '' : raw).trim();
  if (!s) return [];
  const out = [s];
  // 去掉 markdown 代码围栏（```json ... ``` 或只留语言标记行）
  const noFence = s.replace(/^```[a-zA-Z]*\s*/gm, '').replace(/```\s*$/gm, '').trim();
  if (noFence && noFence !== s) out.push(noFence);
  // 去掉开头的裸语言标记行（json / JSON / javascript ...）
  const noLang = noFence.replace(/^(?:json|JSON|javascript|js)\s*\r?\n/, '').trim();
  if (noLang && noLang !== noFence) out.push(noLang);
  // 按括号配对截取：从第一个 [ 或 { 到最后一个 ] 或 }
  for (const base of [noLang, noFence, s]) {
    const iArr = base.indexOf('[');
    const iObj = base.indexOf('{');
    const starts = [iArr, iObj].filter(i => i >= 0);
    if (!starts.length) continue;
    const start = Math.min(...starts);
    const end = Math.max(base.lastIndexOf(']'), base.lastIndexOf('}'));
    if (end > start) out.push(base.slice(start, end + 1));
  }
  return out;
}

// 生成"从契约到打印命中结果"的 Python 求解脚本
// 渲染层是浏览器上下文，没有 Node 的 Buffer —— 用 TextEncoder + btoa 做 UTF-8 base64
function utf8ToBase64(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

// [VERIFY] 契约里 algo 的**唯一权威清单**。
// 教训：此前 5 处提示词各写一份、内容漂移，其中有的漏了 chacha20 → 求解器也没实现，
// 导致"契约承诺支持但本地复现报 unknown algo"。此处集中一份，且必须与 buildSolvePython
// 里的分支保持同步（新增算法：改这里 + 加求解器分支，两处一起改）。
const VERIFY_ALGOS = 'rc4|tea|xtea|xxtea|xor|aes_ecb|aes_cbc|des_ecb|des_cbc|des3_ecb|sm4_ecb|sm4_cbc|sm3|chacha20|salsa20|base64|base64_custom|node_js|custom';
// 完整契约示例（含 iv/code 等可选字段说明），供各提示词统一插值。
const VERIFY_CONTRACT = `[VERIFY]{"algo":"${VERIFY_ALGOS}","key":"密钥","key_encoding":"ascii|hex","ciphertext":"密文","encoding":"hex|base64|ascii","expected":"flag或前缀","iv":"(aes_cbc/des_cbc/chacha20 需要；chacha20 的 iv 可为 12B nonce 或 16B=nonce12+counter4)","iv_encoding":"ascii|hex|base64","counter":"(chacha20 可选，counter 初值；不给则自动枚举)","code":"(custom/node_js 需要)完整函数"}[/VERIFY]`;

function buildSolvePython(attempts) {
  // 契约走 base64 内嵌：AI 的 custom code 可能含 ''' / 反斜杠等，任何引号方案都会碎
  const payload = utf8ToBase64(JSON.stringify(attempts));
  return `#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Auto-generated by ctf-tool: verify / hypotheses enumeration
import base64, json, re, struct, sys

ATTEMPTS = json.loads(base64.b64decode("${payload}").decode("utf-8"))
_hit_seen = set()   # 全局 [HIT] 去重（多 key 候选中同一 flag 只报一次）

M = 0xFFFFFFFF

def to_bytes(s, enc):
    if s is None:
        return b""
    s = str(s).strip()
    if enc == "hex":
        return bytes.fromhex(re.sub(r"\\s+", "", s))
    if enc == "base64":
        return base64.b64decode(s + "=" * (-len(s) % 4))
    return s.encode("latin-1", "replace")

def iv_bytes(a):
    # IV 解析：AI 给的 iv 可能是 ASCII 明文（"ExampleVector123"）、hex、或 base64
    # （"RXhhbXBsZVZlY3RvcjEyMw=="）。逐个候选尝试，返回"解码后长度为合法块长(8/16/24/32)"
    # 的那个；显式 iv_encoding 时优先按它解。
    iv = a.get("iv", "")
    if not iv:
        return None
    if a.get("iv_encoding"):
        return to_bytes(iv, a["iv_encoding"])
    s = str(iv).strip()
    cands = []
    # 1) ASCII 原文
    try:
        cands.append(s.encode("latin-1", "replace"))
    except Exception:
        pass
    # 2) hex
    if re.fullmatch(r"[0-9a-fA-F]+", s) and len(s) % 2 == 0:
        try:
            cands.append(bytes.fromhex(s))
        except Exception:
            pass
    # 3) base64（含 +/= 或虽为字母数字但长度是4的倍数）
    b64chars = re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", s)
    if b64chars and len(s) % 4 == 0:
        try:
            cands.append(base64.b64decode(s + "=" * (-len(s) % 4)))
        except Exception:
            pass
    # 优先返回长度合法的候选（AES/des 块长 8/16/24）——IV 通常 16
    for c in cands:
        if len(c) == 16:
            return c
    for c in cands:
        if len(c) in (8, 24, 32):
            return c
    # 都不合法：返回 ASCII 原文（让上层报出真实错误）
    return cands[0] if cands else None

def dec_xor(d, k):
    # k 既可能是字节串（循环异或），也可能是"单字节密钥"的整数（pyc 题里 xor_key=199 极常见，
    # 且 AI 常把 199 写成字符串）。
    try:
        if isinstance(k, (bytes, bytearray)):
            kb = bytes(k)
        else:
            s = str(k).strip()
            if re.fullmatch(r"\\d+", s):          # 十进制整数 → 单字节
                kb = bytes([int(s) & 0xff])
            elif re.fullmatch(r"0x[0-9a-fA-F]+", s):
                kb = bytes([int(s, 16) & 0xff])
            else:
                kb = s.encode("latin-1", "replace")
    except Exception:
        kb = b""
    if not kb:
        return d
    return bytes(b ^ kb[i % len(kb)] for i, b in enumerate(d))

def dec_rc4(d, k):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + k[i % len(k)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0; out = bytearray()
    for b in d:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) % 256])
    return bytes(out)

def dec_tea(d, k, be=False):
    f = ">" if be else "<"
    v = list(struct.unpack(f + "2I", d[:8]))
    kk = list(struct.unpack(f + "4I", k[:16]))
    delta = 0x9E3779B9; s = (delta * 32) & M
    for _ in range(32):
        v[1] = (v[1] - ((((v[0] << 4) + kk[2]) ^ (v[0] + s) ^ ((v[0] >> 5) + kk[3])))) & M
        v[0] = (v[0] - ((((v[1] << 4) + kk[0]) ^ (v[1] + s) ^ ((v[1] >> 5) + kk[1])))) & M
        s = (s - delta) & M
    return struct.pack(f + "2I", *v)

def dec_xtea(d, k, be=False, rounds=32):
    f = ">" if be else "<"
    v = list(struct.unpack(f + "2I", d[:8]))
    kk = list(struct.unpack(f + "4I", k[:16]))
    delta = 0x9E3779B9; s = (delta * rounds) & M
    for _ in range(rounds):
        v[1] = (v[1] - (((((v[0] << 4) ^ (v[0] >> 5)) + v[0]) ^ (s + kk[(s >> 11) & 3])))) & M
        s = (s - delta) & M
        v[0] = (v[0] - (((((v[1] << 4) ^ (v[1] >> 5)) + v[1]) ^ (s + kk[s & 3])))) & M
    return struct.pack(f + "2I", *v)

def _mx(z, y, s, e, k, p):
    return (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((s ^ y) + (k[(p & 3) ^ e] ^ z))

def dec_xxtea(d, k, be=False):
    f = ">" if be else "<"
    n = len(d) // 4
    if n < 2:
        return d
    v = list(struct.unpack(f + "%dI" % n, d[: n * 4]))
    kk = list(struct.unpack(f + "4I", k[:16]))
    delta = 0x9E3779B9; s = ((6 + 52 // n) * delta) & M
    while s != 0:
        e = (s >> 2) & 3
        for p in range(n - 1, 0, -1):
            y = v[(p + 1) % n]; z = v[p - 1]
            v[p] = (v[p] - _mx(z, y, s, e, kk, p)) & M
        y = v[1]; z = v[n - 1]
        v[0] = (v[0] - _mx(z, y, s, e, kk, 0)) & M
        s = (s - delta) & M
    return struct.pack(f + "%dI" % n, *v)

def dec_aes(d, k, mode, iv=None):
    from Crypto.Cipher import AES
    c = AES.new(k, AES.MODE_ECB) if mode == "ecb" else AES.new(k, AES.MODE_CBC, iv)
    return c.decrypt(d)

def dec_des(d, k, mode, iv=None):
    from Crypto.Cipher import DES
    c = DES.new(k, DES.MODE_ECB) if mode == "ecb" else DES.new(k, DES.MODE_CBC, iv)
    return c.decrypt(d)

def dec_des3(d, k):
    from Crypto.Cipher import DES3
    return DES3.new(k, DES3.MODE_ECB).decrypt(d)

def dec_sm4(d, k):
    from gmssl.sm4 import CryptSM4, SM4_DECRYPT
    c = CryptSM4(); c.set_key(k, SM4_DECRYPT)
    return c.crypt_ecb(d)

def _sm4_cbc_raw(d, k, mode, iv):
    """CBC 单次解密（供 dec_cbc_multi 复用，签名与 dec_aes/dec_des 一致）。
    注意 gmssl 各版本 crypt_cbc 签名不同：本机新版只接受 (iv, input_data)，无 pkcs7_unpadding 参数
    → 不能传该 kwarg（传了会 TypeError 导致全部候选失败）。"""
    from gmssl.sm4 import CryptSM4, SM4_DECRYPT
    c = CryptSM4(); c.set_key(k, SM4_DECRYPT)
    try:
        return bytes(c.crypt_cbc(bytes(iv), bytes(d)))
    except TypeError:
        # 老版本带 pkcs7_unpadding 形参时，显式关闭自动去填充（避免非 PKCS7 密文被误剥）
        return bytes(c.crypt_cbc(bytes(iv), bytes(d), pkcs7_unpadding=False))

def dec_sm4_cbc(d, k, ivb):
    """SM4-CBC：复用通用多候选逻辑（全零IV/密文首块/前置IV + 回退 ECB），按 _pt_score 择优。
    旧实现有两个真 bug：(1) 判据 "isprintable 占比>=0.9" 对 printable() 返回的 hex 恒真
    → 永远只试第一个 IV，兜底候选是死代码；(2) 全候选失败时返回原密文 → run_one 里
    _pt_score 对含 flag 形态的密文给 4 分 → 报出"输入当 flag"的假 [HIT]。"""
    return dec_cbc_multi(d, k, ivb, _sm4_cbc_raw, 16, ecbfn=lambda dd, kk, m: dec_sm4(dd, kk))

def dec_sm3(d, k=None):
    """SM3 是哈希（不可逆），不能"解密"。此处返回 None 表示"该 algo 不产出明文"——
    run_one 见到 None 会走 ERR 分支，绝不把它塞进 [HIT]（旧实现返回摘要/原数据，
    会把 64 位 hex 摘要或输入的 flag 串当 flag 上报，是明确的假阳性通道）。"""
    return None

def dec_chacha20(d, k, nonce, counter=0, variant="chacha20"):
    """ChaCha20 stream cipher. nonce: 12B (IETF, 32-bit counter) or 8B (original, 64-bit counter).
    counter: initial block counter (many CTF binaries start at 1, not 0!) — handled via seek(64*counter)."""
    from Crypto.Cipher import ChaCha20
    c = ChaCha20.new(key=k, nonce=nonce)
    if counter:
        c.seek(64 * int(counter))
    return c.decrypt(d)

def dec_chacha20_try(d, k, ivb, explicit_ctr=None):
    """枚举 counter/大小端候选：CTF 里 counter 编码极易搞错（本题 iv=nonce12+counter4，
    counter 是大端 1；但若按小端读会变成 16777216）。这里把所有合理候选都试一遍，
    返回第一个解出可打印/flag 形态的结果；都不行则返回第一个候选。"""
    cands = []
    nonce = ivb
    ctrs = []
    if explicit_ctr is not None:
        ctrs = [int(explicit_ctr)]
    elif ivb and len(ivb) == 16:
        nonce = ivb[:12]
        ctrs = [int.from_bytes(ivb[12:16], "big"), int.from_bytes(ivb[12:16], "little"), 0, 1]
    elif ivb and len(ivb) == 12:
        ctrs = [0, 1]
    elif ivb and len(ivb) == 8:
        ctrs = [0, 1]
    else:
        ctrs = [0, 1]
    seen = set()
    for ctr in ctrs:
        if ctr in seen:
            continue
        seen.add(ctr)
        try:
            out = dec_chacha20(d, k, nonce, ctr)
            cands.append(out)
            if FLAG_RE.search(out):
                return out
            t = printable(out)
            if t.startswith("flag{") or t.startswith("ctf{"):
                return out
        except Exception:
            pass
    return cands[0] if cands else b""

def dec_b64(d, table=None):
    s = d.decode("utf-8", "ignore").strip() if isinstance(d, (bytes, bytearray)) else str(d).strip()
    if table:
        import string
        std = string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"
        s = s.translate(str.maketrans(table, std))
    s = re.sub(r"\\s+", "", s)
    return base64.b64decode(s + "=" * (-len(s) % 4))

def dec_node_js(code, inp):
    """执行 AI 还原的 JS 加密函数：code 须定义 decrypt(input)，返回字符串/字节数组"""
    import subprocess, tempfile, os
    wrapper = (
        "const __inp = process.argv[2];\\n" +
        str(code) + "\\n" +
        "let __o = decrypt(__inp);\\n" +
        "if (__o === null || __o === undefined) __o = '';\\n" +
        "if (typeof __o === 'object' && !(__o instanceof Uint8Array)) __o = JSON.stringify(__o);\\n" +
        "if (__o instanceof Uint8Array) __o = Buffer.from(__o).toString('hex');\\n" +
        "console.log(String(__o));"
    )
    fd, p = tempfile.mkstemp(suffix='.js')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(wrapper)
        r = subprocess.run(['node', p, str(inp)], capture_output=True, text=True, timeout=20, encoding='utf-8', errors='replace')
        if r.returncode != 0 and not r.stdout:
            raise RuntimeError((r.stderr or 'node failed')[:200])
        return (r.stdout or '').strip().encode('utf-8', 'replace')
    finally:
        try:
            os.unlink(p)
        except Exception:
            pass

# ⚠️ 前缀必须从「标识符边界」开始，否则会被截断成已知前缀。
#   实测：bytectf{d0f2...} 曾被下面这条正则匹配成 ctf{d0f2...}（丢掉 "byte"），
#   xmctf{yy} 被匹配成 ctf{yy}。后果很隐蔽——本地复现脚本打印的是截断版，
#   而验证闭环用「答案出现在复现输出里」的子串判定，于是截断版也能被认成"已验证"，
#   最后交上去的 flag 是错的。这不是某一题的问题：任何「前缀尾部恰好是已知前缀」的
#   赛题（bytectf / xmctf / ...{）都会中招。
#   修法：先用「标识符 + 花括号」整词匹配（左侧不许紧邻字母数字下划线），
#   已知前缀列表只作兜底（极端情况下前缀不是合法标识符时仍能命中）。
FLAG_RE = re.compile(
    rb"(?<![A-Za-z0-9_])"
    rb"(?:[A-Za-z][A-Za-z0-9_]{1,24}\\{[^}\\s]{1,200}\\}"
    rb"|(?:nctf|flag|ctf|nssctf|sctf|dasctf|hgame|iscc|sictf|moectf|hnctf|bjdctf|gwht|picoctf|cyberpeace)\\{[^}\\s]{1,200}\\})",
    re.I)

def printable(b):
    try:
        t = b.decode("utf-8")
        # 协议封装明文常带控制字符头尾（如 \x03\x11+len 用户名）：只剥首尾控制符，
        # 主体可打印即返回可读文本——否则整段回退 hex，flag 就被埋进 hex 里没人认得。
        CTRL = bytes(range(0, 9)) + bytes(range(11, 13)) + bytes(range(14, 32))
        core = t.strip(CTRL.decode("latin-1"))
        if core and all(ch.isprintable() or ch in "\\r\\n\\t" for ch in core):
            return core
        if all(ch.isprintable() or ch in "\\r\\n\\t" for ch in t):
            return t
    except Exception:
        pass
    return b.hex()

def _to_bytes_out(x):
    """把解密函数返回值统一成 bytes。AI 的 custom decrypt 常返回 str / list[int] / bytearray。"""
    if x is None:
        return None
    if isinstance(x, bytes):
        return x
    if isinstance(x, bytearray):
        return bytes(x)
    if isinstance(x, str):
        return x.encode("latin-1", "replace")
    if isinstance(x, (list, tuple)):
        try:
            return bytes([int(v) & 0xff for v in x])
        except Exception:
            return None
    return str(x).encode("latin-1", "replace")

def _unpad(b):
    """剥掉 PKCS#5/#7 尾部填充（1~16 且末 n 字节都等于 n），让"带填充的正确明文"
    在打分时不被误判为不可打印（否则 ECB 候选会因尾部 0x05 得 0 分而输给错误候选）。"""
    if not b:
        return b
    n = b[-1]
    if 1 <= n <= 16 and len(b) >= n and b[-n:] == bytes([n]) * n:
        return b[:-n]
    return b

def _pt_score(b):
    """给一个解密结果打分，用于在"多候选"里挑最像 flag 的那个（4=flag 形态，0=不可打印）。
    注意：CBC 用错 IV 时**只有第 1 块被打乱**，第 2 块起仍是正确明文（flag 常跨块出现），
    因此不能要求"整段全可打印"，否则会把"错 IV 但含 flag"的候选误判为 0 分丢弃。
    故：先在原始字节上找 flag 形态（最高优先），再用"可打印比例"给一般结果打分。"""
    if not b:
        return 0
    ub = _unpad(b)
    if FLAG_RE.search(ub):
        return 4
    try:
        t = ub.decode("utf-8", "replace")
    except Exception:
        return 0
    tot = len(t)
    if tot == 0:
        return 0
    ok = sum(1 for ch in t if ch.isprintable() or ch in "\\r\\n\\t")
    if (ok / tot) < 0.85:
        return 0
    if "{" in t and "}" in t:
        return 3
    if any(x in t.lower() for x in ("flag", "ctf", "key=", "secret")):
        return 2
    return 1

def key_candidates(spec, ke):
    """密钥候选：显式编码解出的字节 + 原文 lating-1 + AES 长度兜底(md5/sha256/零填充)。
    解决"AI 给的 key 不是 16/24/32 字节（如口令）"导致 AES 直接抛错的情况。"""
    import hashlib
    out = []
    try:
        base = to_bytes(spec or "", ke)
    except Exception:
        base = b""
    if base:
        out.append(base)
    try:
        raw = str(spec).encode("latin-1", "replace")
    except Exception:
        raw = b""
    if raw and raw not in out:
        out.append(raw)
    # 单字节整数密钥：pyc/简单题里 xor_key=199 很常见，AI 常直接写成 "199"。
    # 此时真正参与异或的是**一个字节 0xC7**，而非 b"199" —— 必须补上这个候选。
    try:
        sv = str(spec).strip()
        if re.fullmatch(r"\\d+", sv) and 0 <= int(sv) <= 255:
            b1 = bytes([int(sv)])
            if b1 not in out:
                out.append(b1)
        elif re.fullmatch(r"0x[0-9a-fA-F]{1,2}", sv):
            b1 = bytes([int(sv, 16)])
            if b1 not in out:
                out.append(b1)
    except Exception:
        pass
    src = base or raw
    if src:
        try:
            out.append(hashlib.md5(src).digest())
        except Exception:
            pass
        try:
            out.append(hashlib.sha256(src).digest()[:32])
        except Exception:
            pass
        if len(src) < 16:
            out.append(src + b"\\x00" * (16 - len(src)))
    seen = set()
    uniq = []
    for b in out:
        if b and b not in seen:
            seen.add(b)
            uniq.append(b)
    return uniq

def dec_cbc_multi(d, k, ivb, decfn, block, ecbfn=None):
    """CBC 多候选解密：IV 缺失/给错时枚举 全零IV / 密文首块当IV / 前置IV(解 d[block:] 用 d[:block])；
    CBC 全失败再回退 ECB。返回得分最高的明文（flag 形态优先），全失败返回 b""。
    解决"契约没给 iv（或给了非块长）→ 单个契约必然无命中"的通用坑。"""
    best = None
    bestsc = -1
    cands = []
    if ivb and len(ivb) == block:
        cands.append((ivb, d))
    cands.append((b"\\x00" * block, d))
    if len(d) > block:
        cands.append((d[:block], d))
        cands.append((d[:block], d[block:]))       # 前置IV 模式：密文 = IV || body
    if len(d) >= 2 * block:
        cands.append((d[-block:], d))
    for iv, dd in cands:
        try:
            out = decfn(dd, k, "cbc", iv)
        except Exception:
            continue
        sc = _pt_score(out)
        if sc > bestsc:
            bestsc = sc
            best = out
        if sc >= 4:
            return out
    if ecbfn:
        try:
            out = ecbfn(d, k, "ecb")
            sc = _pt_score(out)
            if sc > bestsc:
                bestsc = sc
                best = out
        except Exception:
            pass
    return best if best is not None else b""

def dec_aes_cbc_multi(d, k, ivb):
    return dec_cbc_multi(d, k, ivb, dec_aes, 16, ecbfn=dec_aes)

def dec_des_cbc_multi(d, k, ivb):
    return dec_cbc_multi(d, k, ivb, dec_des, 8, ecbfn=dec_des)

def run_one(i, a):
    algo = str(a.get("algo", "custom")).lower()
    ct = to_bytes(a.get("ciphertext", ""), a.get("encoding", "hex"))
    exp = str(a.get("expected") or "").strip().lower()
    keyspec = a.get("key")
    if a.get("key_encoding"):
        keyencs = [a["key_encoding"]]
    elif keyspec and re.fullmatch(r"[0-9a-fA-F]+", str(keyspec)) and len(str(keyspec)) % 2 == 0:
        keyencs = ["ascii", "hex"]
    else:
        keyencs = ["ascii"]
    outs = []
    for ke in keyencs:
        kcands = key_candidates(keyspec, ke) or [b""]
        for k in kcands:
            try:
                if algo == "custom":
                    ns = {}
                    exec(a["code"], ns)
                    fn = ns.get("decrypt") or ns.get("custom_decrypt") or ns.get("solve") or ns.get("decrypt_flag")
                    if fn is None:
                        raise RuntimeError("code 未定义 decrypt 函数（找过 decrypt/custom_decrypt/solve/decrypt_flag）")
                    # 调用形态自适应（AI 写法五花八门，参数个数不一致是本地复现失败的头号原因）：
                    #   ①decrypt(target) 单参（数据变换/置换类题的标准写法）
                    #   ②decrypt(ct_bytes, key_bytes) 二参 bytes
                    #   ③decrypt(raw_ct_str, raw_key_str) 二参原文（函数内部自己 base64/hex 解码）
                    #   ④decrypt(ct_bytes, key=keyspec) 关键字参
                    # 全部失败才报错；用 inspect 判形参个数优先尝试最可能形态，减少无效异常噪音。
                    raw_ct = a.get("ciphertext", "")
                    raw_key = "" if keyspec is None else str(keyspec)
                    import inspect as _inspect
                    try:
                        arity = len(_inspect.signature(fn).parameters)
                    except Exception:
                        arity = None
                    order = []
                    if arity == 1:
                        order = [("raw", raw_ct, None), ("bytes", ct, None)]
                    else:
                        order = [
                            ("raw2", raw_ct, raw_key),
                            ("bytes2", ct, k),
                            ("raw1", raw_ct, None),
                            ("bytes1", ct, None),
                            ("kw", ct, keyspec),
                        ]
                    out = None
                    last_err = None
                    for tag, d1, d2 in order:
                        try:
                            if d2 is None:
                                out = fn(d1)
                            elif tag == "kw":
                                out = fn(d1, key=d2)
                            else:
                                out = fn(d1, d2)
                            break
                        except TypeError as e:
                            last_err = e
                            continue
                    if out is None and last_err is not None:
                        raise last_err
                elif algo == "xor":
                    out = dec_xor(ct, k)
                elif algo == "rc4":
                    out = dec_rc4(ct, k)
                elif algo == "tea":
                    out = dec_tea(ct, k, a.get("variant") == "be32")
                elif algo == "xtea":
                    out = dec_xtea(ct, k, a.get("variant") == "be32")
                elif algo == "xxtea":
                    out = dec_xxtea(ct, k, a.get("variant") == "be32")
                elif algo == "aes_ecb":
                    out = dec_aes(ct, k, "ecb")
                elif algo == "aes_cbc":
                    # IV 用独立编码（iv_encoding），默认自适应；关键：**IV 缺失/给错时不直接失败**，
                    # 而是枚举 IV 候选（全零/密文首块/前置IV）并回退 ECB —— 否则"单契约缺 iv"必然无命中。
                    out = dec_aes_cbc_multi(ct, k, iv_bytes(a))
                elif algo == "des_ecb":
                    out = dec_des(ct, k, "ecb")
                elif algo == "des_cbc":
                    out = dec_des_cbc_multi(ct, k, iv_bytes(a))
                elif algo == "des3_ecb":
                    out = dec_des3(ct, k)
                elif algo == "sm4_ecb":
                    out = dec_sm4(ct, k)
                elif algo == "sm4_cbc":
                    out = dec_sm4_cbc(ct, k, iv_bytes(a))
                elif algo == "sm3":
                    out = dec_sm3(ct, k)
                elif algo in ("chacha20", "chacha20_ietf", "chacha20_original", "salsa20"):
                    # ChaCha20：key 32B，nonce 12B(IETF)/8B(original)。
                    # iv 字段可能给 12B nonce，或 16B「nonce(12B)+counter(4B)」（本项目约定）。
                    # counter 初值常非 0（本题=1）且大小端易错 → 交给 dec_chacha20_try 枚举候选。
                    ivb = iv_bytes(a)
                    ctr = a.get("counter")
                    out = dec_chacha20_try(ct, k, ivb, ctr)
                elif algo == "base64":
                    out = dec_b64(ct)
                elif algo == "base64_custom":
                    out = dec_b64(ct, a.get("table"))
                elif algo == "node_js":
                    out = dec_node_js(a.get("code", ""), a.get("input", a.get("ciphertext", "")))
                else:
                    outs.append((ke, "unknown algo " + algo)); break
            except Exception as e:
                # 结构化失败归因（Phase 3）：把"哪一步、什么错"显式打出，便于工具汇总回灌给 AI，
                # 而不是让 AI 自己去读 traceback 猜。
                _fail_reason = type(e).__name__ + ": " + str(e)[:160]
                outs.append((ke, "ERR: " + _fail_reason))
                print("[FAIL] attempt=%d algo=%s keyenc=%s stage=decrypt reason=%s" % (i, algo, ke, _fail_reason.replace("\\n", " ")))
                continue
            # 归一化：AI 的 custom decrypt 常返回 str（甚至 list[int]/None），
            # 而下游 printable/FLAG_RE 都按 bytes 处理 —— 必须先转 bytes，否则直接崩。
            out = _to_bytes_out(out)
            if out is None:
                outs.append((ke, "ERR: decrypt 返回不可用类型")); continue
            pt = printable(out)
            outs.append((ke, pt))
            m = FLAG_RE.search(out)
            # expected 匹配分级（AI 常把 expected 截断成 flag 前缀，如只给 "dice{P4ra..."）：
            #   完全相等 / 解密结果包含 expected / expected 包含解密结果（AI 截断了明文一侧）
            # → 都算命中；命中值优先取 FLAG_RE 完整匹配，其次取解密结果全文（完整 flag 比截断前缀有价值）。
            exp_hit = False
            if exp:
                ptl = pt.lower()
                if exp in ptl or (ptl and ptl in exp):
                    exp_hit = True
            # ⚠️ 命中判据（v1.7.4 修正）：
            #   旧实现要求 _pt_score(out) >= 4，而 _pt_score 只在"已知 flag 前缀"或"含 {}"时给
            #   4 分/3 分——一道题的 flag 若不是常见前缀（如 ae s{...}、或纯文本答案），
            #   即使解对了也只得 1 分 → 被判定"契约无命中"，实测 6 道题卡在这里。
            #   现在补一档：**高可打印比例（≥0.95）且长度≥8** 也算命中候选（但仍标 low confidence，
            #   交给下游 finalizeSolve 用 looksLikeFlag 复核 + 平台提交验证）。
            _ps = _pt_score(out)
            _pt_ratio = 0.0
            try:
                _txt = _unpad(out).decode("utf-8", "replace")
                if _txt:
                    _pt_ratio = sum(1 for ch in _txt if ch.isprintable() or ch in "\\r\\n\\t") / len(_txt)
            except Exception:
                _pt_ratio = 0.0
            _is_texty = bool(out) and len(_unpad(out)) >= 8 and _pt_ratio >= 0.95
            hit = exp_hit or bool(m) or _ps >= 4 or (_is_texty and _ps >= 1)
            if hit:
                if m:
                    fl = m.group(0).decode("utf-8", "ignore")
                elif exp_hit and len(pt) >= len(exp):
                    fl = pt.strip()
                elif _is_texty and not exp_hit:
                    # 无 expected 但解出高可打印文本 → 用明文本身（下游复核）
                    fl = _unpad(out).decode("utf-8", "replace").strip()
                else:
                    fl = exp
                # 去重：同一 attempt 内多个 key 候选常解出**同一个** flag（如 key "199" 的
                # ascii/int 两个候选），只打印一次，避免下游把重复 [HIT] 当多个候选。
                if fl not in _hit_seen:
                    _hit_seen.add(fl)
                    print("[HIT] attempt=%d keyenc=%s algo=%s flag=%s" % (i, ke, algo, fl))
            else:
                # 结构化"解密成功但没出 flag"（Phase 3 归因）：区分可打印/乱码/空，
                # 便于工具判断是"算法对但 key/iv 错"还是"算法本身选错"。
                if not out:
                    _st = "empty"
                elif _pt_score(out) == 0:
                    _st = "garbage"
                else:
                    _st = "no-flag"
                print("[MISS] attempt=%d algo=%s keyenc=%s stage=verify result=%s preview=%s"
                      % (i, algo, ke, _st, pt[:80].replace("\\n", " ")))
    for ke, pt in outs:
        print("[OUT] attempt=%d keyenc=%s: %s" % (i, ke, pt[:400]))

for i, a in enumerate(ATTEMPTS):
    try:
        run_one(i, a)
    except Exception as e:
        print("[OUT] attempt=%d FATAL %s" % (i, e))
`;
}

function extractFlags(text) {
  const out = [];
  const re = /(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_]{1,24}\{[^}\s]{1,200}\}/g;
  let m;
  const s = String(text || '');
  // 过滤占位符/模板（如 flag{...}、flag{?????}、flag{xxxxxxxxx}、flag{?????????}），
  // 否则 AI 正文里的示例文本会污染 findings.flags，看起来像"解出了 flag"。
  const isPlaceholder = v => {
    const inner = String(v).replace(/^[a-z0-9_]+\{/i, '').replace(/\}$/, '').trim();
    if (!inner || inner.length < 3) return true;
    if (/^[.?？*#\-_×xX\s]+$/.test(inner)) return true;   // 纯占位符号
    if (/\.\.\.|…/.test(inner)) return true;              // 含省略号
    if (/^(.)\1*$/.test(inner)) return true;              // 单一字符重复
    if (/['"]\s*\+|\+\s*['"]|bytes\(/.test(inner)) return true;  // 代码拼接片段（如 '+bytes(s)+b'）不是 flag
    if (/[\u4e00-\u9fff]/.test(inner)) return true;       // 中文说明文字（如"flag内容"）不是 flag
    if (isDecoyFlag(v) || isDecoyFlag(inner)) return true; // 诱饵（fake/decoy/假flag）不是 flag
    return false;
  };
  const push = v => { if (v && !isPlaceholder(v) && !out.includes(v)) out.push(v); };
  // 优先提取 [FLAG]...[/FLAG] 契约标记
  const contractRe = /\[FLAG\]([\s\S]*?)\[\/FLAG\]/gi;
  while ((m = contractRe.exec(s)) !== null) push(m[1].trim());
  while ((m = re.exec(s)) !== null) push(m[0]);
  return out;
}


module.exports = {
  DECOY_FLAG_RE, isDecoyFlag, DEGENERATE_DIGESTS, isDegenerateDigest, shouldRunHypotheses,
  validateCandidateAttempt, looksLikeFlag, parseVerifyContracts, parseHypotheses, jsonCandidates,
  utf8ToBase64, VERIFY_ALGOS, VERIFY_CONTRACT, buildSolvePython, extractFlags,
};

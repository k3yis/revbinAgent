'use strict';
// 本地枚举的"门控与校验"纪律（纯函数，零 Electron / DOM 依赖）。
//
// 两个真实缺陷：
//   ① app.js 的门控是 `if (vr && !vr.verified) await runHypotheses(...)`。
//      没有 [VERIFY] 时 runVerification 返回 null → vr=null → 假设永远不会在本地执行，
//      于是"最终轮没有任何契约被本地执行"。
//   ② "空 key 一律 invalid"会误杀合法无密钥变换（algo=custom/node_js 且带 code，
//      或 ciphertext 与其消费者都不存在时，本来就不需要 key）。
//
// 这里把判定做成纯函数，供 app.js 调用，测试也能在无 DOM 下直接跑。

const DEGENERATE_DIGESTS = new Set([
  'd41d8cd98f00b204e9800998ecf8427e',                                  // md5("")
  'da39a3ee5e6b4b0d3255bfef95601890afd80709',                          // sha1("")
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',  // sha256("")
  '00000000000000000000000000000000',
  '0cc175b9c0f1b6a831c399e269772661',                                  // md5("a")
  '900150983cd24fb0d6963f7d28e17f72',                                  // md5("abc")
]);

// 需要密文才有意义的算法（无密文的"解密"必然产出空/退化结果）
const CIPHERTEXT_ALGOS = /^(aes|des|3des|blowfish|sm4|rc4|tea|xtea|xxtea|chacha|salsa|camellia|twofish|present|aria|base64|hex)/i;

// ── 求解器能力清单（唯一权威）─────────────────────────────────────────────
// buildSolvePython() 的 run_one() 里真正有分支的 algo 就这些；不在表里的 algo 在本地
// 求解器只会走到 `unknown algo`（不是"参数不对"，是"根本没这个算法实现"）→ 白跑一轮。
// 主进程（本地校验/门控）读这份；渲染层 app.js 无法 require 本模块，故有一份**同一内容
// 的镜像**（SOLVER_ALGOS / CODE_ALGOS / algoNamesForPrompt），tests/test_verify_discipline.js
// 解析两份源码逐项比对，漂移即测试失败。新增算法：改这里 + 镜像 + 加求解器分支。
const SOLVER_ALGOS = new Set([
  'rc4', 'tea', 'xtea', 'xxtea', 'xor',
  'aes_ecb', 'aes_cbc', 'des_ecb', 'des_cbc', 'des3_ecb',
  'sm4_ecb', 'sm4_cbc', 'sm3',
  'chacha20', 'salsa20',
  'base64', 'base64_custom', 'node_js', 'custom',
  // chacha 的两个变体名：求解器与 chacha20 同一分支（只差 nonce/counter 形态），
  // 由 synthesizeHypotheses 展开；不写进给 AI 的 VERIFY_ALGOS 清单（见 algoNamesForPrompt）。
  'chacha20_ietf', 'chacha20_original',
]);

// 提示词里给 AI 看的算法名（去掉内部变体名）。VERIFY_ALGOS 与门控理由都用它，避免两处漂移。
function algoNamesForPrompt() {
  return [...SOLVER_ALGOS].filter(x => !/^chacha20_/.test(x));
}

// 需要契约里带 code 才有东西可跑的两个 algo（求解器里 exec(a["code"])）。
const CODE_ALGOS = new Set(['custom', 'node_js']);

function algoRequiresCiphertext(algo) {
  return CIPHERTEXT_ALGOS.test(String(algo || '').trim());
}

function algoIsImplemented(algo) {
  return SOLVER_ALGOS.has(String(algo || '').trim().toLowerCase());
}

function algoRequiresCode(algo) {
  return CODE_ALGOS.has(String(algo || '').trim().toLowerCase());
}

// 只要"存在假设"就必须跑：与 vr 是否为 null 无关。
function shouldRunHypotheses(vr, hypothesisCount) {
  return Number(hypothesisCount) > 0;
}

function isDegenerateDigest(v) {
  const t = String(v == null ? '' : v).trim().toLowerCase();
  const inner = (t.match(/\{([^}]+)\}/) || [, t])[1];
  return DEGENERATE_DIGESTS.has(inner.trim());
}

// 返回 {ok, reason}。invalid 的情形：
//   (0) algo 不在求解器实现清单里（本地只会 `unknown algo`，跑了也是白跑）
//   (a) 算法需要密文但 ciphertext 为空
//   (b) 输入非空但输出为空
//   (c) 输出命中退化摘要（空串/占位哈希）
//   (d) custom/node_js 契约里没有 code（求解器 exec 空串/KeyError，AI 该补代码而不是换算法）
function validateCandidateAttempt(a) {
  const att = a || {};
  const algo = String(att.algo || '').trim();
  const ct = String(att.ciphertext == null ? '' : att.ciphertext).trim();
  const out = String(att.output == null ? '' : att.output).trim();

  // (0) 能力闸：先于其它判定——algo 拼错/未实现时，下面的密文/输出判据都没意义。
  if (!algo) return { ok: false, reason: 'algo 为空（契约必须显式写 algo）' };
  if (!algoIsImplemented(algo)) {
    return { ok: false, reason: `algo=${algo} 不在本地求解器实现清单里（支持：${algoNamesForPrompt().join('|')}）` };
  }
  if (algoRequiresCiphertext(algo) && !ct) {
    return { ok: false, reason: `algo=${algo} 需要密文，但 ciphertext 为空` };
  }
  // (d) 无 code 的 custom/node_js：求解器只会抛 "缺少 code"，不是算法/参数问题。
  if (algoRequiresCode(algo) && !String(att.code || '').trim()) {
    return { ok: false, reason: `algo=${algo} 缺少 code（必须给可执行的 decrypt 函数/JS 源码）` };
  }
  // (b) 只对"确实有输入"的尝试成立；无输入的合法变换（纯 code 生成）不算失败
  if (ct && !out) {
    return { ok: false, reason: '输入非空但输出为空（解密/变换未真正执行）' };
  }
  if (out && isDegenerateDigest(out)) {
    return { ok: false, reason: `输出是退化摘要 ${out}（说明输入没取到）` };
  }
  return { ok: true, reason: '' };
}

// 每次尝试的结构化记录（algo/key/ct/错误/结论）。
function recordAttempt(a, result) {
  const att = a || {};
  const r = result || {};
  return {
    algo: String(att.algo || ''),
    key: att.key == null ? '' : String(att.key),
    key_encoding: String(att.key_encoding || ''),
    ciphertext_len: String(att.ciphertext == null ? '' : att.ciphertext).replace(/\s+/g, '').length,
    error: r.error == null ? '' : String(r.error),
    output_len: String(r.output == null ? '' : r.output).length,
    valid: r.valid === undefined ? true : !!r.valid,
    hit: !!r.hit,
    reason: r.reason == null ? '' : String(r.reason),
    ts: new Date().toISOString(),
  };
}

module.exports = {
  shouldRunHypotheses, validateCandidateAttempt, algoRequiresCiphertext,
  algoIsImplemented, algoRequiresCode, algoNamesForPrompt, SOLVER_ALGOS, CODE_ALGOS,
  isDegenerateDigest, recordAttempt, DEGENERATE_DIGESTS,
};

---
title: 代数反演——前缀哈希、GF(2^8) 消元、LLL/CVP 与单行表达式的 Z3 化
category: reverse-method
vuln_type: constraint-solver
difficulty: medium
tags: [约束求解, Z3, GF(2^8), 高斯消元, LLL, CVP, sympy, 前缀哈希, popcount, 差分, 可打印约束, sigmoid, psadbw]
keywords: [前缀哈希, hash 前缀, ltrace, MD2_Update, subprocess timeout, GF(2^8), 高斯消元, 0x1b, 0x11b, 不可约多项式, 主元, mod 2^32, sympy, inv_mod, 2-adic lifting, LLL, CVP, closest_vector, fpylll, SageMath, 可打印约束, 32..126, walrus, :=, 单行 Python, Z3 BitVec, LShR, BFV, popcount, 滑动窗口, 差分递推, sigmoid 反演, psadbw, SAD]
one_liner: 校验是「线性 + 小范围约束」时，别暴力也别模拟——先判代数形态：有 N² 常量表就是 GF(2^8) 消元，有 64-bit 目标和范围约束就是 LLL/CVP，是一行 Python 布尔表达式就直接翻译成 Z3；无结构但有 popcount 滑窗就用差分递推。
attack_chain:
- 阶段 0 先判形态：常量表尺寸（N² 字节 → GF(2^8) 方阵）、是否 mod 2^32、解是否限 ASCII、是否一行表达式
- 阶段 1 前缀哈希型：哈希算法不必识别，把「前缀+N 候选」喂给程序读返回值/退出码，O(N²) 也可接受；先用 ltrace 看哈希函数的 update 调用支数
- 阶段 2 线性/域型：把 .rodata 矩阵 + 目标向量抄成数组，高斯消元（GF(2^8) 用 XOR 归约 0x1b；mod 2^32 注意主元必须可逆）
- 阶段 3 带范围约束型：格构造（字符区间平移 + scale 权重）→ Sage 的 closest_vector / fpylll 的 CVP
- 阶段 4 一行表达式型：按分号拆行 exec 保留算子，把自变量换成 BitVec，把 `~`/`>>` 按位宽对齐，Z3 求解
- 阶段 5 差分递推型：若数组长度 ≈ bits-window+1 且值域 0..window，先算相邻差
- 阶段 6 收口：解回代原方程；多解时用「可打印 + 已知前缀（如固定前缀、上一位的解）+ 再跑一次程序」收口
failed_attempts:
- 见到逐字节校验就逐字节暴力 → 有线性结构时暴力 O(256·N) 反而慢且易错，白扔时间
- mod 2^32 直接用 sympy `Matrix.solve` → 模数不是素数，主元偶时不可逆，求解崩或给错
- 把 GF(2^8) 与「模 2^8 的整数环」搞混 → GF 里任何非零元都可逆（含偶数主元），模 2^8 环里 2 根本没有逆元、消元也不唯一；先看乘法是 carryless（`^ 0x1b`）还是普通 `imul`
- LLL 只给 `L * L.solve_left(target)` → 那个返回的是 SVP 约化，不是最近向量；要用 CVP 版本
- Z3 里照抄 Python 的 `~x` → Python 无限精度负数，z3 按位宽取反，结果不同；先定 BitVec 宽度
- 把 `(a|b)&~(a&b)` 手工化简时抄错 → 它就是 xor，直接用 `a ^ b`
- 多解不消歧 → 一组候选直接当答案提交，其实要挑出可打印且能让原程序通过的
lesson: 代数题的分水岭是「先写出方程，再选工具」。同一题常常有两段（前半取密钥、后半进 VM），两段用不同形态；先做能验证的那段（能在本地复现的），把密钥拿到再解后半。模数与域要分清，范围约束（可打印）要么写进格、要么交给 z3 的区间。
---

# 代数反演——前缀哈希、GF(2^8) 消元、LLL/CVP 与单行表达式的 Z3 化

> 核心判断：**先写出方程。** 有代数结构就别上暴力，有范围约束就别忘写。

## 一、先判形态

| 观察到的特征 | 形态 | 工具 |
|---|---|---|
| `.rodata` 里有 N² 字节常量块（N=输入长度） | GF(2^8) 线性方阵 | §三 高斯消元 |
| 自定义 VM 里有 `imul`/`add` 常系数、目标 32-bit | mod 2^32 线性 | §四 |
| 4 字节一组 × 系数 × 64-bit 目标，解限 32..126 | 整数线性 + 范围约束 | §五 LLL/CVP |
| 一行 Python（分号分隔）+ 最后进加密比较 | 布尔表达式 | §六 Z3 |
| 数组长度 ≈ 位数 − 窗口 + 1 | popcount 滑窗差分 | §七 |
| 每字节都要调一次哈希 | 前缀哈希 | §二 |

## 二、前缀哈希：不必识别算法

**形态（Nullcon 2026 Hashinator）**：校验对「已输入前缀」反复哈希，本题实际给 N 条哈希（第 i 条 = 前 i 字节的哈希）。破解思路不是逆哈希，而是利用「哈希算法是什么都无所谓」。

```python
import subprocess

def ok(prefix: bytes, want: str) -> bool:
    try:
        p = subprocess.run(['./check'], input=prefix, capture_output=True, timeout=2)
    except subprocess.TimeoutExpired:
        return False
    return want in p.stdout.decode(errors='ignore')      # 或 p.returncode == 0

flag = b''
while len(flag) < N:
    for c in range(32, 127):
        if ok(flag + bytes([c]), hashes[len(flag)]):     # hashes[i] = 前 i+1 字节的哈希
            flag += bytes([c]); break
```

- 为什么 `O((N−1)·95·N)` 还行：N 是小长度（十几到几十），每次调用毫秒级；总调用几万次，几十秒级。
- **哈希算法不必识别**：`ltrace ./check` 看到 `MD2_Update` / `SHA256_Update` 只是确认「每字符触发一次哈希」；真打法是 let-the-oracle-decide。
- 给多条哈希时逐条对齐长度（第 i 条只对应前 i 字节），不要把长哈希前缀当短哈希比对。
- 若程序只返回「整体对不对」（不含中间态）→ 该题不是前缀哈希型，别硬套。

## 三、GF(2^8) 高斯消元（ApoorvCTF 2026 Forge）

**形态**：校验为 `M · x = b`，其中 M 是 N×N 字节矩阵（在 `.rodata` 里连续 N² 字节），乘法在 GF(2^8)（不可约多项式 `0x11b`），加法是 XOR。

```python
def gf_mul(a, b):
    p = 0
    for _ in range(8):
        if b & 1: p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xff
        if hi: a ^= 0x1b          # x^8 = x^4+x^3+x+1
        b >>= 1
    return p

def gf_inv(a):
    assert a, "GF(2^8) 中 0 没有逆元"
    r, base, e = 1, a, 254         # a^254 = a^-1
    while e:
        if e & 1: r = gf_mul(r, base)
        base = gf_mul(base, base); e >>= 1
    return r

def solve_gf(M, b):
    n = len(M)
    A = [row[:] + [b[i]] for i, row in enumerate(M)]
    for col in range(n):
        piv = next(r for r in range(col, n) if A[r][col])       # 任意非零元可作主元
        A[col], A[piv] = A[piv], A[col]
        inv = gf_inv(A[col][col])
        A[col] = [gf_mul(v, inv) for v in A[col]]               # 行归一
        for r in range(n):
            if r != col and A[r][col]:
                f = A[r][col]
                A[r] = [v ^ gf_mul(f, w) for v, w in zip(A[r], A[col])]   # 减法即 XOR
    return bytes(A[i][n] for i in range(n))

print(solve_gf(M, target).decode(errors='replace'))
```

要点：
- **只有乘法是 carryless**（XOR 0x1b 归约），减法就是 XOR；写 `-` 就错了。
- 单位阵自检：跑完左半应为单位矩阵，否则解不可信。
- 多解：若矩阵秩不足（某列全 0），自由变量枚举后再筛可打印。

## 四、mod 2^32 线性（VM 里）

**形态**：自定义 VM 内 `M · x ≡ v (mod 2^32)`，M 是 32-bit 常系数。

```python
from sympy import Matrix

M = Matrix(rows)                      # 整数矩阵
v = Matrix(targets)
x = M.solve(v)                        # ⚠ 仅当 det 为奇数时才有唯一解
x = [int(i) & 0xffffffff for i in x]
print(bytes(v & 0xff for v in x))     # ASCII 解只需低字节
```

坑与替代：
- **模数不是素数**：`solve` 依赖可逆主元，主元是偶数就崩/给错。先算 `det % 2`，奇数才用 `solve`。
- 主元不可逆时两条路：**2-adic lifting**（先 mod 2 解，再逐位提升到 mod 2^32）；或直接 **z3 BitVec(32)**，把乘法写成 `x_i * c` 的位向量表达式，Z3 天然处理环。
- 一致性校验：把解回代 `(M·x) % 2**32 == v % 2**32`。
- 输出多为 ASCII 字符 → 求解后 `bytes(...)` 打印，非可打印说明还有别的约束（如按位与/移位）。

## 五、LLL / CVP：整数线性 + 可打印约束（HTB ShadowLabyrinth）

**形态**：每 4 字节一组，乘 4×4 整数系数矩阵，加到一个 64-bit 累积目标；解必须是 `32..126`。
两段式：**Phase 1** 解出前 N 个字符当密钥（用于 XOR 尾部 16 字节 + AES-256-CBC + zlib 解 `file.bin`）；**Phase 2** 进 VM 后又是一组线性系统。

**关键：把「可打印」写进格**。令每字节 x_i ∈ [32,126]，中心 c=79，则 x_i = c + d_i，|d_i| ≤ 47：

```
目标向量 t' = t − M·(c,…,c)
格基：  [ M * scale   |  0        ]
        [ I           |  weight   ]
```

- `scale` 放大线性方程（使方程不满足的误差代价远高于取整误差）；
- `weight` 让每个 d_i 尽量小（落在 ±47 内）；
- 求**最近向量**（CVP）而不是最短向量，再把 d_i 四舍五入回 [-47,47]，加回 c。

```python
from sage.all import IntegerLattice, vector, matrix, identity_matrix, block_matrix, ZZ

n, c = M.ncols(), 79
t = vector(ZZ, list(targets)) - M * vector(ZZ, [c] * n)     # 平移到以 0 为中心
scale, weight = 10**6, 10

# 行 i = (M 的第 i 行 * scale , 第 i 个单位向量 * weight)
B = block_matrix([[M * scale, identity_matrix(ZZ, n) * weight]])
L = IntegerLattice(B, lll_reduce=True)
w = L.closest_vector(vector(ZZ, list(t) + [0] * n))          # ← 必须用 CVP，不是 solve_left
d = [w[n + i] // weight for i in range(n)]                   # 尾块就是 d * weight
print(bytes((c + di) & 0xff for di in d))                    # 每字节加回中心 c
```

**踩坑**：
- `L * L.solve_left(t)` 只是「用基表示 t」= 解线性方程（可能非整数/失败），跟「求最近向量」不是一回事，必须用 `closest_vector`；
- 无 SageMath 时：`fpylll`（`LLL.reduction` + `CVP.closest_vector`）或转 **z3**（把 `32 ≤ x ≤ 126` 写成区间约束，目标方程写成 `Int` 等式）——N 很小时 z3 也可解；
- 顺序敏感：Phase 1 的密钥不对，Phase 2 的密文解出来是垃圾；先用 zlib 头/可打印性验证 Phase 1。

## 六、单行 Python 表达式 → Z3（BearCatCTF 2026 Captain Morgan）

**形态**：给一行 Python（分号分隔），`:=` 赋值、`(a|i)&~(a&i)` 当 xor、按大端整数分解输入并 `LShR` 取位、结果拼字节后进 BFV 加密比较。

```python
src = open('expr.txt').read()
for line in src.split(';'):        # 本来就是合法 Python，按分号拆开逐条 exec
    exec(line)
```

```python
from z3 import BitVec, BitVecVal, LShR, Solver, sat

W = 29 * 8                                 # 输入字节数 × 8
x = BitVec('x', W)                         # 输入按大端拼成的整数
k = BitVecVal(0x9e3779b9, W)

def xor(a, b):                             # 原表达式里的 (a | b) & ~(a & b)
    return a ^ b

# 把题目给的那一串按分号拆开，逐个算子换成 z3 版本（>> 换 LShR），
# 先在本机 exec 一遍算出常量，对比着抄，避免位移量抄错。
out = LShR(xor(x, k), 7) & BitVecVal(0xff, W)

s = Solver()
for got, want in zip(OUT_BYTES, EXPECTED):        # OUT_BYTES: 从 out 上切出的字节位置
    s.add((LShR(out, 8 * got) & 0xff) == want)
print(s.check(), int(s.model()[x]).to_bytes(29, 'big'))
```

要点：
- **`~` 的语义差**：Python 里 `~x` 是 `-x-1`，z3 里是**按位宽取反**；照抄会错。先给每个变量定死位宽。
- `(a|b)&~(a&b)` 就是 `a ^ b`，化简后更快；但化简前先确认没有进位相互作用。
- `>>` 用 `LShR`（逻辑右移），避免算术右移把符号位带进来。
- 输入是「字节串 → 大端整数」时反向也要还原：`bytes(int(x) >> (8*i) & 0xff ...)`。
- 上游记录：29 字节输入，Z3 **< 1 秒**解出。

## 七、popcount 滑窗差分递推（BearCatCTF 2026 Treasure Hunt 4）

**形态**：目标是一个 N 位比特串，但只给 `pops[i] = popcount(bits[i : i+W])`（W=16），数组长度 = N−W+1。

**关系**：`pops[i+1] − pops[i] = bits[i+W] − bits[i] ∈ {−1, 0, +1}`。所以给定首窗 16 位，整串被唯一推出；只需枚举首窗里 popcount 等于 `pops[0]` 的那些（C(16,8) 级，十几万以内），再筛一致性。

```python
def recover(pops, W=16):
    out = []
    for first in range(1 << W):
        if bin(first).count('1') != pops[0]:
            continue
        bits = [(first >> i) & 1 for i in range(W)]
        for i in range(len(pops) - 1):
            nxt = bits[i] + pops[i + 1] - pops[i]          # = bits[i+W]
            if nxt not in (0, 1):
                break
            bits.append(nxt)
        else:
            n = len(bits) // 8 * 8
            cand = bytes(sum(bits[j + k] << k for k in range(8)) for j in range(0, n, 8))
            out.append(cand)
    return out

for c in recover(pops):
    print(c)                                              # 挑可打印的那条
```

**检测**：数组长度 ≈ 位数 − 窗口 + 1；值域 `0..W`；相邻差值恒在 `{−1,0,1}`；名字里带 popcount / 窗口 / 噪声。
**多解**：位序（LSB-first / MSB-first）与首个窗口都可能有多个自洽解 → 用「打包后可打印」+「再喂原程序校验」收口。

## 八、其他代数反演速查

| 形态 | 打法 |
|---|---|
| x86 16-bit MBR 里的 `psadbw`（CSAW 2017 Bigger than a Bomb） | `psadbw` 算字节绝对差之和 → 每 8 字节一个 SAD 方程；ASCII 范围 95 小、全空间 95² 可直接暴力，或按方程拆成两组求和 |
| TF sigmoid 层（N1CTF 2018） | 逐层反演：`inv_sig(v) = ln(v/(1−v))`，`x = (inv_sig(v) − b) · W⁻¹`，输入是 `1/char` → 取倒数取整 |
| 累积偏移只有 256 种（OPAL 语言题） | 枚举偏移 S 再看「偏移后可打印性」；细节见 `method_esolang_and_platforms.md` §一.4 |
| 有多个解 | 三把收口刀：**可打印性** → **已知前缀**（如题给前缀、已解出的前一位） → **回代原程序跑通** |
| 方程里夹着位运算（`&`/`>>`） | 不能线性化，直接 z3 `BitVec`；把「未知位宽」定死后再抄 |

**校验纪律**：任何代数解都要回代一次（`(M·x) mod n == b`）；回代不过说明建模错（域/模数/字节序），不是求解器错。

---

**延伸**：`method_emulation_oracle.md`（无代数结构时的 Unicorn 快照 oracle）· `method_sidechannel_oracle.md`（连标量都读不到时）· `method_esolang_and_platforms.md`（OPAL/FRACTRAN 等语言题的枚举式反演）

**归属**：要点提炼自上游技能包 `ctf-reverse`（ljagiello/ctf-skills, MIT License, Copyright (c) 2026 Lukasz Jagiello）的 `patterns-ctf-2.md`（Prefix-Hash Brute Force / CVP-LLL Integer Linear）、`patterns-ctf-3.md`（GF(2^8) Gaussian Elimination / Single-Line Python Boolean Circuit / popcount Sliding-Window / psadbw SAD / sigmoid inversion）、`languages.md`（OPAL）；mod 2^32 主元可逆性、2-adic lifting 与格构造细节为按本工具能力补充的说明，非上游原文。

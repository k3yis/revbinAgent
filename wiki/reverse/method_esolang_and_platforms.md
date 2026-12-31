---
title: 非常规语言与平台载体——esolang、图灵机玩具、硬件描述与桌面壳
category: reverse-method
vuln_type: esolang-and-platforms
difficulty: medium
tags: [esolang, Brainfuck, FRACTRAN, OPAL, 图灵机, Makefile, BWT, Glulx, Verilog, 时序模型, ESP32, Xtensa, BPF, JIT, KDSETLED, Morse, Electron, ASAR, Tauri, Brotli, serde_json, Godot, Roblox, EBCDIC, OpenType]
keywords: [Brainfuck, BF, 读入计数, reads, 比较惯用法, 括号表, 分段, FRACTRAN, 分数表, 质因数, 分子分母对调, OPAL, IMPLEMENTATION, SIGNATURE, IF..THEN..ELSE..FI, 累积偏移, chicken-and-egg, Makefile, 图灵机, unary tape, bbchallenge, BWT, 无终止符, 旋转候选, Glulx, ulx, blorb, xyzzy, Verilog, always @(posedge clk), 移位寄存器, tap, 周期模型, Xtensa, ESP32, esp32.rom.ld, radare2, BPF, sock_filter, SO_ATTACH_FILTER, bpf_jit_enable, dmesg, KDSETLED, ioctl, strace, Electron, asar, Tauri, Brotli, index.html xref, serde_json, visit_map, visit_seq, Godot, pck, KeyDot, gdsdecomp, Roblox, rbxlbin, INST, PROP, PRNT, 版本历史, EBCDIC, cp500, OpenType, GSUB, LigatureSubst, ttx]
one_liner: 先认载体再逆算法：esolang 多半「静态可数」或「写个解释器数读入次数」；图灵机玩具/FRACTRAN/BWT 走反演或重放；硬件描述题先建周期模型；桌面壳（Electron/Tauri/Godot/Roblox）先解容器，真正的校验常常在 native 或旧版本里。
attack_chain:
- 阶段 0 认载体：文件里只有 `+-<>[].,` → Brainfuck；一串分数 → FRACTRAN；`.impl/.sign` → OPAL；`.v/.sv` → Verilog；`.asar`/Brotli 资产 → 桌面壳；先定这个再谈解法
- 阶段 1 esolang 静态：按 `,` 分段数 `+`/`-` 净增量；比较惯用法 `EQ` 命中时直接读 tape 上的两个操作数
- 阶段 2 esolang 动态：自己写解释器，把「读入次数」当 oracle 逐字符搜；或把读入次数/信号数交给通用 oracle 套路
- 阶段 3 函数式（OPAL）：沿 `f1..fN` 链逐层求逆；遇到自指的累积偏移就枚举 mod 256 那个总和
- 阶段 4 玩具图灵机：FRACTRAN 分子分母对调反向跑；Make 的 14 个 9-bit 字解出转移表再重写模拟器；BWT 无终止符就取 n 个候选逐一筛
- 阶段 5 平台容器：asar extract / Tauri 抓 `index.html` xref 后 Brotli 解 / Godot 取 key 后 gdsdecomp / Roblox 按版本号拖旧版比 `Script.Source`
- 阶段 6 序列化与编码层：Rust 看 `visit_map` 的键名顺序；主 frame 文件先试 `cp500`；字体看 `LigatureSubst`
failed_attempts:
- 把所有 `+` 一路加总而不按 `,` 分段 → 期望值串段，整条 flag 错位
- BF 解释器不预建 `[`/`]` 配对表 → 跳转索引错，读入次数这个 oracle 直接失效
- 读入计数取 baseline 时用空前缀 → 所有候选读数相同，误判第一个可打印字符
- FRACTRAN 反向跑时重排了分数顺序 → 丢了「取第一个整除项」的语义，跑到死循环
- BWT 无终止符时直接取排序表第一行 → 那只是 n 个候选之一，且通常不是原文
- 把 Tauri 当 Electron 解，翻遍资源目录找不到 app.asar → Tauri 的资产是编译进可执行文件的 Brotli 块
- Roblox 只下最新版 → 新版是 decoy，真 flag 在旧版本
- serde_json 只看字段类型不看键名顺序 → flag 拼出来乱序
- Verilog 把「一次插入金币」当 1 个 clock cycle → 移位寄存器 tap 全部前移/后移，条件永远不成立
- ESP32 固件用 ARM/MIPS 反汇编器打开 → 地址全是垃圾，Xtensa 要用 `-a xtensa -b 32`
lesson: 平台/语言类题的分水岭是「先认载体，再逆算法」。载体（esolang、容器、编码）一认对，解法往往退化成一两行计数或一个现成工具；认错的代价是全盘重来。两个通用杠杆：一是「自己写解释器」——一旦能跑，就能拿读入次数、指令数、输出长度当 oracle；二是「按语言自身的语义反演」——纯函数就逐层求逆，自指就枚举 mod 256 的总量，无终止符就取 n 个候选再拿可打印性筛。
---

# 非常规语言与平台载体——esolang、图灵机玩具、硬件描述与桌面壳

> 核心判断：**先认载体。** 认错了载体，暴力、仿真、符号执行全白做。

## 一、载体判定表

| # | 载体 | 识别特征 | 打法 | 详见 |
|---|---|---|---|---|
| 1 | Brainfuck 静态校验 | 文件只有 `+-<>[].,`；重复出现 `,` 后接一长串 `+` | 按 `,` 分段数净增量 | §二 |
| 2 | Brainfuck 运行时校验 | 读入后行为随输入变化，静态数不出常量 | 自写解释器数 `,` 执行次数 | §三 |
| 3 | OPAL | `.impl`/`.sign`、`IMPLEMENTATION`/`SIGNATURE`、`IF..THEN..ELSE..FI`、`f1..fN` | 逐层求逆 + 枚举累积偏移 | §四 |
| 4 | FRACTRAN | 一串分数，运算只有乘法/除法 | 分子分母对调反向跑 | §五 |
| 5 | GNU Make 图灵机 | Makefile 里 14 个 9-bit 字 + `+++-` 一元纸带 | 解转移表 → 重写模拟器 | §五 |
| 6 | BWT（无终止符） | 密文是 n 长度重整串，反复排序 | 取 n 个候选按约束筛 | §五 |
| 7 | Glulx / Z-machine | `.ulx`/`.blorb` + 交互式文本 | 词典表 grep 开发者动词 | §五 |
| 8 | Verilog/SystemVerilog | `.v`/`.sv`、`always @(posedge clk)`、移位寄存器 | 建周期时序模型、从 tap 反推动作序列 | §六 |
| 9 | ESP32/Xtensa 固件 | 裸 `.bin`、无 IDA 架构支持 | `r2 -a xtensa` + `esp32.rom.ld` 符号 | §六 |
| 10 | BPF 过滤器 | `SO_ATTACH_FILTER`、`struct sock_filter` 数组 | 开 JIT 后从 dmesg 读 x64 | §六 |
| 11 | 键盘 LED 出信号 | `ioctl(KDSETLED)` | `strace -e ioctl` 解 Morse | §六 |
| 12 | Electron 壳 | `resources/app.asar`、`package.json` 里有 electron | `asar extract` → 找 native 二进制 | §七 |
| 13 | Tauri 壳 | 找不到 asar，可执行里一堆 Brotli 块 | 抓 `index.html` xref → 资产索引表 → Brotli 解 | §七 |
| 14 | Rust serde_json | 从 stdin 读 JSON，`visit_map`/`visit_seq` | 键名按调用顺序拼起来 | §七 |
| 15 | Godot `.pck` | 加密资源包 | KeyDot 取 key → gdsdecomp 解包 | §七 |
| 16 | Roblox `.rbxlbin` | INST/PROP/PRNT chunk | 拖历史版本，diff `Script.Source` | §七 |
| 17 | AS/400 SAVF | 主 frame 存盘文件，全是高半区字节 | `cp500` 解码 + 取 2 跳 2 | §八 |
| 18 | OpenType 字体 | 自定义 GSUB ligature | `ttx` 转 XML 搜 `LigatureSubst` | §八 |

**通用纪律**：表里 1–3、8–11 都是「语言/平台本身就是一层壳」，**壳内的算法往往很朴素**（累加、比较、XOR、状态机）。所以先花 5 分钟确认壳，再决定用静态计数、自写解释器，还是反演。

## 二、Brainfuck 静态三连

### 2.1 按 `,` 分段数净增量

校验型 BF 的结构极其规整：`,`（读一个字符）之后是一串 `+`/`-` 把当前格凑成某个 ASCII 值，再和输入比。

```python
bf = open('challenge.bf').read()
expected = []
for seg in bf.split(',')[1:]:            # 第一段是读入前的初始化，跳过
    n = 0
    for ch in seg:
        if ch == '+':
            n += 1
        elif ch == '-':
            n -= 1
        elif ch in '.[]><':              # 遇到分支/输出/移动就停
            break
    if n:
        expected.append(chr(n % 256))    # 负数 Python 也能 % 成 0..255
print(''.join(expected))
```

变体：
- 只有 `-`：字符值 = `256 - count`（上面的 `n % 256` 已覆盖）。
- `+`/`-` 混合：算净增量，别只数 `+`。
- 段间有 `[-]` 清零：说明每段独立，可放心逐段算。
- 循环乘法 `[->>+++<<]`：这一格被乘以循环体内 `+` 的个数（本例 ×3），按乘法算而不是加法。

**检测**：文件大、模式重复（`, ++++…+` 反复出现），后面跟着 `[-]` 或 `[->+<]` 之类比较结构。

### 2.2 比较惯用法匹配（不跑也能读常量）

由高级语言编译出来的 BF 会复用固定 idiom，其中「两格相等比较」最有用：

```
EQ = "<[-<->]+<[>-<[-]]>[-<+>]"        # 源码里是连写的，这里不加空格
```

写个小解释器，执行到该子串时把 `tape[ptr-2]`（用户输入）与 `tape[ptr-1]`（期望值）记下来：

```python
EQ_PATTERN = "<[-<->]+<[>-<[-]]>[-<+>]"

def extract_expected(bf, braces, dummy_input=b'A' * 64):
    tape, ptr, ip, inp = [0] * 30000, 0, 0, 0
    hits = []
    while ip < len(bf):
        if bf.startswith(EQ_PATTERN, ip):
            hits.append(tape[ptr - 1])           # ptr-1 = 期望字节
        c = bf[ip]
        if   c == ',': tape[ptr] = dummy_input[inp] if inp < len(dummy_input) else 0; inp += 1
        elif c == '+': tape[ptr] = (tape[ptr] + 1) & 0xFF
        elif c == '-': tape[ptr] = (tape[ptr] - 1) & 0xFF
        elif c == '>': ptr += 1
        elif c == '<': ptr -= 1
        elif c == '[' and tape[ptr] == 0: ip = braces[ip]
        elif c == ']' and tape[ptr] != 0: ip = braces[ip]
        ip += 1
    return hits
```

常用 idiom 速查：

| idiom | 作用 |
|---|---|
| `[-]` | 当前格清零 |
| `[->+<]` | 当前格搬到右一格 |
| `[->>+++<<]` | 右两格 += 当前格 × 3 |
| `<[-<->]+<[>-<[-]]>[-<+>]` | 两格相等比较（左边减右边，差值搬去判定） |
| `[>-<[-]]` | 「差值非零才执行」的条件壳 |

**前提**：解释器必须先预建 `[` ↔ `]` 的配对索引表（`braces`），否则 `[`/`]` 跳错，后面的读数全不可信。

```python
def build_braces(bf):
    stack, braces = [], {}
    for i, c in enumerate(bf):
        if c == '[':
            stack.append(i)
        elif c == ']':
            j = stack.pop()
            braces[i], braces[j] = j, i
    return braces
```

## 三、Brainfuck 读入计数 oracle

**为什么成立**：逐字符校验一定是「读一个、比一个，过了才读下一个」。所以候选字符能让程序多读掉几个字节，它就是对的——**不去猜期望值，只数 `,` 被执行了几次**。这是 `method_sidechannel_oracle.md` §一里「读入次数」那一格的具体落地。

```python
PRINTABLE = list(range(32, 127))

def reads_of(bf, braces, data):
    tape, ptr, ip, idx, reads = [0] * 30000, 0, 0, 0, 0
    while ip < len(bf):
        c = bf[ip]
        if c == ',':
            if idx >= len(data):
                return reads                      # 输入耗尽 = 校验没继续
            tape[ptr] = data[idx]; idx += 1; reads += 1
        elif c == '+': tape[ptr] = (tape[ptr] + 1) & 0xFF
        elif c == '-': tape[ptr] = (tape[ptr] - 1) & 0xFF
        elif c == '>': ptr += 1
        elif c == '<': ptr -= 1
        elif c == '[' and tape[ptr] == 0: ip = braces[ip]
        elif c == ']' and tape[ptr] != 0: ip = braces[ip]
        ip += 1
    return reads

flag = []
for _ in range(64):
    base = reads_of(bf, braces, flag + [PRINTABLE[0]])   # 基线：尾部垫一个最不可能的字符
    for b in PRINTABLE[1:]:
        if reads_of(bf, braces, flag + [b]) > base:      # 只要比基线多读，就是它
            flag.append(b)
            break
    else:
        break
print(bytes(flag).decode())
```

要点：
- **基线**必须用 `flag + [某候选]`，不能用空前缀，否则候选间读数无差异。
- 判定用 `> base` 而不是「取最大值」：正确字符会让读数跳一档（多读 1 字节以上），不必扫完 95 个候选。
- 提前 `return reads`（输入不够就停）比补零安全：补零会让程序把 0 当字符继续比。
- 读数无变化时先怀疑 `braces` 建错或程序依赖 `.` 的输出缓冲。

## 四、OPAL：纯函数链逐层求逆

**识别（Opalist, Nullcon 2026）**：`.impl` / `.sign` 源码文件；`IMPLEMENTATION` / `SIGNATURE` 关键字；嵌套 `IF..THEN..ELSE..FI`；函数名是 `f1`…`fN`；大量 `seq[nat]` / `string` / `denotation` 类型。

**为什么好逆**：OPAL 是纯函数式，没有副作用、没有可变状态，所以整条链 `f_final(f_n(…f_2(f_1(input))…))` 可以**逐层写逆函数**，从密文反着走回明文。

**唯一的麻烦：自指（chicken-and-egg）**。某个 `f_k` 会先算一个「全序列的累积量」（例：按每个元素奇偶累加的偏移），再用它去改每个元素；想还原元素得先知道这个量，想知道这个量得先有元素。解法是**枚举总量而不是枚举序列**——累积量常是 mod 256，只有 256 种：

```python
decoded = base64_decode(target)         # 最后一层输出
for S in range(256):                    # 枚举累积偏移总量
    cand = [(b - S) % 256 for b in decoded]
    # 用候选值反推每项的贡献，看和是否自洽
    if sum(contribution(i, cand[i]) for i in range(len(cand))) % 256 != S:
        continue
    result = apply_inverse_substitution(cand)      # 再套后面已求出的逆
    if all(32 <= c < 127 for c in result):
        print(bytes(result))
```

要点：
- 先写**函数依赖图**（谁调谁），从最外层（拿密文的那个）开始求逆，逆到自指那一层才停下来枚举。
- 枚举的判据是「重算出的总量 == 你假设的总量」，可打印性是第二道筛（防多解）。
- 这条也是 `method_constraint_solver.md` §八里「累积偏移只有 256 种」那一行的出处。

## 五、玩具图灵机与置换类

### 5.1 FRACTRAN：分子分母对调就是逆（Boston Key Party 2016）

FRACTRAN 的语义：拿一个整数 `n`，在分数表里**从头找第一个**能满足 `n * num / den` 为整数的分母，整除后作为新的 `n`，直到没有分数能满足（停机）。I/O 用质因数编码：第 k 个质数的指数 = 第 k 个字符的 ASCII。

```python
def fractran_step(n, fractions):
    for num, den in fractions:                     # 顺序敏感：取第一个整除的
        if (n * num) % den == 0:
            return (n * num) // den
    return None                                    # 停机

inverted = [(d, n) for n, d in fraction_table]     # 分子分母对调即逆向程序
# 把「成功输出」当输入喂进 inverted 跑，跑出来的数分解质因数
# 第 k 个质数的指数 → 第 k 个字符
```

要点：
- **对调时不要重排**分数表——「取第一个整除项」的语义决定了表的顺序本身是程序的一部分。
- 输出是一个可能很大的整数，质因数分解用 `sympy.factorint` 即可；指数序列就是原始字符值。
- **检测**：题面出现分数列表 / 质因数 / 一串有理数。

### 5.2 GNU Make 图灵机（Hack.lu 2018）

Makefile 里用 `$(eval)` 递归把自己当转移函数调用。纸带是 `+++-` 形式的一元编码（`+`=1、`-`=0），转移表是 14 个空白分隔的字，每个字 9 bit：`写值(1) 方向(1) 状态(6)`。

```python
def decode_transition(word):
    bits = int(word, 2)
    write = bits >> 7 & 1
    move  = "LR"[bits >> 6 & 1]
    state = chr(ord("A") + (bits & 0x3F))
    return write, move, state

tape, head, state = [0] * 4096, 2048, "A"          # PROGRAM 为 14 个字的表
while state != "H":                                # H = 停机态
    symbol = tape[head]
    write, move, state = decode_transition(PROGRAM[(ord(state) - ord("A")) * 2 + symbol])
    tape[head] = write
    head += 1 if move == "R" else -1
```

要点：
- 先用 `PROGRAM` 的字数推状态数（`len / 2`），再确认 `H` 这个字符出现在哪个字段里。
- 这就是「忙碌海狸」类机器——**可以直接去 bbchallenge.org 的库比对**，比手推纸带快。
- 读 Makefile 时只看 `$(eval ...)` 与宏递归的骨架，别逐行跟 `$(call ...)`。

### 5.3 BWT 无终止符：n 个候选 + 约束筛（ASIS CTF Finals 2016）

标准 BWT 反演靠终止符 `$` 定位原文那一行；没有终止符时，排序表的**每一行都是一个合法候选**（共 n 个），必须靠外部约束挑。

```python
def bwt_inverse_candidates(bwt_string):
    n = len(bwt_string)
    table = [''] * n
    for _ in range(n):
        table = sorted([bwt_string[i] + table[i] for i in range(n)])
    return table                      # 每一行都是候选，交给上层筛

data = bytes.fromhex(encrypted_hex)
for rnd in range(rounds - 1, -1, -1):                     # 多轮要逐轮反
    bits = ''.join(format(b, '08b') for b in data)
    cands = bwt_inverse_candidates(bits)
    data = pick_valid(cands, rnd)     # 用「首位是 1」「本轮 XOR 键」「flag 前缀」筛
```

要点：
- 候选筛选用**结构性约束**（二进制串首位 `1`、每轮 XOR 键由轮号决定、flag 前缀可打印），不要靠「看起来像」。
- 长度 n 到几千就能跑；n 上万时排序表 O(n² log n) 会慢，改成后缀数组或只保留每行的首字符索引（LF-mapping）。
- 反向做多轮时**轮号要倒着走**（`range(rounds-1, -1, -1)`），且每轮先 BWT 逆再解本轮 XOR。

### 5.4 Glulx 交互式小说（PlaidCTF 2018）

Glulx 的 `.ulx`/`.blorb` 是虚拟机字节码，校验逻辑常是「输入经过矩阵乘，比较一个常量向量」。

1. `glulxd` 反汇编，或 `glulxe` 跑起来并逐指令 dump 内存。
2. 找对齐的 32-bit 常量块（矩阵）与比较用的目标向量。
3. **先翻字典表**（`.DictTable`）：`xyzzy`、`plugh`、`debug`、`god` 这类开发者动词往往还在，用来进隐藏房间直接看目标向量。
4. 反演就是解 `M · x = target (mod 2^32)`——先按 `method_constraint_solver.md` §四的规矩看主元是否可逆，可逆就直接 `M.solve_right(target)`，报错就退回 2-adic lifting 或 z3。

```python
from sage.all import matrix, Zmod
M = matrix(Zmod(2**32), rows)                  # rows[i] = 从字节码里抠出的矩阵第 i 行
v = M.solve_right(vector(Zmod(2**32), output))
print(bytes(v.list()).decode())
```

> 通用招：**任何「自带文本库」的载体（Glulx、Z-machine、游戏对话框）先把库里所有字符串倒出来**，隐藏指令、调试口令、错误信息经常直接给答案。

## 六、硬件与内核边界

### 6.1 Verilog 时序模型（srdnlenCTF 2026）

题面是一台「自动售货机」：隐藏商品只在某个特定投币/选择序列下解锁，判定条件挂在 `COINS_HISTORY` 移位寄存器的若干抽头（tap）上。

1. 读 `always @(posedge clk)` 的每个分支，**把每种动作换算成 clock cycle 数**（本例：投币 3、成功选择 7、失败选择 5、有余额取消 4、零余额取消 2）。
2. 把 tap 约束抄成方程：`H[0]=1, H[7]=4, H[28]=H[33]=H[38]=6, …`，外加一个 `(H[19]+H[21]+H[56]+H[69]) mod 32 = 0` 的求和约束。
3. 从第 0 周期往后**贪心推进**：每个 tap 只在指定周期上检查，到那个周期时可选的动作集合已经很小；一旦某周期取值必须为 X，就能定下「这是哪一类动作」。
4. 输出就是动作序列记号（如 `I9C_SP6_CNL_I2C_SP2_…`）。

**为什么能贪心**：tap 位置固定 → 约束是「局部时间点」的，不存在跨全序列的耦合（唯一的耦合是那个求和，放到最后收口）。写个 Python 小模拟器把 Verilog 的状态迁移抄一遍（10 行左右），比在波形里猜快得多。

### 6.2 ESP32/Xtensa 固件 + ROM 符号表（Insomni'hack 2017）

Xtensa 没有主流 RE 工具支持，但 ESP-IDF 附带 `esp32.rom.ld`（ROM 里每个函数地址 → 名字）。

```bash
r2 -a xtensa -b 32 firmware.bin
# 把 esp32.rom.ld 转成 r2 的 flag 脚本后加载：. esp32.rom.ld.r2
# 例：0x40000000 = ets_printf，0x400013A0 = cache_Read_Enable
```

要点：
- 加载 ROM 符号后，几百个 `call` 立刻有了名字；再拿 **esp-idf 的示例代码**（`examples/protocols/http_server`）做交叉比对，URI handler、WiFi 回调的注册模式能认出来。
- 本题的真逻辑是「约 20 个条件 XOR 函数作用在一个全局状态变量上」——每个函数形如 `if (cond) state ^= K;`，按调用顺序抄成 Python 重放，或直接按位逆回去（XOR 自逆，顺序反着跑就行）。

### 6.3 BPF 过滤器：让内核帮你翻译成 x64（Midnight Sun CTF 2018）

标准 BPF 反汇编器读不出来时，开 JIT 让内核把过滤器编译成原生 x64，再从内核日志里读：

```bash
echo 1 > /proc/sys/net/core/bpf_jit_enable
./challenge
dmesg | grep -A 100 "flen="
```

- **检测**：`setsockopt(..., SO_ATTACH_FILTER, ...)`、`socket(AF_PACKET, ...)`、或数据段里出现 `struct sock_filter` 数组（每条 8 字节：`u16 code; u8 jt, jf; u32 k`）。
- 读出来的 x64 里立刻能看出比较端口 3333、检查 DNS TXT query 这类条件。

### 6.4 键盘 LED 的 Morse（PlaidCTF 2013）

二进制用 `ioctl(fd, KDSETLED, v)` 点键盘的 Num/Caps/Scroll 灯，亮灭时长就是 Morse。

```bash
# 1) 先去掉 ptrace 反调试：把 call 换成 5 个 NOP（0x90）
python3 -c "
d = open('binary','rb').read()
d = d[:0x72b] + b'\x90'*5 + d[0x730:]
open('patched','wb').write(d)"
# 2) 抓所有 LED 状态切换
strace -e ioctl ./patched 2>&1 | grep KDSETLED > leds.txt
# 3) 短亮 250ms = 点，长亮 750ms = 划；字符内间隔 1 单位、字符间 3、词间 7
```

要点：需要能访问 `/dev/console`（在真终端里跑，不是 SSH 无 tty）；`strace -tt` 一并拿时间戳，直接按相邻调用时间差分类点/划。

## 七、桌面壳与资源容器

### 7.1 Electron：拆 asar，然后盯 native（RootAccess2026）

Electron 的 JS 层通常只是壳，**敏感逻辑在 `.node`/`.so`/`.dll` 里**。

```bash
npm install -g @electron/asar
asar extract resources/app.asar app_extracted/
find app_extracted/ -name "*.node" -o -name "*.so" -o -name "*vault*" -o -name "*auth*"
grep -r "spawn\|execFile\|ffi\|require.*native" app_extracted/     # 看 JS 怎么调 native
```

要点：
- JS 里往往**明文写着口令校验流程**，甚至直接给出 native 期望的输入格式；先读 JS 再逆二进制。
- 密文常放在 native 的 `.data`/`.rodata`；典型组合是「常量 XOR + 位循环移位 + 口令字节 XOR」，逐字节可逆。

### 7.2 Tauri：资产是 Brotli，编进可执行文件里

Tauri（Rust）把前端资产**压缩后静态编入可执行文件**，所以既没有 `app.asar`，资源目录里也什么都没有。

1. 在 IDA 里搜 `index.html` 的 xref，落在资产索引表（asset map）附近；Tauri 的生成逻辑见 `tauri-codegen/src/embedded_assets.rs`。
2. 顺着索引表拿到每个资产的（路径 → 偏移 / 长度），把 blob dump 出来。
3. `pip install brotli` 后逐块 `brotli.decompress`，前端 JS 就出来了。

要点：
- 判定：Windows/Linux 上是个 Rust 编的单文件，字符串里有 `tauri` / `__TAURI` / `WebView2`，但翻遍目录都没有 asar。
- 资产可能带哈希/密钥前缀（Tauri 的 `settings` 里能改），解压缩报错时先 dump 原始块看前 16 字节是不是 Brotli 魔数 / 是否要跳过密钥段。

### 7.3 Rust serde_json：字段名按 visitor 调用顺序拼起来（PascalCTF 2026）

程序从 stdin 读 JSON，`serde_json` 反序列化后只打印成功/失败。**flag 就是 schema 里所有键按顺序拼起来**。

1. 反汇编 serde 生成的 `Visitor` 实现。
2. `visit_map` / `visit_seq` 里逐个 `match` 的键名就是期望字段（字符串常量就在那儿）。
3. 方法名给类型：`visit_str` 字符串、`visit_u64` 数字、`visit_bool` 布尔、`visit_seq` 数组。
4. 按调用层次还原嵌套结构，键名按下标顺序串起来即 flag。

```json
{"pascal":"CTF","CTF":2026,"crab":{"I_":true,"cr4bs":1337,"crabby":{"l0v3_":["rust"],"r3vv1ng_":42}}}
```

要点：键名在 `match` 里是**按 serde 生成顺序**出现的，别按字母序抄；嵌套靠 `visit_map` 的调用栈深度判断。

### 7.4 Godot 加密 .pck

```bash
# KeyDot 从可执行文件里抠出加密 key，然后 gdsdecomp 解包
# 1) KeyDot <game.exe>            → 得到 32/64 字节 key
# 2) gdsdecomp GUI / CLI，填 key，解出 project.godot + 资源
```

要点：解出来的是**游戏工程**，直接搜索脚本与场景里的字符串/明文常量；`project.godot` 里能确认引擎版本（版本不对 gdsdecomp 可能解析失败）。

### 7.5 Roblox `.rbxlbin`：版本历史里才有真 flag（0xFun 2026）

```bash
# 从游戏页面 HTML 里抠出 placeId / universeId，带 cookie 逐个版本拖
curl -H "Cookie: .ROBLOSECURITY=..." \
  "https://assetdelivery.roblox.com/v2/assetId/{placeId}/version/1" -o place_v1.rbxlbin
```

- `.rbxlbin` 是 chunk 流：**INST**（类与引用 ID）、**PROP**（实例字段，`Script.Source` 就在这）、**PRNT**（父子关系）。
- 解 chunk 后遍历 `PROP`，把 `Script.Source` / `LocalScript.Source` 全 dump 出来，**跨版本 diff**。
- **最新版可能是 decoy**；看到「最新版里是假 flag / 什么都没删干净」就继续往旧版本拖。

## 八、编码层的怪癖

### 8.1 IBM AS/400 SAVF 是 EBCDIC（EKOPARTY 2017）

主 frame 的存盘文件，字符集是 EBCDIC 不是 ASCII，flag 还和噪声交错（取 2 跳 2）。

```python
data = open('savefile.savf', 'rb').read()
text = data.decode('cp500', errors='ignore')        # cp500 = IBM EBCDIC International
cand = [c for c in text if c.isupper() or c == '_'] # 先看整体分布是否像 flag
flag = ''.join(text[i] for i in range(0, len(text), 4)   # 取 2 跳 2 的一种常见形式
               if text[i].isupper() or text[i] == '_')
```

要点：先 `cp500` 解码再看字符分布，**别在解码前搜 ASCII 串**；交错步长靠观察分布定（取 2 跳 2、取 1 跳 3 都常见），flag 字符集（大写 + 下划线 + 花括号）是最省事的筛子。

### 8.2 OpenType 连字藏信息（Hack The Vote 2016）

自定义字体的 `GSUB` 表把「可见字符序列」映射到别的字形——看起来打的是 A，渲染出的是 B。

```bash
pip install fonttools
ttx font.otf                      # 转成 XML
grep -A5 'LigatureSubst' font.ttx
```

```python
from fontTools.ttLib import TTFont
gsub = TTFont('font.otf')['GSUB']
for lookup in gsub.table.LookupList.Lookup:
    for sub in lookup.SubTable:
        for first, ligs in getattr(sub, 'ligatures', {}).items():
            for lig in ligs:
                print([first] + lig.Component, '->', lig.LigGlyph)   # 输入序列 -> 输出字形
```

要点：`ttx` 的 XML 里搜 `LigatureSubst` 最快；反推时按「输入序列 → 输出字形」倒着读，注意一个 lookup 里可能有大量常规排版连字（`fi`、`ffi`），把非标准字形名挑出来。

### 8.3 批量 crackme：objdump 抽立即数（DEF CON 2017）

几十到上千个同构 binary，每个只有常量不同——**完全不执行**，纯文本解析反推：

```bash
objdump -M intel -d $binary | grep -P "cmp\s+rdi" | grep -oP "0x\w{1,2}" | xxd -r -p
```

```python
import subprocess, re, glob
for b in sorted(glob.glob('crackmes/*')):
    asm = subprocess.check_output(['objdump', '-M', 'intel', '-d', b]).decode()
    ops = re.findall(r'(add|sub)\s+rdi,(0x\w+)', asm)
    target = int(re.search(r'cmp\s+rdi,(0x\w+)', asm).group(1), 16)
    for op, val in reversed(ops):                      # 从 cmp 往回逆算
        target = target - int(val, 16) if op == 'add' else target + int(val, 16)
    print(chr(target & 0xff), end='')
```

要点：先把运算序列按出现顺序取出来，**逆序**施加到 `cmp` 的目标值上；同构题一律脚本化，手做第一个只为定模式。

## 九、高频坑速查

| 现象 | 真实原因 | 处置 |
|---|---|---|
| BF 静态数出的字符串全错位 | 把所有 `+` 一路加总，没按 `,` 分段 | 按 `,` split，逐段遇 `.[]><` 就停（§二.1） |
| BF 读入计数毫无规律 | 没建 `[`/`]` 配对表，跳转错 | 先 `build_braces`，再跑读数（§二.2、§三） |
| 候选字符读数全相同 | baseline 用了空前缀 | baseline 用 `flag + [候选]`，判据 `reads > base` |
| FRACTRAN 反向跑成死循环 | 对调后重排了分数 | 保持表的原始顺序（§5.1） |
| Make 模拟器状态越界 | 状态字母表推断错（`chr(ord('A')+bits&0x3F)`） | 先按字数定状态数，再确认 `H` |
| BWT 反演出来是乱码 | 取了排序表第一行就当原文 | n 行都要当候选，用结构约束筛（§5.3） |
| Sage `solve_right` 在 mod 2^32 下报错 | 主元不可逆，Z/2^32Z 不是域 | 退回 2-adic lifting 或 z3（`method_constraint_solver.md` §四） |
| 找不到 `app.asar` 就认为不是 Web 壳 | Tauri 把资产 Brotli 编进 exe | 搜 `index.html` xref + `brotli.decompress`（§7.2） |
| Roblox 解出来是假 flag | 只拿了最新版本 | 按 version/1 往旧版拖，diff `Script.Source`（§7.5） |
| serde_json 的 flag 乱序 | 按字母序抄键名 | 按 `visit_map` 的 match 顺序读（§7.3） |
| Verilog 判定条件永不成立 | 把动作用 1 cycle 算 | 从 `always` 分支数 cycle，tap 才对得上（§6.1） |
| Xtensa 固件全是垃圾指令 | 用了 ARM/MIPS 架构 | `r2 -a xtensa -b 32` + ROM 符号 |
| BPF 反汇编一团糟 | 没开 JIT | `bpf_jit_enable=1`，从 dmesg 读 x64（§6.3） |
| SAVF 里搜不到 ASCII 串 | 文件是 EBCDIC | `cp500` 解码后再搜（§8.1） |

---

**延伸**：`method_sidechannel_oracle.md`（读入次数/信号数/覆盖率这类 oracle 的通用姿势）· `method_constraint_solver.md`（GF(2^8)、mod 2^32、LLL/CVP、Z3）· `method_emulation_oracle.md`（Unicorn 快照当 oracle、VM dispatch hook）

**归属**：要点提炼自上游技能包 `ctf-reverse`（ljagiello/ctf-skills, MIT License, Copyright (c) 2026 Lukasz Jagiello）的 `languages.md`（Brainfuck 静态/读入计数/惯用法三节、OPAL、FRACTRAN、GNU Make 图灵机）、`languages-platforms.md`（Roblox、Godot、Rust serde_json、Verilog、Electron、AS/400 SAVF、Glulx）、`patterns-ctf-3.md`（BWT 无终止符、OpenType GSUB、KDSETLED Morse、ESP32/Xtensa、批量 objdump、BPF JIT）、`field-notes.md`（Tauri Brotli 资产）；Tauri 解包步骤、BF 解释器与括号表、Verilog 贪心推进等工程细节为按本工具能力补充的说明，非上游原文。

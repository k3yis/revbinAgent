---
name: ctf-vm
description: 自定义 VM / 字节码解释器 / 虚拟机保护题的入口与判型：先看反编译结构定形态（标准 dispatch、单指令 NAND-only、大数组电路型、native 分段 dispatch、异常驱动 SMC），再选 vm_disasm / emu_trace+ida_apply_trace / 复刻模拟器 / z3 / Frida 爆破 / Unicorn；含 handler 语义抽取（snapshot_diff）、必拿数据清单、踩坑与商业壳边界。
license: MIT
metadata:
  user-invocable: "true"
---

# VM / 字节码题：判型 → 取证 → 还原

> 本文是 VM 题的**入口与路由**：只写"怎么判型、第一步用什么工具、去哪读正文"。
> 各形态的完整做法在 `ctf-reverse-binary` §4、`ctf-reverse-total` §七、`ctf-obfuscation` §5.1，
> 命中形态后照表跳过去，**不要**留在本文重学一遍。

## 0. 先确认是不是 VM 题（不是 VM 就别读本文）

命中两条以上即按 VM 处理：

- 有一个**取指-译码-执行**大循环（`while(1){ switch(pc[ip]) … }`，或按操作数符号位分流）
- `.data`/附件里有一张**大表**（几百到几十万项），main 里 `memcpy/qmemcpy` 或 `= [ … ]` 把它拷进缓冲区
- 反编译里算术极碎（大量 `^ & | << >> + -`）但**控制流很规律**
- 换个输入重跑，步数/路径几乎不变，输出却总是失败串（**恒定控制流**）

反向排除：只是"每个块都跳回同一个 switch、但有真实分支"= 编译器级平坦化 → `ctf-obf-llvm-mba`，不是本文。
单纯"手算不完的大循环校验" → `ctf-reverse-tooling`（z3/暴力），也不是本文。

**还有两种"看着像 VM 但不是"**：

- **全篇几乎只有 `mov`**（算术、跳转都由 `mov` 拼出来，如 `mov [esp], addr; ret`）→ 是 **movfuscator** 混淆，
  机器码级混淆而非字节码 VM：按指令级仿真/去混淆处理（`demovfuscator` 若有条件可试；否则 Unicorn 逐条解释按语义跑），
  静态反编译只会看到一片数据搬运 → `ctf-obf-llvm-mba`
- **学术 obfuscator 生成**（Tigress 的 `-vm`/`-flatten`/`-encode` 一类）：**handler 每次生成都不同**，
  还可能是多套 handler 变体、VM 里嵌 VM、字节码运行期逐条解密 → 仍按本文标准形态走（判型→取证→语义），
  但别指望通用脚本或现成工具一把梭

## 1. 判型表（看反编译结构，30 秒定形态）

| 反编译里看到什么 | 形态 | 第一步 | 完整正文 |
|---|---|---|---|
| `switch(dst[pc])`、case 8~15 个，操作是读输入/算术/写回/比较 | 标准 dispatch VM | 按 case 复刻小型模拟器 | `ctf-reverse-binary` §4 |
| 没有 switch，循环里只有一条 `v[a]=~(v[b]&v[c])` 反复执行 | 单指令 VM（NAND-only） | 看输入是否被独立变换 → 直接 z3 | `ctf-reverse-binary` §4.1 |
| 几万项平坦数组 + **变长**指令 + 恒定控制流 | 大数组电路型 | `vm_disasm` 切基本块 | `ctf-reverse-binary` §4.2 |
| 大量互不相连的短段 + `jmp rax` / `jmp [table+idx*8]`，段号运行期算出 | native 分段 dispatch | `emu_trace` → `ida_apply_trace` | `ctf-obfuscation` §5.1 |
| 逐条解密→执行→再加密，配 SIGTRAP/SIGSEGV handler | 异常驱动 SMC | 进程内取证，**不要单步** | `ctf-reverse-total` §9.3 + `ctf-antidebug` 的「故障驱动 VM + 反调试」 |

前四种就是 `ctf-reverse-total` §七 的四种形态；第五种是 native 代码级的写法——
本质相同（**跳转目标/指令体只在运行期存在**），只是载体是机器码而非字节码数组。

## 2. 第一步永远是取证，不是写模拟器

字节码本身就是程序。先把程序切成基本块/控制流，几十万项数组靠人眼是读不动的。

### 2.1 数组字面量型（HTML/JS/Python 里的 `m_mem = […]`）→ `vm_disasm`

```js
vm_disasm({ path: "attachment.html", array: "m_mem" })   // 或用 source 传文本
```

它做的事（全确定性，不猜语义）：提取数字数组 → 按 opcode 取值集中度推断定长/变长 → 切指令 →
建基本块与跳转边 → 统计每个 opcode 的频次与操作数形态 → **生成可运行的 Python 骨架**。

- 报告可信度看两点：**覆盖率**（应接近 100%）与**类型分布**（应只有少数几种）。
  定长硬切会切出几万种"opcode"、1 个基本块 → 立刻用 `layout` 显式指定（如 `layout: ["op","a","b","c"]`）。
- 骨架里**每个 opcode 的语义都是 `TODO`**：工具不知道 op 0x03 是加法还是输出，
  必须按 §3 从反编译逐条确认后再填。硬塞"看起来合理"的语义只会产出假结果。
- 数组是**运行期解码**得来（不是字面量）→ 先还原成明文数组再调它，否则工具只能看到密文。

### 2.2 native 分段 dispatch → `emu_trace` + `ida_apply_trace`

```js
emu_trace({ binary: "/tmp/chall", start: "0x401006", mode: "function" })  // 目标须是 ELF
// → 摘要里的 `IND <跳转点> -> N targets: v=<段号> <段地址>` 就是段号→段地址映射
ida_apply_trace({ trace: "emu_trace.json" })   // 回填 create_insn / add_cref / add_func
```

- 回填成功的标志：反编译里出现完整 `while/for`，循环体只剩算术与少量 `if`。
- 还缺段 → `ida_apply_trace({ trace, code_ranges: true })`（把执行过的区间整体 MakeCode）。
- 动态链接 ELF（有 `PT_INTERP`）**别用 `mode:"entry"`**（入口是 `ld.so`，仿真不出来）；
  PE 上的分段 dispatch 用 `x64dbg` 记录跳转，`emu_trace` 只面向 ELF。
- 与 `angr_solve` 分工：emu_trace 只求"跑通 + 看清结构"，快几百倍；结构仍读不懂再上符号执行。

### 2.3 反编译能读但语义可疑 → `ida_dbg` 三个运行期原语

```js
ida_dbg({ action: "snapshot_diff", regions: [{ addr: "0x13200", size: 216 }], mode: "until_return" })
ida_dbg({ action: "global_reads", func: "sub_4638" })
ida_dbg({ action: "force_continue", set: [{ reg: "eax", value: 1 }], then: "continue", repeat: 6, bp_addr: "0x46bd" })
```

用法细节（mode 取值、GLOBAL_REFS/STRIDES 怎么读）见 `ctf-obfuscation` §5.3。

## 3. handler 语义怎么定（这一步不能省，也不能猜）

1. **定位 handler 表**：标准 dispatch 型看 switch 跳表；`jmp [base + op*8]` 型看 base 表的长度（= opcode 上界）。
2. **一次定一个 opcode**，三选一（按可得性从上到下）：
   - 反编译读 case 体：只看"读了哪个寄存器 / 写到哪 / 算了什么"；
   - 反编译读不懂 → `snapshot_diff` 量效果（改前改后的逐字节 diff 就是它的语义）；
   - 有真实二进制可跑 → 在 handler 入口下断，看寄存器/内存变化。
3. **填完必须用已知输入自检**：先让程序打印出 banner/提示串，确认管道通了再反解。
   猜错语义的典型症状是"能跑出一串可打印字符但校验不过"——回 §3 重定语义，别去改求解器。

## 4. 求解路线决策（按代价从低到高）

| 条件 | 路线 | 工具 |
|---|---|---|
| 每个输入位置被独立变换（`out[i] = f_i(in[i])`）| 逐位暴力 32~126 | 自己写脚本 / `run_python` |
| 变换可逆（xor / 加减 / 移位 / swap+add 等双射）| 逆序回退 | `rev_solve`（带正逆互逆自检，只有 `VERIFY=PASS` 才算真解）|
| 约束是异或链 / 等式组 | z3 建模 | `z3_solve` |
| 校验单位是 1~2 字节、程序能跑 | Frida 逐位爆破 | `ctf-reverse-binary` §4.4.2 框架 |
| 全程要跑通但不想翻译逻辑 | Unicorn 黑盒模拟 | `ctf-reverse-tooling`（Unicorn）|
| 分支爆炸、静态读不动 | 符号执行 | `angr_solve` |

顺序原则：**能倒着走就别 z3，能 z3 就别 angr**。含 `&` 掩码 / `|` / 查表 S-box 的循环不可逆，直接跳到 z3 或 angr。

## 5. 必拿数据（缺一不可，代码与数据同等重要）

1. 解释器**完整反编译**（所有 case / handler 分支）
2. 字节码表、常量表的**原始数据**：地址 + 按元素宽度小端解码（int32 数组 = 4 字节小端转 int）
3. refs 里被引用的全局（`src_`、密文表、格式串）要全部读出来

**只有解释器没有字节码表 = 不可解**，不要臆测。

## 6. 踩坑速查（都是实测踩过的）

- 校验常量按**有符号 int8** 存：`-89` 即 `0xA7`，比较两边都要 `& 0xff`
- "就地写回" opcode 会覆写输入缓冲 → 模拟器不能跳步
- 大数组型 **mem 必须可扩容**：结果会写到程序区之外的下标（直接 `list(MEM_INIT)` 会 IndexError）
- **恒定控制流 ≠ 无解**：失败串是常量输出，说明"选择"发生在数据单元上而非跳转上
- **z3 副本陷阱**：符号化 flag 时必须先 `encoded = encode(flag.copy())`，否则解出的值满足约束但不是真 flag
- 伪指令上千行 → **循环分割识别法**：找一个"边界指令"（固定寄存器被赋值 / `jmp to fun0`）切块，只分析第一块（`ctf-reverse-binary` §4.4.1）
- 只抓到"一行的常量" → `global_reads` 确认该函数只处理一行、调用方在循环里喂多次

## 7. 商业壳（VMProtect / Themida）边界

先判是不是壳：`diec_scan` 有壳标识 → 先脱壳（`x64dbg` 的 `dump.module` + `dump.fix_iat`）再谈 VM。
壳内 VM 段**不做全量 devirtualize**：优先动态拿数据（Hook 加密/比较 API、dump 解密后的缓冲区）。
确实需要静态 devirtualize 时的工具边界（仅本地题目 / 自有样本）见 `ctf-reverse-binary` §1.2.1（VMPAttack / NoVmp）。
想长期复用同一套 ISA：可以给它的指令集写 Ghidra **Sleigh 处理器规格（`.slaspec`）**，之后就能直接反编译字节码——
一次性成本不低，只在同一 VM 反复出现（多 flag / 多关卡 / 长挑战）时才值得。

## 8. 交叉引用

- 反调试 × VM（TLS 回调先于 main、异常自检、看门狗）→ `ctf-antidebug`、`ctf-reverse-binary` §4.3
- 分段 dispatch / 混淆 handler / 运行期原语 → `ctf-obfuscation` §5.1、§5.3
- 单指令 NAND-only 完整案例与 z3 模板 → `ctf-reverse-binary` §4.1、§4.4.3
- Unicorn 快照爆破 / MMIO / errno 分流 → `ctf-reverse-tooling`
- JS 层 JSVMP → `ctf-jsreverse`；Android 侧 DEX/so 加固 → `ctf-reverse-android`
- 静态读不动时的定向动态调试纪律 → `ctf-reverse-binary` §6.1

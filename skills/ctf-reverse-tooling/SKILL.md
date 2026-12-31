---
name: ctf-reverse-tooling
description: 自动化求解工具链：Z3 约束求解（含 z3_solve 工具、查表 ULT、回代验证）、angr 符号执行、Unicorn 模拟执行与黑盒调用式暴力、**代数结构求解 arx_solve**（GF(2) 线性映射反解/矩阵求逆/三轮 Feistel 换元把 2^64 降到 2^32、C 版 18 秒跑完）、**加密 blob 离线解密 blob_decrypt**、迷宫/自定义规则题、逐位独立爆破。遇到"逻辑能读懂但手算不完"（逐字节校验、大循环、约束方程组、可逆轮函数 + 线性混合）、或程序无法直接运行/需要模拟执行时使用；也含混合位宽 retf 的模拟器接力与桌面壳拆包（ASAR / Tauri Brotli / Godot / Roblox）。
license: MIT
metadata:
  user-invocable: "true"
---

# 自动化求解工具链（Z3 / angr / Unicorn）

## 何时用哪把锤子（按成本从低到高）

| 题目特征 | 工具 | 为什么 |
|---|---|---|
| 逐字节/逐位独立校验，每字符规则清晰 | **Z3** | 把校验逻辑翻译成约束，一次求解；比手写爆破稳 |
| 校验逻辑复杂但有明确方程（异或链、循环移位、AES 单字节） | **Z3** | 约束表达式直接编码 |
| 输入经过大量分支/间接跳转，静态读不动 | **angr** | 免翻译，直接符号执行到目标地址 |
| 程序是自写 VM / 自定义字节码 | **Unicorn** | 只模拟执行，不改写逻辑；比人肉复刻解释器可靠 |
| 程序依赖特定环境跑不起来（无源码、架构不对） | **Unicorn** | 只跑关心的那段代码 |
| **校验 = 线性混合 + 可逆轮函数**（Feistel/ARX + GF(2) 矩阵） | **`arx_solve`** | 手推矩阵极容易错；工具做确定性代数。**先把 2^64 化简到 2^32** |
| 校验函数被**加密存成 blob**，运行期 stub 解密后执行 | **`blob_decrypt`** | 纯数据变换，离线可复现，不必跑程序 |
| ELF 元数据自相矛盾（TEXTREL / Relasz 不符 / 页尾藏数据） | **`elf_anomaly`** | 找"藏在段外但在映射内"的东西 |
| 迷宫/棋盘/状态机类（走法即输入） | **BFS/DFS + 模拟器** | 见文末"迷宫题" |
| 逐字节校验且每个位置可独立（无跨位依赖） | **并行暴力** | 比 Z3 更省心，见文末 |
| 校验**完全不可读**，但程序对外可测（耗时 / 指令数 / 信号数 / 覆盖率） | **侧信道探针** | 把"猜对多少前缀"编码成标量；见 `wiki/reverse/method_sidechannel_oracle.md` |
| 校验状态随**执行路径/指令条数/自解密层数**累积 | **模拟器即 oracle** | Unicorn 快照逐候选 restore，别去逆算法；见 `wiki/reverse/method_emulation_oracle.md` |
| 校验是**线性 + 小范围约束**（N² 常量表 / 64-bit 目标 / 一行布尔表达式） | **代数反演** | GF(2^8) 消元 / LLL·CVP / Z3，见 `wiki/reverse/method_constraint_solver.md` |

**判断口诀**：能独立爆破→先爆破（最省）；有跨位依赖/大循环→Z3；静态读不动→angr；自写 VM→Unicorn；**加密 blob→先解 blob 再谈算法**；**可逆轮函数→arx_solve 别手推**。

## 0. 三条"先做这个再做那个"的硬顺序（实测三题沉淀）

1. **先 `elf_anomaly` / `scan_crypto` 看结构，再反编译**。
   ELFStudy 题的校验逻辑不在任何函数里——它在页尾缝隙、靠重定位自解密。
   直接反编译会看到一堆空函数（`endbr64;nop×8;ret`），然后误判"这题没逻辑"。

2. **先 `blob_decrypt` 解出明文，再谈算法识别**。
   密文上跑 `scan_crypto` 当然"未发现算法指纹"——那是对的。
   解出 blob 后再扫，常量/结构才会浮现。

3. **先化简搜索空间，再上算力**。
   三轮 Feistel 直接枚举是 2^64（不可能）。用 `t = U^V^W` 换元降到 2^32，
   再用 C + `-O3`（**不要用 Python**，慢 30 倍）。
   实测：C 版 2^32 单核 **18 秒**，Python 版要 40 分钟。

## 1. Z3 约束求解

### 基本范式
```python
from z3 import *

s = Solver()
flag = [BitVec(f'c{i}', 8) for i in range(N)]   # 每字节一个 8 位位向量
# 可打印字符约束（关键：不加约束会解出乱码）
for c in flag:
    s.add(c >= 0x20, c <= 0x7e)
# 把题目校验逻辑逐行翻译成约束（异或/加/移位/查表）
for i in range(N):
    s.add( (flag[i] ^ KEY[i]) + SHIFT[i] == EXPECT[i] )
if s.check() == sat:
    m = s.model()
    print(bytes([m[c].as_long() for c in flag]))
```

**本工具环境优先用 `z3_solve` 工具**（不必自己写完整脚本）：只给约束代码，工具自动补
`from z3 import *` / `Solver` / `check` / 结果提取，并返回结构化 JSON：
```jsonc
{"status":"sat","model":{"f0":102,"f1":108},"summary":"f0=0x66(f), f1=0x6c(l)",
 "as_bytes_hex":"666c61...","as_text":"flag..."}
```
`as_text` 会按变量名数字后缀排序拼接字节 —— 直接看就是 flag 明文，省掉自己拼串。
`status` 四态：`sat` / `unsat`（约束无解，有效结果）/ `unknown`（超时）/ `error`（代码错）。

- **逐字节翻译**：把反编译代码里的校验循环，一条语句一条约束地抄过来，不要试图"化简"
- **跨字节依赖**（如 `flag[i]` 依赖 `flag[i-1]`）也直接写进约束即可，Z3 会处理
- 常见运算符映射：`+ → +`、`^ → ^`、`<< n → << n`、`>> n` 要用 `LShR`（逻辑右移）而非 `>>`（算术右移，会带符号位）

### 高频坑
- **符号位**：`BitVec(...,8)` 是**有符号**。涉及右移用 `LShR(x, n)`；比较常量时若原码用 `int8_t`，两边都要 `& 0xff`（`BitVecVal(x & 0xff, 8)`）
- **乘加混合**：`BitVec` 的加减乘都会自动模 2^8/2^32，与原 C 代码一致，无需手动 `&`
- **超时**：约束太多时 `s.set('timeout', 30000)`；仍超时说明该逐位拆解或换工具
- **无解**：先检查是不是漏了可打印约束方向、常量字节序反了、或运算用了有符号移位
- **`^` 只对 BitVec 成立**（D3CTF/强网杯实战踩过）：`Int('x') ^ Int('y')` 直接抛
  `unsupported operand type(s) for ^`。位运算一律用 `BitVec`；纯整数算术才用 `Int`。
- **别把"unsat"当工具失败**：unsat 说明约束组自相矛盾，是**有价值的负结果** ——
  回头验证推导（常见原因：把 `>>` 写成算术右移、常量字节序反了、漏了某条前置约束）。
  此时去改工具或换方法都是浪费。
- **乘除不互素导致无解**（强网杯实测）：`v * 0x1234 ≡ C (mod 2^32)` 当 `0x1234` 为偶数时
  左边的高位被清零，右边若奇数则必然无解。先验算 `gcd(乘数, 2^32)` 再决定能否用乘法约束。
- **`ZeroExt` 宽度要对，参数顺序更容易错**：8 位加到 32 位做异或前必须扩位，直接
  `b ^ INT32CONST` 会变成 8 位截断，解出来看似"对"但校验不过。
  ⚠️ z3 原生签名是 **`ZeroExt(位宽, 值)`**（位宽在前），按直觉写 `ZeroExt(b, 24)` 会抛
  `Z3Exception: First argument must be an integer`。本工具的 `zext` **两种顺序都接受**
  （`zext(b, 24)` 与 `zext(24, b)` 等价），但直接调 z3 原生的 `ZeroExt` 时必须位宽在前。
- **查表必须用无符号比较（ULT）—— 最隐蔽的坑**：把 256 字节 S 盒展开成 If 树时，
  写 `If(v < table[m][0], left, right)` 里 z3 会按**有符号**比较，索引 ≥ 0x80 被当成负数，
  **前 128 项全部查错**（实测 128/256 错），外部表现就是"约束明明有解却报 unsat"，
  极难定位。正确写法：`If(ULT(v, BitVecVal(k, 8)), left, right)`。
  本工具已内置 `lookup_expr(变量, [(索引,值),...])` 辅助（内部用 ULT + 平衡树），
  直接调用即可，不要自己拼 If 链。
- **`BitVec` 之间累加要逐步 `& 0xff`**：`acc = acc + b[i-1] + 1` 在 8 位下会自动取模，
  但写成 `sum(b) + i` 这种"先求和再截断"就与 C 的 `uint8_t` 逐步累加语义不同，
  会凭空制造无解。逐字节累加链要写成 `acc = (acc + b + BitVecVal(1,8)) & 0xff`。
- **不要把约束拼成大字符串再 exec**：字符串与 BitVec 相加会走 `__radd__` 触发
  `parser error`；且长约束（S 盒展开后可达 8 万字符）会撞 Windows 命令行 32K 上限。
  用 z3 的表达式 API 直接建树，或至少让源码保持"几十行 + 表字面量"的形态。
- **解出后必须回代验证**（Hello-CTF crypto/z3 的硬性要求）：模型可能绕过你没写进去的
  隐式约束（类型宽度溢出、可打印域、前缀）。把 `model` 的字节**喂回原校验函数**跑一遍，
  相等才算解出；`as_text` 看着像 flag 不算证据。
- **多解要显式排除再枚举**：`sat` 只保证给一个解。需要判断唯一性时加
  `s.add(Or([x != m[x] for x in flag]))` 再 `check()`，第二次仍 `sat` 说明这题有多个输入
  （这时用可打印域 + `flag{` 前缀收紧，或确认题目校验是否本就多解）。
- **位宽选错是最常见的"解不出来"**：位级运算（异或/移位/截断）必须 `BitVec`；
  `Int` 上做 `^` 直接抛异常，而把本该 8 位的量建成 32 位会让截断约束失效、解出错误字节。
  先按反编译里的变量声明定宽度，再看是否需要 `ZeroExt/SignExt` 对齐。


## 2. angr 符号执行

### 基本范式
```python
import angr, claripy
p = angr.Project('./challenge', auto_load_libs=False)
flag = claripy.BVS('flag', 8 * LEN)          # LEN = 输入长度（从题面/scanf 宽度推）
st = p.factory.entry_state(stdin=flag)
for c in flag.chop(8):                        # 约束可打印
    st.solver.add(c >= 0x20, c <= 0x7e)
sm = p.factory.simulation_manager(st)
sm.explore(find=0x400123, avoid=0x400456)     # find=正确分支地址, avoid=错误分支
if sm.found:
    print(sm.found[0].posix.dumps(0))         # 0=stdin
```
- `find` / `avoid` 给**地址**（IDA 里"正确"分支与"错误"分支的地址）
- 入口若是库函数/自定义 `main`：`p.factory.call_state(addr, arg)` 直接调函数
- 慢是常态：先用 `find`/`avoid` 收窄，不要全程序探索

### 高频坑
- **输入长度未知**：从 `scanf("%20s")` / `read(0,buf,32)` / 题面提示推；用错长度会一直无解
- **`auto_load_libs=False`**：默认加载 libc 会拖慢十几倍，先关掉
- **hook 掉无关函数**：`p.hook(addr, angr.SIM_PROCEDURES['stubs']['ReturnUnconstrained']())` 跳过反调试/sleep
- **状态爆炸**：`sm.explore(step_func=...)` 限制；或改用 Z3（能翻译就别用 angr）
- **环境依赖**：需要 argv/env 时用 `entry_state(args=[...], env={...})`

### 常用写法（改 `angr_solve` 生成的脚本，不从零写）

`angr_solve({binary, find, avoid, main})` 已经处理了两件硬事：**用 `call_state` 从主函数进入**（不用 `entry_state`，否则先进 `__libc_start_main` 直接耗尽）与 **hook 间接跳转点**。下面这些是它不生成、要自己加的模式（整理自 angr cookbook，按命中率排序）：

1. **find 用输出谓词而非地址**（PIE / 间接调用时地址不定）：
   `sm.explore(find=lambda s: b"Correct" in s.posix.dumps(1), avoid=lambda s: b"Wrong" in s.posix.dumps(1))`
2. **hook `strcmp`/`memcmp` 反读期望值**（"输入对但说 wrong" 的第一手段）：写一个 `SimProcedure`，在 `run(self, s1, s2)` 里把两个指针存进 `self.state.globals`，返回 `claripy.If(str1 == str2, BVV(0,32), BVV(1,32))`；拿到 `found` 后 `addr = found.solver.eval(found.globals['cmp_s2'])`，再 `found.memory.load(addr, 32)` 就是期望串
3. **从校验函数直接起**（跳过初始化与 IO）：`blank_state(addr=CHECK)` + `state.memory.store(BUF, flag)` + 按 ABI 设 `state.regs.rdi/rsi` + `state.stack_push(0xDEADBEEF)` 当假返回地址
4. **多阶段顺序校验**：每阶段新建一个 `simulation_manager(state)` 去 `explore(find=stage_i, avoid=...)`，取 `found[0]` 当下一阶段的 `state`（逐段打印，一眼看出卡在哪一段）
5. **`rand()` 变确定**：hook 成返回常量的 `SimProcedure`（`srand` 保留 libc 的），否则约束每次都不一样
6. **路径爆炸三件套**：`sm.use_technique(angr.exploration_techniques.Veritesting())`（每字符一个分支时最有效）、`DFS()`（路径深）、`add_options=angr.options.unicorn`（大部分数据是具体值时提速）
7. **argv / 文件输入**：`full_init_state(args=['./chal', flag])`；文件用 `angr.SimFile('flag.txt', content=flag)` 放进 `entry_state(fs={...})`
8. **收紧约束**：已知前缀（`flag` 头）和结尾字符直接 `add`，中间用 `Or` 限定字符集 —— 通常比"只加可打印"快一个数量级
9. 加了 `unicorn` 选项后行为异常（自写 hook 不生效/报错）→ 先去掉该选项对照一次，再判是 angr 的问题还是题目的问题

## 3. Unicorn 模拟执行

### 基本范式（模拟自写 VM / 一段 native 代码）
```python
from unicorn import *
from unicorn.x86_const import *
mu = Uc(UC_ARCH_X86, UC_MODE_64)
mu.mem_map(0x1000, 0x100000)                 # 映射内存
mu.mem_write(0x1000, code_bytes)              # 写代码
mu.mem_write(0x2000, data_bytes)              # 写常量表
mu.reg_write(UC_X86_REG_RSP, 0x30000)         # 设栈
mu.hook_add(UC_HOOK_CODE, lambda uc,a,s,u: print(hex(a)))  # 可选：指令级 trace
mu.emu_start(0x1000, 0x1000+len(code_bytes))  # 起始地址, 结束地址
print(mu.mem_read(0x2000, 64))                # 读回结果
```
- **内存映射**要按题目地址对齐（页 0x1000），段权限缺一不可（缺写权限会崩）
- **API hook**：库函数（printf/strlen）用 `hook_add(UC_HOOK_CODE, fn, begin=addr, end=addr+1)` 拦截，自己实现返回
- **`mem_read` 越界**会抛 `UC_ERR_READ_UNMAPPED`：映射范围给足（多映射点不亏）

### 高频坑
- **架构/位数选错**：APK 里抽的 so 常见 arm64，用 `UC_ARCH_ARM64, UC_MODE_ARM`；位数错表现为一启动就异常
- **ARM 需设 PC 与 CPSR**：`mu.reg_write(UC_ARM64_REG_PC, addr)`；thumb 模式要设 CPSR 的 T 位
- **x86-64 调用约定**：参数 RCX/RDX/R8/R9；x86 是栈传参，进函数前把栈指针摆好
- **终止地址给错**：给"函数末尾 ret 之后"的地址，或 hook `ret` 指令停

### 3.1 快照式爆破：`context_save/restore`（逐字节 oracle 的正确姿势，20~50× 提速）

**判定**：校验是"逐字节前缀比较"，候选 95 个字符 × N 位；每候选重建一个 `Uc()` 会把 TCG 缓存、映射、hook 全部重来 —— 比快照慢 20~50 倍。

**范式**（warm-up 到检查点 → 存快照 → 每候选 restore）：

```python
mu.emu_start(start, checkpoint)              # 先跑到"输入还没参与"的检查点
base_ctx = mu.context_save()                 # 寄存器 + flags + 段基 + MSR
base_mem = mu.mem_read(DATA, 0x10000)        # 内存要自己存（见坑 1）

def try_byte(prefix, cand):
    mu.context_restore(base_ctx)
    mu.mem_write(DATA, base_mem)             # 回写脏区
    mu.mem_write(DATA, prefix + bytes([cand]))
    try:
        mu.emu_start(mu.reg_read(UC_X86_REG_RIP), END, timeout=500000, count=5000)
    except UcError:
        return False
    return mu.reg_read(UC_X86_REG_RAX) == 0  # 前缀匹配时校验函数返回 0
```

- **坑 1（最容易漏）**：`context_save()` 只存寄存器/隐藏状态，**不含 RAM**。输入缓冲区、堆、模块级计数器、SMC 改过的代码页都要 `mem_read`/`mem_write` 自己还原。只 restore context 会表现为"候选全 False"（第二轮起始状态就不对了）。
- **坑 2**：命中一个字节后要**重新快照**（状态已前进），否则下一位还在旧状态上比。
- **坑 3**：模块级计数器（轮数/步数/指针）不在还原区里也会漂 → 把它所在的页放进 mem 快照，或每候选统一 count 上限。
- **坑 4**：`emu_start` 必须给终止地址 `END`；`timeout`（微秒）与 `count` **同时给时先到先停** —— 它不是重复保险，而是两种不同截断：跑飞靠 `timeout`，循环靠 `count`。想让 hook 里的 `emu_stop()` 生效就配 `UC_HOOK_CODE` 计数（`BLOCK` 更省，只做覆盖率时用）。
- **坑 5**：`context_update(ctx)` 是把当前寄存器写进已有 ctx，用于原地更新、省一次分配。
- **坑 6 — `UcError` 必须按 errno 分流**（否则全部记成"候选不对"，永远查不出真因）：
  - `UC_ERR_INSN_INVALID` → 位数/模式错（thumb 忘 `| 1`、ARM64 当 ARM）或把数据当代码；
  - `UC_ERR_FETCH_UNMAPPED` → 少铺一页 / 跳飞；
  - `UC_ERR_READ_UNMAPPED` / `UC_ERR_WRITE_UNMAPPED` → 少 map 一页（堆/栈映射给大点比回头查便宜）。
- **坑 7 — MMIO / 外设（固件题）**：未映射地址要靠 `UC_HOOK_MEM_INVALID` 回调返 `True` 才继续；轮询式外设（UART 状态字、定时器计数、GPIO）必须在 `UC_HOOK_MEM_READ/WRITE` 里**自己维护状态并自增**，否则 `while(!(TIMER & 1));` 死循环。2.x 的写法是 `mmio_map(base, size, read_cb, None, write_cb, None)`。
- **坑 8 — SMC**：被改过的代码页不重写就还在跑旧字节；快照含代码页时回写也要 `mem_write`（也可以在写 hook 里只记脏页，或用 `mem_protect(..., UC_PROT_READ)` 抓写）。
- **多进程替代**：语料大 / 要隔离时，`context_save` 后 `fork()`，子进程自己用 blob 建 `Uc`；Unicorn 状态跨线程不安全、跨 `fork()` 可用。

**VERIFY / 负对照**：先整跑一遍（或用已知前缀）断言 `try_byte(prefix, 正确字符) == True`；再塞一个错字符必须 `False`。出现"全 True / 全 False" → 快照漏还原（坑 1 / 坑 3）。拼出的输入最后喂回原程序跑通才写 `[VERIFY]`。

### 3.2 混合位宽（`retf` 64↔32）：换实例必须手搬状态

**判定**：64 位代码里出现 `retf` / `retfq` / 远跳（`jmp far`），或段寄存器被改 → 程序在 32 位与 64 位之间来回切。Unicorn 一个 `Uc` 实例的位宽定死，只能开两个实例（`UC_MODE_64` + `UC_MODE_32`）接力。

**接力清单（漏一项就全错）**：
- 通用寄存器：按 32/64 位**截断或零扩展**搬；`RIP`/`EIP` 只取低 32 位
- **`EFLAGS` 必须显式搬**：条件跳转读它，忘搬 = 后续分支随机
- **`XMM0-15` 必须搬**：XMM 寄存器在 32 位模式同样存在，SSE 数据漏搬会算出垃圾（`UC_X86_REG_XMM0`…）
- 内存与栈共享：两个实例映射同一套地址，**栈别放 `0x0`**（空指针解引用会静默成功，本该崩的路径跑通，oracle 判定失效）
- 段基/选择子：32 位实例按 flat 段（CS/DS base 0）处理，别指望自动继承

**VERIFY**：用「已知正确的输入」对照——两个实例接力跑完的返回值必须等于直接在原生进程里跑的结果；只测「有没有崩」会把漏搬寄存器（全 True/全 False）的情况当成通关。

## 3.5 代数结构求解（`arx_solve`，实测 license 题）

**什么时候用**：校验 = 「可逆轮函数」+「线性混合」。典型形态：
```
Y = Feistel3(X) XOR X
out = M · Y            # M 是 GF(2) 上的大矩阵（实测 24×24）
要求 out == target
```
手推矩阵有几十行，任何一行抄错就全错且无从察觉。`arx_solve` 做确定性代数。

### mode=linear：从样本反解 GF(2) 线性映射

给 ≥ nIn 组 `(输入bit数组, 输出bit数组)`，反解 `y = M·x`：
```
arx_solve(mode="linear", nIn=24, nOut=24, pairs=[{in:[...], out:[...]}, ...])
```
- **样本必须线性无关**：只用单位向量最稳（每个输入位单独置 1）
- 样本不足会明确报「秩不足」，**不会**给一个假解
- 输出 `out[i] = in[j] ^ in[k] ...` 形式，可直接对照反汇编核对

### mode=invert：把 `M·Y = target` 解成 `Y = M⁻¹·target`

```
arx_solve(mode="invert", n=24, matrix=[[0/1...], ...])
```
奇异矩阵会报错（**不会**编一个逆矩阵出来）。

### mode=feistel3：三轮 Feistel 逆推（核心）

**结构**：`F_i(x) = x ^ g_i(x)`，`g_i(x) = Q_i · S(P_i · (x ^ k_i))`
（S 是逐字节 S-box，P/Q 是 4×4 GF(2) 可逆矩阵）

**关键化简（把 2^64 降到 2^32）**：
```
设 t = U ^ V ^ W，则：
  g1(U) = t ^ yL
  g2(V) = t
  g3(W) = t ^ yR
⇒ U = g1⁻¹(t ^ yL),  V = g2⁻¹(t),  W = g3⁻¹(t ^ yR)
⇒ 判据：U ^ V ^ W ^ t == 0，只需枚举 32 位 t
命中后：L = W ^ yL,  R = U
```
- **这条恒等式必须先验证再往下做**：拿任一组已知 (L,R) 正向算出 U/V/W，检查三条等式成立。
  不成立说明 g 的定义（k 的异或位置）搞错了——`g⁻¹(z) = P⁻¹·(S⁻¹(Q⁻¹·z)) ^ k`，
  **k 在最外层**，写反了会一直找不到解。
- **`g` / `g⁻¹` 必须互逆**：先单独测 `gInv(g(x)) == x`，别等搜索失败才回头查。

**工具用法**：
```
arx_solve(mode="feistel3", sbox=[256 字节], rounds=[{P,Q,k} × 3], yL=[4], yR=[4], out="/tmp/f3.c")
```
生成**自包含 C 源码**（参数内联），然后：
```bash
gcc -O3 -march=native -o /tmp/f3 /tmp/f3.c && /tmp/f3
```

**为什么必须用 C**：实测同一 2^32 搜索
| 实现 | 耗时 |
|---|---|
| C + `-O3 -march=native` | **18 秒** |
| Python + numpy 向量化 | ~40 分钟 |
| JS（Node） | ~30 分钟（且没有现成的 SIMD） |

**多候选是正常的**：实测同一组参数命中 8 个候选。因为三轮 Feistel 的输出不唯一。
**必须**把每个候选拼成完整输入喂回原程序验证，才知道哪个对——
不要看到第一个就交。

### 常见坑
- **`k` 的位置**：`g(x) = Q·S(P·(x^k))` ⇒ `g⁻¹(z) = P⁻¹·(S⁻¹(Q⁻¹·z)) ^ k`。
  k 在最内层异或，逆的时候要**最外层**异或回来。
- **P/Q 必须可逆**：工具会检查并报"第 i 轮 P 不可逆"。用随机矩阵测代码时容易抽到奇异的。
- **`Y = Feistel3(X) ^ X` 里的那个 `^ X`**：容易漏。yL/yR 是**异或之后**的值。
- **别用 `t` 之外的东西当搜索变量**：直接枚举 (L,R) 是 2^64，只有换元到 t 才降到 2^32。

## 编码链剥层（`recipe` 工具，比手写脚本快）

多层编码（Base64 → ROT → XOR → 栅栏…）不要把每种组合写成一个脚本试。
`recipe` 一次执行**整条变换链**，并给出每层的 printable 比例、熵、hex、预览：

```
recipe(chain=[{op:"base64"},{op:"rot",n:13},{op:"xor",key:"0x5c"},{op:"reverse"}])
```
- 判据：某层之后 **printable 比例跳到 >90%** 且熵明显下降 → 真明文在这一层之下
- 顺序不确定时，把候选链按"解码方向"排（编码是反向叠加的）
- **别把 recipe 当万能**：它是确定性变换，遇到自定义表/魔改算法仍要手写实现

## 迷宫 / 自定义规则题

**识别**：输入被当成"方向串"（wasd/udlr/0123），程序按字符在二维/三维网格上移动，撞墙或越界即失败，走到终点即成功。

**通用解法（写模拟器 + 搜路径，不要手推）**：
1. 从反编译提取**地图数据**（`.data`/`.rodata` 里的字符矩阵或位图）和**移动规则**（哪个字符对应 dx/dy，边界/墙的判定）
2. 写 BFS/DFS：状态 = 坐标（+ 已收集钥匙等），转移 = 四个方向，边权 = 1 或角色代价
3. 回溯路径 → 路径字符串即 flag 主体（可能再套一层编码）
```python
from collections import deque
def solve(maze, start, goal, moves):         # moves={'w':(-1,0),'s':(1,0),'a':(0,-1),'d':(0,1)}
    q, seen, prev = deque([start]), {start}, {}
    while q:
        cur = q.popleft()
        if cur == goal:
            path = []
            while cur != start: d, cur = prev[cur]; path.append(d)
            return ''.join(reversed(path))
        for ch, (dy, dx) in moves.items():
            ny, nx = cur[0]+dy, cur[1]+dx
            if maze[ny][nx] != '#' and (ny, nx) not in seen:
                seen.add((ny, nx)); prev[(ny, nx)] = (ch, cur); q.append((ny, nx))
    return None
```

**变体**：多目标（先拿钥匙再出门）→ 状态加"钥匙位掩码"；移动有代价/带转向限制 → Dijkstra/BFS 按代价；三维或带传送门 → 状态并入坐标。

## 逐位独立暴力（比 Z3 更省心的场景）

当每个位置的输出**只依赖该位置的输入**（`out[i] = f_i(in[i])`，位置间无耦合）：
```python
for i in range(len(expect)):
    for c in range(0x20, 0x7f):              # 可打印字符逐字节试
        if f_i(c) == expect[i]:
            ans.append(chr(c)); break
```
- 判据：反编译里校验是 `out[i] == const[i]` 的单层循环，没有 `flag[i]` 依赖 `flag[j≠i]`
- 复杂 `f_i`（含查表/加密）也只需枚举 95 个候选，比 Z3 建约束更快
- **与本工具配合**：把候选位置/规则写清楚交给 `[HYPOTHESES]` 或直接给完整脚本

**调用式偷懒（比复刻算法更省时）**：只要二进制里存在一个**可独立调用的加密函数**
（输入缓冲区 + 长度，无外部状态、无网络/文件依赖），就不要复刻它的算法——
用 Unicorn/`emu_trace` 把它当黑盒反复调用，逐字节枚举候选：
```python
# 每个位置独立时：对 95 个可打印字符各调一次，看哪个输出等于期望值
for i in range(N):
    for c in range(0x20, 0x7f):
        if call_encrypt(bytes([c])) == expect[i]: ...
```
适用判据：函数**无全局状态**（同样的输入两次跑出同样输出）、不写全局缓冲区、
不依赖时间/随机数。有状态时（如滚动 hash）先确认状态能否从已知前缀重置。
**边界**：整块耦合（一个字节影响后续全部输出）时逐字节枚举无效，回到 Z3 或逆推。

## 桌面壳与资源容器（先拆壳再谈算法）

**判定**：目录里有 `resources/app.asar`（Electron）、`*.pck`（Godot）、`.rbxlbin`/`.rbxl`（Roblox）、或「单文件 Rust 可执行 + 翻不到任何资源目录 + 字符串含 `tauri`/`__TAURI`/`WebView2`」（Tauri）。载体判定与更多平台细节见 `wiki/reverse/method_esolang_and_platforms.md` §七。

- **Electron**：`npx @electron/asar extract app.asar out/`（或 `npm i -g @electron/asar`）→ 在 `out/` 里搜 `.node`/`.so`/`.dll`；JS 里通常明文写着口令校验流程与输入格式，**先读 JS 再逆 native**；真密文/真逻辑常在 native 的 `.data`/`.rodata`
- **Tauri（没有 asar，别当成 Electron 就放弃）**：资产被 Brotli 压缩后**静态编进可执行文件**。① 在 IDA 里搜 `index.html` 的 xref，落在资产索引表附近（生成逻辑见 `tauri-codegen/src/embedded_assets.rs`）；② 顺索引表取每个资产的偏移/长度 dump 出 blob；③ `pip install brotli` 后 `brotli.decompress(blob)`。解压报错先看前 16 字节：可能带哈希/密钥前缀（Tauri `settings` 可改）需跳过
- **Godot `.pck`（加密）**：用 KeyDot 从可执行文件抠出 key → gdsdecomp 填 key 解包 → 得到 `project.godot` + 资源/脚本；`project.godot` 里的引擎版本要和解包工具匹配，版本不对会解析失败
- **Roblox `.rbxlbin`**：chunk 流（INST 类与引用 / PROP 实例字段 / PRNT 父子关系）。遍历 `PROP` 把 `Script.Source`、`LocalScript.Source` 全 dump 出来；**按版本号往旧版本拖再 diff**——最新版经常是 decoy
- **判据**：解包后第一件事是 `grep` 明文常量与脚本源码；容器题里「最新/最外层」往往不是答案所在层

**负对照**：解出的资源要能自证——Electron/Tauri 解出的 JS 与程序行为对得上、Roblox 旧版本里的 `Script.Source` 能解释「为什么最新版是假 flag」。对不上说明解的是壳或是 decoy 层。

## 输出契约

- 自动化求解脚本作为 `[VERIFY]` 的 `code` 字段（`algo:"custom"`），或直接落 CASE scripts/
- 多个候选（工具/字节序/映射）→ `[HYPOTHESES]`
- **必给可复现脚本**：Z3/angr/Unicorn 解出来的结果，要用 Python 脚本再跑一遍核对，不要只给一句"解出来了"

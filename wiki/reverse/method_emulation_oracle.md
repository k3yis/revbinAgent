---
title: 模拟器即 Oracle——多层自解密吞吐、指令计数状态与混合位宽
category: reverse-method
vuln_type: emulation-oracle
difficulty: medium
tags: [Unicorn, 快照, context_save, oracle, 逐字节爆破, 自解密, 多层, JIT, fork, 指令计数器, 自定义VM, dispatch, retf, XMM, 混合位宽, 反调试]
keywords: [Unicorn, context_save, context_restore, 快照爆破, 逐字节爆破, try_byte, oracle, 256 层, 自解密, 每层 2 字节, 65536, SHA-NI, JIT, fork, MAP_SHARED, MAP_PRIVATE, /dev/shm, 指令计数器, r12, 状态随路径累积, 自定义 VM, dispatch hook, UC_HOOK_CODE, UC_HOOK_BLOCK, 混合位宽, retf, retfq, XMM0-15, EFLAGS, MIPS 字节序, 栈放 0x0, 耗时优化台阶, 吞吐]
one_liner: 当校验状态随「执行路径/指令条数/自解密层数」累积、解析反演不划算时，别去逆算法——把目标当 oracle：Unicorn 快照 + 每候选 restore + 只读判定量；N 层自解密这种量级要升级到 JIT + fork + 共享 BSS，把吞吐从每秒个位数拉到每秒几千。
attack_chain:
- 阶段 0 先判型：校验是否「逐字节、猜对才继续」，是不是每字节都要跑完整程序 → 是则直接进 oracle 路线，不要先啃算法
- 阶段 1 定位判定量：程序对候选的响应必须可读——返回值、输出缓冲前缀、下一层解出的代码形态、计数器终值，任一即可
- 阶段 2 Unicorn 起米：map 代码/数据/栈（栈别放 0x0），warm-up 到输入相关循环之前，context_save + mem_read 数据页（context_save 不含 RAM）
- 阶段 3 逐候选 restore 再跑：写候选 → 还原 RAM/模块级计数器 → emu_start(rip, END, timeout, count) → 读判定量；命中后重新快照
- 阶段 4 撞到「状态=指令计数」「自定义 VM」「打包器换位宽」这三类时按本页三/四/五节专项处理
- 阶段 5 候选数到 65536×N 层这种量级：Unicorn 换成 JIT 直接执行 + fork per candidate；BSS 放 /dev/shm 用 SoW 降 fork 开销
- 阶段 6 收口：拼出的输入喂回原程序跑通一次，才算解完（快照漏还原会出现全 False/全 True）
failed_attempts:
- 先把校验算法完整逆出来再写代码 → 状态依赖路径（计数/层数），代数反演一步错就全错，不如让模拟器替你走
- 只 context_restore 不还原 RAM → 所有候选都返回 False（第二轮起点已被上一轮改脏）
- 在每条指令上挂 print → CODE hook 每条指令都回调，日志量爆炸、速度归零；只在 dispatch 地址开区间 hook
- 256 层自解密拿 Python 子进程逐候选起进程 → 每秒 ~2 个，几天也跑不完（应上 JIT+fork）
- fork 前把 16MB BSS 当私有内存拷 → 每次 fork 页表开销巨大；BSS 放 /dev/shm 让子进程 COW
- 层切换只按 0xe9(jmp) patch → 真实二进制常用 0xe8(call)，尾跳没 patch 住就回不来
- 混合位宽（retf）手抄寄存器时忘 EFLAGS / 忘 XMM / 忘截断到 32 位 → 后续条件跳转与 SSE 数据全错
- 把栈映射到 0x0 → 空指针解引用静默成功，本该崩的路径反而跑通，oracle 判定失效
lesson: oracle 路线的成本不在「算得慢」，而在「判定量选错 + 状态没还原干净」。先确认响应与「猜对了多少前缀」单调相关，再确认快照覆盖了所有被写的内存；量级到 65536×N 时瓶颈从算法变成进程/页表开销，此时换 JIT+fork+共享 BSS 而不是继续优化 Unicorn 钩子。
---

# 模拟器即 Oracle——多层自解密吞吐、指令计数状态与混合位宽

> 核心判断：**能问程序就别猜算法。** 只要「候选 → 可读响应」这条链路成立，
> 逐字节爆破比解析反演更省时间，也更不容易错。

## 一、先判型：什么形态该走 oracle

| 目标形态 | 为什么解析反演不划算 | 去哪一页 |
|---|---|---|
| 逐字节比较，猜对才继续（前缀门） | 状态随前缀前进，静态看不出第 N 位的判定值 | 本页 + 技能 `ctf-reverse-tooling §3.1` |
| 每字节变换依赖「已执行指令数」 | 计数器值取决于前面所有字节走的路径 | 本页 §四 |
| N 层自解密，每层吃几个字节 | 层数 × 每层暴力枚举，纯靠吞吐 | 本页 §三 |
| 校验状态是「信号数 / 读入次数 / 运行时长」 | 校验逻辑本身不可读，但响应可测 | `method_sidechannel_oracle.md` |
| 校验是线性方程组（GF(2^8) / mod 2^32 / 带范围整数解） | 有代数解，暴力反而慢 | `method_constraint_solver.md` |
| 单行 Python 布尔表达式 / %hhn 写内存 VM | 结构明确，直接翻译成 Z3 | `method_constraint_solver.md` §六 |

判据：**候选集大小 × 单次判定成本** 可控（95×N 位、或 65536×N 层且能 JIT 加速）就是 oracle 路线。

## 二、与技能页的分工（不要重复造）

骨架已在 `read_skill ctf-reverse-tooling` §3.1：warm-up → `context_save` → 每候选 `context_restore` + `mem_read` 回写 → `try_byte` → 命中后重新快照 → 8 个高频坑 → `UC_ERR_*` 按 errno 分流 → `timeout`/`count` 先到先停 → `fork()` 替代。

本页只补技能页**没有**的四件事：多层自解密的吞吐工程、指令计数器当加密状态、自定义 VM 的 dispatch hook、64↔32 混合位宽搬家。

## 三、N 层自解密：oracle 选「下一层形态」

**形态（DiceCTF 2026 another-onion）**：256 层，每层读 2 字节 key → 用 SHA-256（SHA-NI 指令）派生 keystream → XOR 解开下一层 → 跳过去；答题时限 30 分钟。

**oracle 设计**：key 错 → 解出垃圾代码；key 对 → 解出的下一层里**恰好 2 条 `call read@plt`**（下一层要读的两字节）。于是每层 65536 候选可判。

```c
// 把二进制按原虚拟地址映射进解题进程；解题程序编译在非重叠地址：-Wl,-Ttext-segment=0x10000000
void *text = mmap((void*)0x400000, text_size, PROT_RWX, MAP_FIXED|MAP_PRIVATE, fd, 0);
void *bss  = mmap((void*)bss_addr, bss_size, PROT_RW,  MAP_FIXED|MAP_SHARED,  shm_fd, 0);

// 把 read@plt patch 成注入候选字节；把去下一层的尾 jmp/call 改成 ret/nop，令层函数可返回
for (int candidate = 0; candidate < 65536; candidate++) {
    pid_t pid = fork();
    if (pid == 0) {
        mmap(bss_addr, bss_size, PROT_RW, MAP_FIXED|MAP_PRIVATE, shm_fd, 0); // 子进程 COW
        inject_key(candidate >> 8, candidate & 0xff);
        ((void(*)())layer_addr)();
        if (count_read_calls(next_layer_addr) == 2) signal_found(candidate);
        _exit(0);
    }
}
```

**吞吐台阶（决定成败，不是锦上添花）**

| 打法 | 速度 | 256 层估计 |
|---|---|---|
| Python 子进程逐候选 | ~2/s | 数天（不可行） |
| ptrace fork 注入 | ~119/s | 6 小时以上 |
| JIT + fork-per-candidate | ~1000/s | ~140 分钟 |
| JIT + 共享 BSS + 32 worker | ~3500/s | **~17 分钟** |

**共享 BSS**：16MB+ 的 BSS 放 `/dev/shm`，父进程 `MAP_SHARED`、子进程 `MAP_PRIVATE`（COW），fork 开销从「16MB 页表搭建」降到 ~4KB —— 这是最后一档提速的主因。

**三个坑**：层切换可能是 `call`(0xe8) 而非 `jmp`(0xe9)，尾跳 patch 要跟着改；BSS 可能超出 ELF 的 MemSiz（内核 brk 映射），要多 map 一块；SHA-NI 即使 `/proc/cpuinfo` 里没写也能用。

**什么时候不升 JIT**：层数少、需要精确断点/内存观察、或目标有反仿真检查时，Unicorn 快照方案更省心。

## 四、指令计数器当加密状态

**形态（MetaCTF Flash 2026 Who's Counting?）**：手写汇编、无库调用，专用寄存器（如 `r12`）几乎每条指令后 +1，而该计数器参与 `xor / rol / mul`。于是第 N 字节的变换依赖「处理完前 N-1 字节一共执行了多少条指令」。

**识别**：一个只增不减的寄存器（`inc r12` / `add r12,1` 遍布全函数）；变换指令引用它（`xor rax,r12`、`rol al,cl` 且 `cl` 来自计数器）；顺序处理、状态向后携带；题名/描述暗示 counting / instructions。

**打法**：字节级 Unicorn oracle —— 计数器初值 0、把 `prefix + candidate` 写进输入缓冲、跑到出口读输出前缀比较。

```python
for pos in range(FLAG_LEN):
    for b in range(256):
        mu.context_restore(base_ctx); mu.mem_write(DATA, base_mem)   # 见技能 §3.1
        mu.mem_write(INBUF, flag + bytes([b]))
        mu.reg_write(UC_X86_REG_R12, 0)                              # 计数器每次归零
        mu.emu_start(ENTRY, EXIT, timeout=500000, count=20000)
        if mu.mem_read(OUTBUF, pos + 1) == expected[:pos + 1]:
            flag += bytes([b]); break
```

**为什么别静态算**：计数器值随路径累积，手算/脚本逐条数指令再代数反演极易错位；上游明确把它列为 error-prone 备选。GDB 脚本在每字节变换后断点比较是另一条等价路线。

## 五、自定义 VM：只在 dispatch 点收统计

把 Unicorn 当 CPU，用一个 `CODE` hook 读 VM 的取指指针；**务必用 `begin/end` 把 hook 限死在 dispatch 地址**，否则每条指令都回调。

```python
def hook_dispatch(mu, address, size, user_data):
    pc = mu.reg_read(UC_X86_REG_RSI)        # VM 的字节码指针
    print(f"op=0x{mu.mem_read(pc, 1)[0]:02x} pc=0x{pc:x} RAX=0x{mu.reg_read(UC_X86_REG_RAX):x}")

mu.hook_add(UC_HOOK_CODE, hook_dispatch, begin=DISPATCH_ADDR, end=DISPATCH_ADDR)
```

- 需要 opcode 直方图/轨迹 → 上述 CODE hook（限区间）；
- 只要覆盖率/边计数 → 用 `UC_HOOK_BLOCK`（比 CODE 便宜一个量级）；
- 拿到语义后仍然可以配 `try_byte` 逐字节暴力，不必先写 VM 反汇编器；
- 8 位/16 位 vm 的取指指针放在别的寄存器时把 `RSI` 换掉即可。

## 六、混合位宽：64↔32 靠 `retf` 搬家

打包器用 `retf`/`retfq` 切模式。**Unicorn 不能在运行中换模式**：停下来、新建目标位宽的 `Uc`、搬内存、搬寄存器、手动弹栈、再续跑。

```python
mu32 = Uc(UC_ARCH_X86, UC_MODE_32)
for addr, sz in [(0x400000, 0x20000), (0x7fff0000, 0x10000)]:
    mu32.mem_map(addr, sz); mu32.mem_write(addr, mu64.mem_read(addr, sz))

reg_map = {UC_X86_REG_EAX: UC_X86_REG_RAX, UC_X86_REG_EBX: UC_X86_REG_RBX,
           UC_X86_REG_ECX: UC_X86_REG_RCX, UC_X86_REG_EDX: UC_X86_REG_RDX,
           UC_X86_REG_ESI: UC_X86_REG_RSI, UC_X86_REG_EDI: UC_X86_REG_RDI,
           UC_X86_REG_EBP: UC_X86_REG_RBP, UC_X86_REG_ESP: UC_X86_REG_RSP}
for r32, r64 in reg_map.items():
    mu32.reg_write(r32, mu64.reg_read(r64) & 0xffffffff)             # 必须截断
mu32.reg_write(UC_X86_REG_EFLAGS, mu64.reg_read(UC_X86_REG_RFLAGS) & 0xffffffff)  # 别忘 EFLAGS
for xr in range(UC_X86_REG_XMM0, UC_X86_REG_XMM15 + 1):              # SSE 数据也要搬
    mu32.reg_write(xr, mu64.reg_read(xr))

esp = mu32.reg_read(UC_X86_REG_ESP)
mu32.reg_write(UC_X86_REG_EIP, int.from_bytes(mu32.mem_read(esp, 4), "little"))
mu32.reg_write(UC_X86_REG_ESP, esp + 6)   # retf 弹 EIP(4)+CS(2)=6B；retfq 是 RIP(8)+CS(8)=16B
mu32.emu_start(eip, eip + len(code32))
```

上游点名的三个常见漏项：**忘 EFLAGS、忘截断到 32 位、跳 XMM（SSE 数据丢失）**。

## 七、技能页 8 坑之外还容易漏的

| 坑 | 症状 | 修 |
|---|---|---|
| 混合位宽搬家 | 条件跳转跳反、SSE 数据全 0 | 搬 EFLAGS/XMM，并全部截断 |
| MIPS 字节序 | 第一条指令就 `UC_ERR_INSN_INVALID` | 按二进制选 `UC_MODE_LITTLE_ENDIAN` / `BIG_ENDIAN` |
| 栈映射在 0x0 | 空指针解引用静默成功 | 栈固定映射在 `0x7fff0000` 一带 |
| 自定义 VM 全指令 hook | 日志爆、速度归零 | `begin/end` 限在 dispatch 地址 |
| `mem_map` 非页对齐 | `UC_ERR_ARG` | 地址/长度都取 `0x1000` 整数倍 |

---

**延伸**：`method_sidechannel_oracle.md`（时间/指令数/信号数/覆盖率 oracle）· `method_constraint_solver.md`（有代数解时别暴力）· `method_esolang_and_platforms.md`（Brainfuck 读入次数 oracle 在三节）

**归属**：要点提炼自上游技能包 `ctf-reverse`（ljagiello/ctf-skills, MIT License, Copyright (c) 2026 Lukasz Jagiello）的 `unicorn-emulation.md`（Snapshot & Fork / Coverage, Counting & Timeout Tuning / Custom VM Emulation / Mixed-Mode 64 to 32 via retf / Pitfalls）、`patterns-ctf-2.md`（Multi-Layer Self-Decrypting Binary）、`patterns-ctf-3.md`（Instruction Counter as Cryptographic State）；按本工具能力重写，非逐字复制。

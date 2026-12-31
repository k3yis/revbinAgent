---
name: ctf-antidebug
description: 反调试识别与绕过：Android(Java/Native)、Windows PE（x64dbg + ScyllaHide：**标准检测先确认 ScyllaHide 档生效，自定义检测再手工写 hook/patch/模拟**）、Linux ELF 的检测点定位与 Frida 绕过脚本；含信号类反调试（SIGILL/SIGFPE/fork+pipe）、反沙箱/反 VM、**自校验（代码段 CRC/INT3 扫描/看门狗线程）**、**反 DBI（Frida/Pin/DynamoRIO 检测面）**、线程隐藏与异常自检、故障驱动 VM 的确定性取证、**patch 前先判检测结果是否被消费（被消费只能模拟正确值、改 ret 等于改密钥）**。程序闪退/检测到调试器/静态分析正常但动态异常/在虚拟机里拒绝运行/单步就崩/下断点即退时使用。
license: MIT
metadata:
  user-invocable: "true"
---

# 反调试识别与绕过

## 判断流程

1. 程序"跑起来就退/输入错误才退不正常" → 先怀疑反调试
2. 静态搜特征函数名/字符串（下表）
3. 找到检测点 → 选择 patch（静态改）或 Hook（Frida 动态）

> 动手前先过判断力清单：`wiki/reverse/method_obf_judgment.md`
> ——「跑不起来」是**信号不是障碍**；先证伪最便宜的假设（一条廉价证据不足定论）；
> 不确定是否必经的分支别直接 nop，用 `ud2` 保留"会崩在这里"的提示；
> 环境派生输入（PID/时间/主机名）要先固定住再谈算法；表在运行时生成时先反反调试再取内存。

## Android 检测点 → 绕过

| 检测 | 特征 | 绕过 |
|---|---|---|
| ptrace 自附加 | `ptrace(PTRACE_TRACEME)`，native 层常见 | Interceptor.replace 返回 0 |
| TracerPid | 读 `/proc/self/status` | Hook fgets/readLine 替换行内容为 `TracerPid:\t0` |
| Debuggable 标志 | `ApplicationInfo.FLAG_DEBUGGABLE` | 改 flags 值（保留其他位，只清 DEBUGGABLE 位 1<<1） |
| Frida 端口 | 连接 27042/27043、读 `/proc/net/tcp` 找端口 | Hook `Socket`/readLine 过滤 |
| Frida 文件 | 存在 `frida-server`/`re.frida.server`/`linjector` | Hook `File.exists` 按名返回 false |
| 线程名 | 枚举线程找 `gum-js-loop`/`gmain`/`pool-frida` | Hook `pthread_getname_np`/遍历过滤 |
| maps 扫描 | `/proc/self/maps` 含 frida/gadget 路径 | Hook fgets，匹配到则跳过该行 |
| System.exit | 检测后自杀 | Hook `System.exit`/`Process.killProcess` 空实现 |
| 签名校验 | `PackageManager.getPackageInfo(GET_SIGNATURES)` | Hook 返回伪造签名 |

- smali 级 patch（重打包）：检测函数直接 `return-void` 或改比较跳转（`if-eqz` ↔ `if-nez`），改完 apktool b + 签名

## Windows PE 检测点 → 绕过

| 检测 | 特征 | 绕过 |
|---|---|---|
| IsDebuggerPresent | kernel32 导出 | replace 返回 0；或清 PEB.BeingDebugged(偏移0x2) |
| CheckRemoteDebuggerPresent | kernel32 | Hook 后把输出参数写 0 |
| NtQueryInformationProcess | ProcessDebugPort(7)/DebugObject(30)/DebugFlags(31) | Hook ntdll，7/30 写 0，31 写 1 |
| NtGlobalFlag | PEB 偏移 x64:0xBC / x86:0x68 非零 | 直接写 0 |
| OutputDebugString | 调用后 GetLastError==0 判断 | replace 为空实现 |
| rdtsc/时间差 | 两次 QueryPerformanceCounter/rdtsc 差值过大 | Hook 时间函数拉平差值，或 IDA patch 跳过 |
| 窗口/进程名 | FindWindow 查 OllyDbg/x64dbg/IDA | Hook 返回 NULL |
| 硬件断点 | GetThreadContext 的 Dr0-Dr3 | 清零后返回 |
| 线程隐藏 | `NtSetInformationThread(thread, 0x11)`（ThreadHideFromDebugger），此后该线程的断点/异常调试器全收不到 | Hook ntdll 忽略 class `0x11`，或 patch 掉这次调用 |
| 异常自检 | `SetUnhandledExceptionFilter(h); RaiseException(...)` / `int 2dh`：**调试器在就把异常截走、handler 不跑** | 这是检测型：让异常真的抛给进程（gdb 里 `pass`/`handle`），别让调试器吞 |
| VEH 自处理 `int 3` | `AddVectoredExceptionHandler(...)`，handler 里 `ContextRecord->Rip++` 自己吃掉 `0xCC`/`__debugbreak()`；调试器先截走 → handler 不跑 = 判定被调试 | 同上（检测型）：x64dbg 里对 `0x80000003` 设「忽略/不中断」，或在异常断点停住后选「Pass exception to program」再继续（工具侧 `exceptions.skip`）。**别把 `int3` 字节 nop 掉**——那等于删了程序自己的流程 |
| 堆标志 | `PEB.ProcessHeap` 的 `Flags`/`ForceFlags` 非零（偏移随系统版本变：常见 x86 `+0x0C/+0x10`、x64 `+0x14/+0x18`，新版本在 `+0x70` 附近）| 写 0；源头同 `NtGlobalFlag`，两者一起清 |
| 自调试 | `CreateProcess(自己, DEBUG_ONLY_THIS_PROCESS)`、`DebugActiveProcess(GetCurrentProcessId())`：自己挂上自己，外部调试器拿不到事件 | 静态 patch 掉创建分支，或换模拟执行（Unicorn/Qiling 不跑这些 API） |

## Linux ELF

- ptrace 自附加 → fork 子进程 attach 父进程占坑：静态 patch `xor eax,eax` 或 LD_PRELOAD 假 ptrace
- **gdb 里让检测"做顺"往往比 patch 快**：`catch syscall ptrace` + `commands / silent / set $rax = 0 / continue / end` 让 `PTRACE_TRACEME` 恒成功；后面的 `cmp rax,-1; je 退出` 要清 ZF（`set $eflags = $eflags & ~0x40`）。
  `TracerPid` 检查不用去改 `/proc`，把读它的那个路径在 open 前换成假文件即可（见下方"故障驱动 VM"第 2 条）
- 信号陷阱：`SIGTRAP/SIGSEGV` handler 当正常流程 → 必须**真调试器接住信号**而不是绕过
- **信号类反调试家族**（Linux 上最常见，且与"程序逻辑"融为一体）：
  | 手法 | 表现 | 处理 |
  |---|---|---|
  | `SIGILL` 切换执行模式 | 撞到非法指令后 handler 改上下文继续 | 别 patch 掉；让信号真正抛给进程 |
  | `SIGFPE` handler 里 mprotect 改代码 | 除零后代码段被改写 | 同上，信号是流程的一部分 |
  | `fork` + pipe 死分支 | 父进程等子进程写管道，调试器只跟一个 | `set follow-fork-mode child`，或两个进程都放行 |
  | `INT3`/`0xCC` 扫描 + 代码段 hash 自校验 | 下断点即退出 | 先 patch 校验函数，再用硬件断点 |
  | `rdtsc`/`clock_gettime` 差值 | 单步导致时间异常 | Hook 时间函数返回固定值 |
  | 单步检测（`pushfq` 查 TF） | 一旦单步就走错分支 | 见下方"故障驱动 VM"——这时**不要单步** |

- **反沙箱/反 VM**（与反调试常叠加）：`CPUID` hypervisor 位、MAC 前缀、核数/内存阈值、
  `/sys/class/dmi/id/product_name` 含 VMware/VirtualBox、`systemd-detect-virt` 结果。
  绕过：改硬件指纹、patch 检查分支、换真机。CTF 里先确认它是否真的挡路——
  很多题只是"打印一行警告"然后照常跑。
  细目（按"多容易撞上"排）：
  - CPUID：`ECX bit31` = hypervisor present；`0x40000000` 品牌串 `VMwareVMware` / `Microsoft Hv` / `KVMKVMKVM` / `XenVMMXenVMM`
  - MAC 前缀：VMware `00:0C:29`/`00:50:56`、VBox `08:00:27`、Hyper-V `00:15:5D`、QEMU `52:54:00`
  - 资源阈值：CPU < 2、RAM < 2GB、磁盘 < 60GB；进程/服务 `vmtoolsd` / `VBoxService` / `qemu-ga`
  - 计时：`rdtsc` 包住一次 `cpuid` 的差值（VM exit 明显慢）
  - 老牌 VMware 指纹：`mov eax,'VMXh'; mov dx,0x5658; in eax,dx`（用户态 `in` 正常该 #GP，VMware 里却返回数据，需异常处理配合）；
    `SIDT`/`SGDT` 取出的 IDT/GDT 基址落在 `0xFFxxxxxx` 端（Red Pill）。现代 QEMU/KVM 会模拟这两样 → 误报高，先确认它是否真挡路
  - 对策：改 CPUID/MAC/给足资源 → patch 检查分支 → **换模拟执行（Qiling/Unicorn）** 一步到位

### 故障驱动 VM + 反调试（强网杯 license 题实战）

这类题的"反调试"和"程序主逻辑"纠缠在一起，硬绕会走错分支。可靠做法是**先把环境做成确定性的**，
再让程序自己跑，只在关键点观测：

1. **确定性优先**：`personality(ADDR_NO_RANDOMIZE)` 关 ASLR（子进程 `preexec_fn` 里调）。
   否则同一个输入每跑一次栈地址不同，VM 的 hash 链跟着变，任何 diff 都无意义。
2. **先判"这个检测结果被谁用"，再决定 patch 还是模拟**：`sec_env_probe` 这类函数
   - 结果**只**决定打印/退出（`test eax,eax; jz warn` 之后不再引用它）→ 首字节改 `0xC3`（ret）最省事；
   - 结果**被消费**（进哈希/密钥派生/长度/跳转目标）→ **不能改 ret**，那等于改了密钥材料：
     要模拟出"未被调试环境"下的正确返回值（ptrace→0、TracerPid→0、CPUID→固定厂商串、读不到的文件→`-ENOENT`）。
   `/proc/self/status` 里的 `TracerPid` 会进 VM 的 hash —— 把它 open 的路径重定向到假文件
   （`/tmp/fakestatus`），让值恒为 0，而不是去对抗 ptrace（这正是"模拟正确值"而不是"抹掉调用"）。
3. **别用 ptrace 观测 TF 单步的 VM**：VM 自己要收 SIGTRAP，ptrace 会先截走，VM 直接崩。
   改用 `/proc/<pid>/mem` 轮询（不需要 attach，见下）。
4. **`/proc/<pid>/mem` 差分轮询**：以 16 字节块为单位反复 `pread` 目标区域，
   只记录变化的块 → 得到"程序写了哪里、写了什么"的完整序列，完全不干扰运行。
   代价是轮询间隔（约 4ms）内的多次写会合并；要拿完整序列就缩小轮询区域。
5. **进程内 dump（无竞态）**：与其轮询，不如在目标进程里注入一小段 shellcode
   （放进已废弃函数的死代码区，注意**不要覆盖任何真实函数**——踩过一次把
   `fn_402bf5` 覆盖成 shellcode 导致 SIGILL，白查半天），在拒绝/失败瞬间把
   VM 区 + 上下文整块写文件。**这是最可靠取证方式**：无竞态、拿到的是崩溃前最终状态。
6. **区分"控制流"和"数据流"**：如果两个不同输入的执行轨迹（RIP 序列）完全一致而结果不同，
   说明分支由**数据**决定而不是控制流 —— 别再追 RIP，去比对内存/块内容。

## 自校验（代码段 CRC / SHA / INT3 扫描）

**识别**：校验循环里出现 `if (code[i] == 0xCC) exit(1)` 或 `crc32(.text) != EXPECTED` / 对某函数体做 SHA256 比对；更阴的是**看门狗线程**：每 100ms 重算一次，失败就 `memset(输入缓冲, 0)` 然后退出。
**判定**：断点打在**代码字节**上就挂、打在数据/API 上没事 → 先怀疑自校验。

**对策（便宜 → 贵）**：
1. 换**硬件断点**（DR0-3，不改字节）——对 0xCC 扫描天然免疫；
2. Hook 校验函数返回"通过"（最快，且不破坏别的逻辑）；
3. patch 比较分支（`if (crc != EXPECTED)` 那一条）；
4. **换模拟执行**（Unicorn / Qiling）：内存里根本没有 0xCC，也没有调试寄存器；
5. 跑完整流程前后各 dump 一次内存做 diff，直接把校验点找出来。

**看门狗线程**：把它 `sleep` 里的调用改成死循环（或让线程创建失败），注意它和主逻辑共用状态时别连主逻辑一起停。

## 反 DBI（Frida / Pin / DynamoRIO）

**检测面**（按出现频率）：
- `/proc/self/maps` 里出现 `frida-agent` / `gadget` / `pin-` / `dynamorio` / `drcov`
- 连 `127.0.0.1:27042`（Frida 默认端口）成功能通
- inline hook 痕迹：`strcmp` 等 libc 函数首字节是 `0xE9` / `0xFF`（被改成了 JMP）
- 线程名：`gmain` / `gdbus` / `frida-*`（枚举 `/proc/self/task/*/comm`）；Windows 侧命名管道 `\\.\pipe\frida-*`
- 计时：已知指令序列的执行时间异常长（DBI 开销）

**对策**：
- 早注入（gadget 当 early-init 库），让 hook 先于检测装上；
- 在**检查函数的返回值**处改结果，别去硬删检测：Hook `strstr`，在 `onLeave` 里把命中 `frida`/`gadget` 的返回值换成 0；线程名/端口同理；
- 判据：挂 frida 就退、不挂正常 → 是反 DBI；先不挂 frida 跑一遍，确认"不挂也失败"不是题目逻辑（见文末判定）。

## 原则

- 能 Hook 不 patch：patch 破坏文件完整性校验时优先 Hook
- 绕过前先看检测点在干嘛——有时检测逻辑本身就是隐藏流程的开关（改检测结果反而走错分支）
- 一次只绕一个检测点，逐个排除，避免绕过头
- **确定性比"绕过"更重要**：先把所有随机源（ASLR/TracerPid/时间/RDTSC）钉死，
  再观察。不然你分不清"这次结果不同"是逻辑差异还是环境噪声。

### patch 前必做：这个检测结果被消费了吗

| 检测结果的去向 | 判据 | 做法 |
|---|---|---|
| 只决定"退不退出 / 打不打警告" | 返回值之后不再被引用 | patch 成 `ret` / `xor eax,eax; ret` 最省事 |
| **被消费**：进密钥派生 / 哈希 / 长度 / 跳转目标 | 返回值出现在 `xor`/`mul`/查表里，或被存进全局后多处引用 | **只能模拟出正确值**（0 / 干净行 / 厂商串 / 负 errno）；改 ret 等于改密钥 |

判错两类的症状：改 ret 之后"程序能跑完但结果全错"——解出来的指令是垃圾、哈希对不上、校验恒失败。
这时**回滚 patch**，改为构造正确返回值，别继续往下查算法。

### Windows PE：ScyllaHide 优先（标准检测先确认档位，自定义检测再手写）

x64dbg 的 `plugins\` 下就有 `ScyllaHideX64DBGPlugin.dp64`（32 位 `.dp32`）+ `scylla_hide.ini`。
**调试会话一开，ScyllaHide 自动注入**——标准检测点不用你调接口、不用手改字节，但**自定义检测它盖不住，仍要你自己写**（见下文四类）。

- **确认它在生效**：读 `plugins\scylla_hide.log`。出现 `Hook injection successful, image base ...`
  就是注入了；`Hooking NtQueryInformationProcess` 这类行说明对应钩子装上了。
  日志为空 / 没有注入行 = 这次调试**没**被保护（插件被禁用或换了个目录），先查它。
- **看 / 换 profile**：`scylla_hide.ini` 顶部的 `CurrentProfile=`（本机默认 `VMProtect x86/x64`）。
  常用档：`VMProtect x86/x64` / `Themida x86/x64` / `Obsidium x86/x64` / `Basic`。
  换档 = 改 ini 的 `CurrentProfile=` 再重开调试（或在 x64dbg 菜单 插件 → ScyllaHide → Options 里点）。
- **VMProtect 档已经盖住的检测**（上面表里大半条，**开档就过、不用逐条 hook**）：
  PEB `BeingDebugged` / `HeapFlags` / `NtGlobalFlag` / `StartupInfo` / `OsBuildNumber`，
  外加 `NtQueryInformationProcess`（DebugPort / DebugObject / DebugFlags）、`NtQueryObject`、
  `NtSetInformationThread`（`0x11`）、`NtClose` 的钩子。
- **`antidebug.hide_debugger` 不是 ScyllaHide**：它只清 PEB（返回串 `Debugger hidden from PEB checks`），
  是插件没加载时的兜底，不能替代 ScyllaHide。
- **ScyllaHide 盖不住、必须你自己写（hook / patch / 模拟）的四类**——回到「检测结果是否被消费」分诊：
  1. **自校验**：代码段 CRC / INT3 扫描 / 看门狗线程——ScyllaHide 不改程序自己的校验逻辑；
  2. **异常自检**：`int 2d` / `int 3` / VEH 抢异常——要的是「调试器别吞异常」（`exceptions.skip`），不是隐藏；
  3. **算术陷阱**：如 `idiv ecx` 的除数由某个检测结果算出来（干净环境 = 1，被调试 = 0 → 除零崩）。
     开档后仍崩 = 这条检测**被消费**了（进寄存器/密钥），不能改 ret，要么把该值模拟成干净值，要么承认走的是"被消费"分支；
  4. **VMProtect 档没开的钩子**：`NtQuerySystemInformation`（内核调试器检查）、时间差（`GetTickCount`/`rdtsc`）、
     `OutputDebugString`、窗口枚举（`NtUserFindWindowEx` 等）——需要换 `Themida` / `Obsidium` 档或手工勾。
- **开了 ScyllaHide 还崩 = 开始分诊，不是失败**：先 `exceptions.set({code:"C0000005"})`（`0x80000003` 同理）
  抓异常 + `bp.set_software` 定位谁在算那个值，然后三选一——① 被消费 → 模拟干净值；
  ② ScyllaHide 没覆盖（钩子没勾 / 自定义检测）→ 换档或自己写 hook/patch；
  ③ 自校验把调试器彻底堵死 → 转 Unicorn/保真模拟。三条都是合法出路，别一条道走到黑。

### 综合绕过优先级（按成本，别跳步）

1. **Windows PE 先确认 ScyllaHide 档在生效**（见上节：已自带、随调试自动注入，先看 `scylla_hide.log`）；
   Linux 用 gdb 反反调试脚本；Android 用 Frida 反 anti-debug 脚本。
   标准检测点占大多数，先做这步通常能省掉一轮手写；残留的自定义检测再进下面的步骤。
2. **定位检测点**：从崩溃/退出点回溯，条件断点 + 日志。别猜。
3. **patch 语义**：改检测函数的返回值或跳转，而不是 nop 掉整段（先过「被消费了吗」那一关）。
4. **换执行环境**：Unicorn/Qiling 模拟天然无调试器痕迹，检测点不触发；但它没有真实进程环境，
   故障驱动 VM 那类题反而要保真（见下节）。自校验/算术陷阱把调试器这条路堵死时就走到这。
5. **最后才硬啃自定义检测**：只有前四步都不行（如检测嵌在 VM 内部、与哈希链耦合），
   才回到"确定性取证"路线（见下节）。

**判定"真的被挡了吗"**：先不挂调试器跑一遍。如果正常跑也失败，那不是反调试问题，
是输入/环境问题——别把时间浪费在绕过上。

---
title: 行为侧信道 Oracle——时间、指令数、信号数、覆盖率与 LD_PRELOAD 改写
category: reverse-method
vuln_type: sidechannel-oracle
difficulty: medium
tags: [侧信道, 计时, Pin, inscount0, SIGFPE, strace, LD_PRELOAD, memcmp, coredump, INT3, xdebug, coverage, 多线程, 遗传算法]
keywords: [侧信道, 计时攻击, sleep 抖动, 运行时长, Pin, inscount0, 指令计数, movfuscator, 遗传算法, fitness, SIGFPE, strace, grep -c, 信号次数, 读入次数, LD_PRELOAD, memcmp 返回匹配字节数, signal() 钩子, time() 冻结, 随机源钉死, ulimit -c unlimited, core dump, INT3, 0xCC, xdebug_start_code_coverage, XDEBUG_CC_BRANCH_CHECK, 覆盖率, data-dependent branch, 多线程诱饵, pthread, sigaction, ud2, rdtsc, MBA, S-box SHA-256]
one_liner: 校验逻辑不可读、但程序对外表现可测时，把「猜对了多少前缀」编码成可测标量——耗时、指令数、信号数、读入次数、覆盖到的分支、库函数返回值；关键是信号必须与已猜对前缀单调相关，否则换 oracle。
attack_chain:
- 阶段 0 写一个「候选 → 标量」的探针：同一探针跑三遍，看噪声是否小于字符间差异，噪声大就取均值/中位数或换标量
- 阶段 1 找可测信号：ltrace 看是否 memcmp/strcmp/time/signal；PHP 看是否暴露 coverage；信号驱动看 strace 是否大量 SIGFPE/SIGSEGV
- 阶段 2 能用库函数改语义就别用计时：LD_PRELOAD 把 memcmp 改成返回「匹配了多少字节」，把 signal() 改成被调用即命中
- 阶段 3 只能计时就上统计：正确前缀多跑一段路径 → 耗时/指令数跳变；movfuscator 或自修改代码下差值可达千级指令
- 阶段 4 环境不稳先钉死随机源：LD_PRELOAD 冻结 time()/rand()，否则每次跑结果不同
- 阶段 5 多线程 + rdtsc 反调试的题：别在调试器里跑，把 handler 里的 MBA 抽成 Python 复算
- 阶段 6 收口：拼出的输入跑一次原程序返回成功；负对照（错一字节）必须明显更差
failed_attempts:
- 直接计时但不做重复测量 → 噪声淹没 1% 级差异，结论随机
- 拿 sleep 当唯一信号却没检查「正确前缀是否真的睡得久」→ 有题是反着来（错得越早越慢），判据要先验方向
- 用 LD_PRELOAD 钩 memcmp 却沿用默认返回值语义 → 程序拿到 match+1 当成真的相等，全错；钩子要返回匹配字节数并配合 GDB 读返回值
- 在调试器里跑带 rdtsc 的多线程题 → 时间差触发「检测到调试」分支，跑到的全是诱饵线程
- 只看主线程代码 → 真校验在 SIGSEGV handler 里（`sigaction` 注册的地址才是入口）
- 覆盖率侧信道只输出整体覆盖率不输出分支 → xdebug 必须先开 XDEBUG_CC_BRANCH_CHECK 才给出分支行列
lesson: 侧信道的成本在「标量选型」。优先用语义明确的库函数改写（memcmp 返回匹配数、signal 被调用即命中），其次用事件计数（strace/strace -c、xdebug 覆盖率），最后才用时间；无论哪一种，先用负对照验证方向与噪声。
---

# 行为侧信道 Oracle——时间、指令数、信号数、覆盖率与 LD_PRELOAD 改写

> 核心判断：**校验逻辑看不懂没关系，只要「猜对多少」能被量出来。**

## 一、先选标量：什么能当 oracle

| 可测信号 | 怎么读 | 典型场景 |
|---|---|---|
| 运行时长 | 计时钟 / `time` | 正确字符路径上多一段忙等或 sleep |
| 执行指令数 | Intel Pin `inscount0.so` | movfuscator、逐字节比较、代码膨胀 |
| 信号次数 | `strace -e signal=SIGFPE ... \| grep -c` | 用 SIGFPE/SIGSEGV 做隐式控制流 |
| 读入次数 | 自己写解释器数 `,` 执行次数 | Brainfuck 校验（见 `method_esolang_and_platforms.md`） |
| 覆盖到的分支 | PHP xdebug coverage JSON | data-dependent branch 链 |
| 库函数返回值 | LD_PRELOAD 钩 `memcmp`/`signal` | 校验只走一次比较 |
| 崩溃转储内容 | `ulimit -c unlimited` + core | 变换结果落到内存后用 `/proc`/core 读 |

**判据（必须成立，否则换信号）**：`标量(prefix + 正确字符) > 标量(prefix + 错误字符)`，且差值 > 三次测量的噪声。
方向不成立（反着来）时把比较号反过来即可，但要先验证。

## 二、计时侧信道

```bash
for c in {a..z} {A..Z} 0 1 2 3 4 5 6 7 8 9 _ } ; do
  t=$( { /usr/bin/time -f %e sh -c "echo -n 'PREFIX$c' | ./target" ; } 2>&1 | tail -1 )
  echo "$c $t"
done | sort -k2 -n | tail -3
```

要点：每个字符测 3–5 次取中位数；把输入用管道喂进去而不是写在 argv（避免 shell 启动差异）；差值只有毫秒级时改用 §三 的指令计数。

## 三、指令数侧信道（Pin）

```python
import subprocess
PIN, TOOL = './pin', 'source/tools/ManualExamples/obj-intel64/inscount0.so'

def count(inp: bytes) -> int:
    p = subprocess.Popen([PIN, '-injection', 'child', '-t', TOOL, '--', './target'],
                         stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    p.communicate(inp + b'\n')
    try:
        return int(open('inscount.out').read().split()[-1])
    except OSError:
        return 0

key = b''
while len(key) < 64:
    baseline = count(key + b'\x00')                      # 该位置还没猜动时能走多远
    c, n = max(((chr(c), count(key + bytes([c]))) for c in range(32, 127)), key=lambda t: t[1])
    if n <= baseline:                                    # 再没有任何字符能推进 → 已到串尾
        break
    key += c.encode(); print(key)
```

- **movfuscator** 场景：正确字符会让比较继续下去，多出 ~1000+ 条指令，锯齿极明显。
- **自修改/字符互相影响**（解下一段前必须过当前检查）→ 逐字符贪心失效，改**遗传算法**：`fitness = 指令数`，`mutate(rate=0.1)` 随机替换字符，按 fitness 选优交叉。上游记录：随机贪心无解、遗传算法能收敛。
- 兼容性提示：新版 Pin 可能没自带 `inscount0.so`，用 `-t` 指定工具时确认目录存在，否则改自己在 Pin 里加一条计数器。

## 四、信号计数（strace）

```bash
for c in a b c d e f g h i j k l m n o p q r s t u v w x y z 0 1 2 3 4 5 6 7 8 9 _ ; do
  n=$(echo -n "${c}AAAAAAA" | strace -e signal=SIGFPE ./binary 2>&1 | grep -c SIGFPE)
  echo "$n $c"
done | sort -rn | head -3
```

- 原理：SIGFPE/SIGSEGV/SIGILL handler 构成**隐式控制流**，静态看不到；信号数随「猜对多少」递增。
- 命中后把已知前缀接上，长度加一再来一轮。
- 检测：`objdump -d | grep -E "sigaction|signal"`、strace 里出现大量同种信号即用此法。

## 五、LD_PRELOAD：改库函数语义，把校验变成「匹配了多少字节」

**5.1 `memcmp` → 返回匹配字节数**（Blaze CTF 2018）

```c
// gcc -shared -fPIC -o hook.so hook.c
int memcmp(const char *s1, const char *s2, int n) {   // 注意：真实原型 size_t，此处仅示意
    int i = 0;
    while (i < n && s1[i] == s2[i]) i++;
    return i;                 // 返回匹配前缀长度，而不是 -1/0/1
}
```

```bash
LD_PRELOAD=./hook.so gdb ./binary     # 在 memcmp 返回后读 eax，即「猜对了几个字节」
```

- 检测：`ltrace ./binary` 里看到 `memcmp(user, expected, N)` 或导入表有 `memcmp/strcmp/strncmp`。
- 同样的钩子把返回值喂给 GDB Python 脚本即可自动逐字节推进，无需看懂验证算法。

**5.2 `signal()` → 被调用即命中**（Nuit du Hack 2016）

```c
#include <signal.h>
#include <unistd.h>
sighandler_t signal(int signum, sighandler_t handler) {
    write(2, "CORRECT\n", 8);   // 注册 handler 就说明走到了「比较成功」的分支
    return SIG_DFL;
}
```

判据：程序把「校验通过」写成 `signal(SIGxxx, ...)` 之类的隐式跳转，静态看不到分支，跑一次就能测。

**5.3 `time()` 冻结 → 把随机源钉死**（EKOPARTY 2017）

```c
#include <time.h>
time_t time(time_t *t) { if (t) *t = 1234567890; return 1234567890; }
```

```bash
LD_PRELOAD=./freeze.so ./binary                     # 时间种子固定，每次跑结果一致
out=$(echo -n "$(printf '\\x%02x' $byte)" | LD_PRELOAD=./freeze.so ./binary)
```

用途：目标用 `time(NULL)` 做种子时，冻结后整个 VM/AES 变成**确定性函数**，哪怕看不懂算法也能逐字节爆破。
同理可钩 `rand`/`srand`/`getrandom`/`clock_gettime`。坑：只冻 `time` 而不冻 `clock_gettime` 时，程序可能改走另一条取时路径。

## 六、INT3 + coredump：把变换结果写进内存再看

```bash
# 1) 在变换输出点 patch 0xCC（r2 里 wx cc @ addr）
# 2) 允许生成 core
ulimit -c unlimited
for c in $(seq 1 255); do
  printf '%s' "$candidate" | LD_PRELOAD=./hook.so ./target >/dev/null 2>&1
  strings core | grep -m1 "$expected_fragment"
done
```

要点：core 里能看到断点处内存（含变换结果），因此「猜对→内存里出现期望片段」就是 oracle。
有调试器/本 MCP 环境时，等价且更快的是在输出点下**硬件读断点**直接读缓冲（`set_data_breakpoint` + `get_breakpoint_hits`）。
适用：`ptrace` 被禁、无法用 GDB 的题目；批处理友好（无交互）。

## 七、覆盖率侧信道（PHP xdebug）

```php
<?php
xdebug_start_code_coverage(XDEBUG_CC_UNUSED | XDEBUG_CC_DEAD_CODE | XDEBUG_CC_BRANCH_CHECK);
// ... 题目校验: foreach 里 if (($xored) == chr($n)) { ... } 依位置变化
$cov = xdebug_get_code_coverage();      // 若从外部驱动：php -d xdebug.mode=coverage check.php
```

判据与打法（Nullcon 2026 Coverup）：
- 分支是 **data-dependent**：`if (byte_i ^ key_i) == chr(N)`，N 随位置变但逻辑同形；
- 覆盖率报告告诉你「哪些 N 被走到过」而不是「哪条判定为真」→ 允许 N 集作为候选，反推 `key_i` 必须让 `xored` 落进该集合；
- 单位置多解时用**已知前缀**（如固定前缀或前一位的解）+ 逐字节唯一性收口；
- 检测：题目给 coverage JSON / 源码出现 `xdebug_start_code_coverage` / PHP 校验里有 `chr(` 与分支链。

## 八、多线程诱饵 + 信号 handler 真逻辑（ApoorvCTF 2026）

**形态**：`main` 起三个线程 + `rdtsc` 反调试：

| 线程 | 做什么 | 判据 |
|---|---|---|
| Thread1 | 一套「像 AES」的假变换，最后 `ud2` 崩 | 常量是 AES 的但流程走不通 |
| Thread2 | 注册 `SIGSEGV` handler，**真正的逐字节校验在 handler 里** | `sigaction` 的 handler 地址才是入口 |
| Thread3 | 定时擦掉中间内存 | 断点停久了变量变 0 |
| main | `rdtsc` 量时间，超阈值走假分支 | 调试器/单步会触发 |

**打法**：
1. 别在调试器里跑（rdtsc 检测 + Thread3 擦内存双重坑）；直接静态读 handler 代码；
2. handler 里是 MBA（混合布尔算术）的低位字节变换：`xor / rotate` 组合，用 Python 复算等价表达式；
3. S-box 不是表而是**一串 SHA-256 常量**（`0x428a2f98...` 当查表项）→ 把常量数组按索引取即可；
4. `.rodata` 里奇偶双表交错 → 按步长 2 拆开再索引；
5. 全部抽成 Python 后就是普通逐字节关系，直接求解。

**检测**：`pthread_create` 多处 + `sigaction` + `ud2` + `rdtsc`/`__rdtsc` + rodata 里 SHA-256 常量数组。

## 九、纪律与负对照

- **先验方向**：同一前缀下「对字符」与「错字符」各 5 次，均值差 < 3 倍标准差 → 换信号，别硬调阈值。
- **固定输入长度**：所有候选填到同一长度（如 `${c}AAAAAAA`），避免长度差被误读成「猜对了」。
- **环境钉死**：`taskset -c 0` 绑核、关 ASLR（`setarch -R`）、冻结 time 源，减少抖动。
- **负对照**：把已知正确的 `prefix` 删掉一个字符，标量必须回落到 baseline 附近；若不回落说明测的是别的因素（如缓存/进程启动）。
- **收尾**：拼出的完整串喂给原程序一次，确认真的通过——侧信道只提供候选，最终要闭环。

---

**延伸**：`method_emulation_oracle.md`（Unicorn 快照 oracle、指令计数当状态、VM dispatch hook）· `method_constraint_solver.md`（有代数关系就别测量）· `method_esolang_and_platforms.md`（Brainfuck 读入次数 oracle）

**归属**：要点提炼自上游技能包 `ctf-reverse`（ljagiello/ctf-skills, MIT License, Copyright (c) 2026 Lukasz Jagiello）的 `patterns-runtime.md`（Timing Side-Channel / Multi-Thread Decoy / INT3+coredump）、`tools-emulation.md`（Intel Pin Instruction-Counting Side Channel / Genetic Algorithm / LD_PRELOAD time freeze / LD_PRELOAD memcmp）、`anti-analysis-ctf.md`（SIGFPE Signal Handler Side-Channel via strace Counting）、`languages.md`（PHP XDebug coverage side-channel）；按本工具能力重写，非逐字复制。

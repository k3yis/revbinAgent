---
title: 运行期改写：静态数据是诱饵时怎么找真逻辑（.init_array / 线程体 / GOT / 自建 inline hook）
category: reverse-method
vuln_type: runtime-override
difficulty: all
tags: [运行期改写, init_array, 构造器, 线程体, GOT, inline hook, Dobby, JNI, RegisterNatives, 诱饵, 静态0命中, 自建分组密码, 复刻自检]
keywords: [init_array, fini_array, 构造器, 线程函数, SetStaticObjectField, GetStaticFieldID, GOT槽, 函数指针, inline hook, DobbyHook, trampoline, 跳板, 段属性, mprotect, 字符串XOR, 诱饵常量, key滑窗0命中, 轮 函数布局, dec(enc(x))自检, 寄存器]
one_liner: 静态算法骨架还原完整、常量全窗口滑窗 0 命中、解出来还是乱码时，第一嫌疑不是"算法错"也不是"key 不在文件里"，而是"你手上的密文/常量不是运行期那一份"——沿着 .init_array → 构造器 → 线程体 → JNI 写静态字段 / 写 GOT 槽 / inline hook 这条链找，10 分钟内能证伪。
attack_chain:
- 触发条件（三件同时成立）：算法骨架已复刻且自检通过｜静态可读区（.rodata/.data）全窗口滑窗 0 命中｜解出的是乱码
- 先换假设：不是"key 不在文件里"，而是"输入/常量不是运行期那一份"（诱饵常量、运行期覆盖、跳板替换）
- 静态第一步：读 .init_array/.fini_array 重定位项（R_AARCH64_RELATIVE 直接给出指向的 vaddr）→ 反编译构造器 → 顺着它起的线程体/回调走
- 看它写什么：JNI GetStaticFieldID+SetStaticObjectField（改 Java 静态字段=改"密文"）、写 .bss 全局、写 GOT 槽、写函数指针表
- 没有符号/字符串也照查：strip 掉 + 字符串单字节 XOR 化时 grep 全空不代表没有；先整文件 XOR 试探（按已知前缀求 key）再搜
- 判定"有没有 inline hook 引擎"：**不看段属性**（无 RWX/无 text 写入/无 mprotect 调用都不算证据），看 GOT 槽/函数指针被谁写、有没有 ldr x16,[pc,#8]; br x16 型 trampoline、有没有三参 (target,replace,&orig) 型调用
- 需要真跑时：emu_run.py 跑"真函数"当 oracle，喂输入看输出是否等于台上比对的那串；相等=key/密文对，用 --watch-code/--watch-regs 抓轮内状态定布局
failed_attempts:
- 拿诱饵密文枚举 key/算法十几轮（SM4 骨架、全窗口 key 滑窗、300 组轮布局组合全试遍）→ 真正的错在"密文来源"，不在 key
- 用"无 mprotect / 无 text 写入"判定没有 inline hook → 漏了 Dobby 在 init 阶段才 mprotect，且框架本体就静态链在 .text 里
- 只按字符串/符号搜 hook 框架（grep dobby/hook/frida/ptrace）→ 符号被 strip、字符串被 XOR，全空；该看的是 .init_array 链与 GOT 写入点
- 把"静态还原的加密函数"当唯一候选 → 运行期真正调到的可能是被 hook 换掉的另一个实现（原函数只是 hook 目标）
- dec(enc(x))==x 自检通过就以为布局对 → 自检只证明实现自洽，不证明状态布局/填充/轮序与真程序一致；对不上密文时先用仿真器跑真函数做 oracle
lesson: 静态 0 命中 + 算法骨架完整 = 换"数据来源"假设，而不是继续加枚举；判定运行期改写看 .init_array 链与写入点（静态字段/GOT/函数指针），不看段属性；否定性结论（"没有 hook"/"key 只在运行时"）必须有一行命令级的实测支撑，否则它会把后面几轮的全部搜索空间关死。
---

# 运行期改写：静态数据是诱饵时怎么找真逻辑

## 什么时候该读这页（三个条件同时成立）

1. 算法骨架已经复刻，自检也过了（`dec(enc(x))==x`）；
2. 静态可读区**全窗口**滑窗 / 字典 / 枚举 0 命中（不是"没试全"，是"真没有"）；
3. 解出来还是乱码。

到这一步，最常见的错误假设是"key 只在运行时栈上"。更常见（也更容易证伪）的是：

> **你手上的密文 / 常量 / 被调用的函数，不是运行期那一份。**

于是有三条分叉，按成本从低到高查：

| 分叉 | 特征 | 找什么 |
|---|---|---|
| 常量被运行期覆盖 | 语言层/字节码里的常量数组与真结果不符（"诱饵数组"） | `.init_array` 里的构造器 → 线程体 → `SetStaticObjectField` 改静态字段 |
| 函数被替换（inline hook / 函数指针改写） | 反编译出的"加密函数"调用了却从未被走到 | GOT 槽 / 函数指针表的写入点、trampoline、hook 框架的 replace 体 |
| key/IV 真的只在运行期产生 | 输入依赖环境（时间/PID/设备） | 只能动态取：调试断点 / 仿真 `--watch-regs` |

## 静态第一步：把 `.init_array` 链走完（10 分钟）

```python
# .init_array 在文件里往往是全 0，真值由 RELATIVE 重定位填 —— 去重定位表读
# (RE1-app-debug: .init_array @0x435d0 两条 → 0x1BA4C / 0x3AB1C)
import struct
d = open(so, 'rb').read()
# 举例：0x435d0 处的两个 8 字节槽，由 R_AARCH64_RELATIVE(addend) 填充
```

- `.init_array` / `.fini_array` 的槽位由 `R_AARCH64_RELATIVE` / `R_X86_64_RELATIVE` 填指针 → **直接读重定位表拿 addend**，别指望文件里那 16 个 0。
- 反编译构造器 → 它起的线程体/回调（`pthread_create` 的第三参）→ 它调了哪些 JNI（`FindClass` / `GetStaticFieldID` / `GetStaticObjectField` / `SetStaticObjectField` / `GetIntArrayElements`）。
- 语言层看起来"没问题"的常量数组，可能就是被这段运行期代码在 `JNI_OnLoad` 后覆盖掉的**诱饵**。

## 判定"有没有 inline hook 引擎"：别用段属性

**不算证据的**：没有 RWX 段；没有 mprotect 调用；.text 没有静态写入点；grep 不到 `dobby` / `frida` / `ptrace` / `TracerPid`。

**算证据的**：

- GOT 槽 / 函数指针表在运行期被写（`STR X?, [X?, GOT槽]`、`objc_msgSend`-like 表项替换）；
- 函数序言被改成跳板：`ldr x16, [pc, #8]; br x16; <target>` 或短 `b <trampoline>`；
- `.init_array` 里的构造器调了一个 `(target, replace, &orig)` 三参函数；
- 反编译里出现"某个函数只被 hook 调用、正常路径从不调用"的孤儿函数。

> 符号被 strip、字符串被单字节 XOR 化时，`grep` 全空是常态：先把整文件 `b ^ k` 试一遍（拿已知前缀如 `com/`、`/system/`、`/proc/` 求 `k`），再搜。

## 自建分组密码：自检的边界

- `dec(enc(x)) == x` 只证明**实现自洽**，不证明轮序/状态布局/填充与真程序一致。
- 对不上密文时的排查顺序：**密文来源** → key/IV 来源 → 轮函数状态布局 → 填充。
- 判定顺序错了就会白烧：在"密文来源"没确认前枚举 key/算法，枚举永远是 0 命中（RE1-app-debug 烧了十几轮）。
- 用仿真器把真函数当 oracle：喂输入，看输出是否等于程序里比对的那串；相等即 key/密文对，再用 `--watch-code` / `--watch-regs` 抓轮内状态定布局。

## 否定性结论的纪律（这一页最贵的一条）

"没有 inline hook"、"key 不在文件里"、"这条路已排除"这类**否定断言**，如果只来自"我搜了没搜到"，它会在后续每一轮里以"已排除/别再浪费时间"的形式继续生效，把整条搜索空间关死。

- 否定断言必须与**一行能跑的命令**绑定（`grep` 的模式、枚举的窗口、段属性判据）；
- 前提变了（密文/数据源/文件版本换了）→ 旧排除**立即作废**，可直接重试；
- 两条经验互相矛盾时，以能被本机复现的实测为准，并把冲突写出来。

## 实战案例：网鼎杯系 APK（libhappymobile.so，自定义 S 盒 AES-128-CBC）

- 症状：`.rodata` 里有 256 字节自定义 S 盒（`0x10F9B`）、Rcon 表（`0x10E9C`）、骨架完整；`.rodata/.data` 全窗口 key 滑窗 0 命中；解出乱码。
- 前十几轮：拿 Java 层 `Checker.cmp` 那 48 字节当密文枚举 key/算法 → 全部 0 命中（**密文是诱饵**）。
- 转折：读 `.init_array@0x435d0` → `0x1BA4C` → 线程体 `0x1ACE4` → `FindClass("com/.../Checker")` + `GetStaticFieldID("cmp","[I")` + `SetStaticObjectField` → 真密文在 `.rodata 0x10E28`（48 字节）。
- 第二层：真正执行的校验函数不是静态反编译到的那个（被 `DobbyHook` 换了实现），`DobbyHook(GOT[JNI_OnLoad], replace, &orig)` 在构造器里就跑；replace 里再 hook `RegisterNatives`，把 `checkNative` 指到真函数，并把 key/IV 一并安排好。
- 结论：`key == IV == 01..10`（静态就在文件里，紧邻 XOR-0x42 字符串区），自定义 S 盒 + AES-128-CBC，明文尾部 16 个 `0x10` 填充。

## 相关

- `wiki/reverse/method_obf_judgment.md`（扫描器结论只算假设 / 可读性门禁 / 补丁纪律）
- `wiki/reverse/method_emulation_oracle.md`（把模拟器当 oracle）
- `wiki/mobile/native-so-pipeline.md`（本仓 SO 流水线：so.py / IDA / emu_run）
- `skills/ctf-mobile-re/SKILL.md`、`skills/ctf-antidebug/SKILL.md`

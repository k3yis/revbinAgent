---
title: Oracle 同一性门禁：交付前先证明"你比对的常量就是运行期那一份"
category: reverse-method
vuln_type: oracle-identity
difficulty: all
tags: [oracle同一性, 交付前门禁, 运行期改写, 诱饵, 写者枚举, 静态初值, 自证, dec(enc(x)), 证据分级, 可撤销结论, 沉没成本, 反诱饵]
keywords: [oracle 同一性, 比对目标, 交付前两问, 诱饵密文, 诱饵数组, 写者枚举, 写引用, SetStaticObjectField, init_array, TLS回调, DllMain, JNI_OnLoad, cctor, GOT槽, 函数指针, 运行期解析函数指针, 无静态xref, br x8, DobbyHook, detours, 自洽, 完美解, key等于iv, 48/48, 硬编码密文, 否定断言, 定案, 沉没成本, 驳回自己, 证据分级, oracle:platform, oracle:binary, oracle:contract]
one_liner: 交付 flag 前强制答两问——① 谁在运行期写这份"比对目标"？② 我的验证证明的是"明文 == 运行期比对目标"，还是只有 dec(enc(x))==x / 本地契约命中？答不上来就不许出 [FLAG]，只许写"候选（弱证据）"。
attack_chain:
- 交付前（强制）：先找到「比对点」——程序把用户输入跟哪块数据比（memcmp / 逐项数组比较 / 字符串等值 / Java·.NET 静态字段 / VM 里的目标缓冲）
- Q1 写者枚举：对这块数据（含它的符号/字段/地址）枚举**写者**而不是读者；静态文件里的值只是初值
- 沿写者链走：.init_array/.fini_array 重定位 → 构造器 → 线程体/回调；PE 的 TLS 回调/DllMain；.NET 的 cctor；JNI_OnLoad → RegisterNatives；GOT 槽 / 函数指针表 / .bss / JS 全局 / 自改 VM 字节码
- Q2 oracle 同一性：验证必须落在"明文 == 运行期比对目标"这一句上（原程序 accept/回显、平台 accepted、或运行期读到的比对数据）；只有自洽证明时标弱证据（oracle:contract）
- 遇到「过于完美」的解（标准算法 + key==iv + 整整齐齐全命中）→ 反向问：作者留下的异常（自定义 S 盒、hook 框架、构造器、无静态 xref 的孤立函数）为什么还没解释？
- 结论里写清 evidence 等级与"哪条输出/哪个地址"支撑它；答不上第二问就降级为候选
failed_attempts:
- 把 Java 层静态可见的 48 字节当密文 → 标准 AES-128-CBC(key=iv) 解出 48/48 可打印，看着"完美"，实为诱饵；原程序比的是 SO 构造器在运行期写进该字段的另一份
- 只查"读者"（xrefs_to 字符串/字段）就宣布"没人改它" → 要枚举的是写者；还要查引用数为 0 的孤立函数（运行期解析来的函数指针）
- 拿"可打印比例高 / 长度刚好 / 逐字节全等"当算法正确的证据 → 可打印性不区分诱饵与真目标
- 中途写下"48/48 定案"再继续 → 后续所有相反信号（无静态 xref 的写者、自定义 S 盒、hook 引擎）都被当噪声；旧结论没先标"待复核"
- 自己写脚本 + 自己写 expected 跑通 = 自证闭环（oracle:contract），被当成了硬 oracle
lesson: 逆向里"解得出"不等于"解对了"。静态读到的任何常量/目标数组都只是初值；交付前必须完成两件事——枚举它的写者（Q1），并让验证覆盖"明文 == 运行期比对目标"这句命题（Q2）。越漂亮的解越要查，越早的"定案"越要能撤销。
---

# Oracle 同一性门禁：交付前先证明"你比对的常量就是运行期那一份"

> **一句话**：你算出来的明文，是拿去跟**哪一份**数据比对的？那一份，真的是你静态读到的那份吗？

这道门解决的不是"算法对不对"，而是**你手上的比对目标是不是真的**。
它不限语言、不限题型：PE / ELF / APK·SO / .NET / JS / VM 字节码 / 固件 / Python 字节码都适用。

---

## 0. 什么时候必须过这道门

**任何准备输出 `[FLAG]` 的时刻**，尤其是：

1. **一路太顺**：静态直接读密文 → 认算法 → 一把解出可打印明文；
2. **命中太整齐**：`48/48`、`32/32` 全等，或 `key == iv` 这种"作者送分"配置；
3. **有异常没解释**：文件里有自定义 S 盒 / hook 框架（Dobby、Detours、Frida 痕迹）/ `.init_array` 构造器 / 引用数为 0 的孤立函数 / 运行期解析的 `BR X8` 型调用；
4. **多候选并存**：静态路径与另一条路径各出一个候选 flag。

满足第 3 条却只交了第 1 条的解 = 典型翻车现场（RE1-app-debug 就是这样）。

---

## 1. 交付前两问（逐字回答，答不上就不许出 flag）

### Q1 — **谁在运行期写这份"比对目标"？**

对「程序拿来和输入比的那份数据」（密文数组、目标字符串、期望哈希、校验表、静态字段…）：

- **枚举写者**，不是枚举读者。`xrefs_to` 只告诉你"谁读了它"，读的人再多也不能证明它的值没被改；
- 存在任何写者，而你没能复原它写了什么 → **静态那份就是诱饵**，不许当 oracle；
- 写者为 0（真没有）→ 也要写清"按什么命令/模式查的"，否则这条否定断言下一轮会变成禁令（见 `method_runtime_override.md` 末节）。

### Q2 — **你的验证证明的是哪一句命题？**

| 你跑的东西 | 实际证明的命题 | 够不够交付 |
|---|---|---|
| `dec(enc(x)) == x` 自检 | 实现自洽 | ❌ |
| 本地 `[VERIFY]` 契约命中（脚本与 `expected` 都是你写的） | 你的脚本能复现你的猜测 | ❌（弱证据 `oracle:contract`） |
| 静态 `cmp` 与明文 48/48 字节全等 | 你解的是**静态读到的那一份** | ❌（那一份可能是诱饵） |
| 喂给**原程序/仿真真函数**，程序判定通过或回显 | 明文 == 真校验路径接受的值 | ✅（`oracle:binary`） |
| 运行期读到的比对数据（hook/断点/内存 dump）与明文一致 | 明文 == 运行期比对目标 | ✅（`oracle:binary`） |
| 平台 accepted | 官方认可 | ✅（`oracle:platform`，唯一硬 oracle） |

> 判据一句话：**只有"明文 == 运行期比对目标"才算验证；"明文 == 我静态读到的那份"永远只是假设。**

---

## 2. Q1 怎么做：跨形态的写者面清单（按成本排序）

| 载体 | 运行期可能改写"比对目标"的位置 | 怎么查 |
|---|---|---|
| ELF / Android SO | `.init_array` / `.fini_array`（文件里常是全 0，真值在 `R_AARCH64_RELATIVE` / `R_X86_64_RELATIVE` 的 addend）、`JNI_OnLoad`、`pthread_create` 线程体 | 读重定位表 → 反编译构造器 → 跟线程体；`so.py info` / `ida_get_xrefs` |
| JNI/Java 静态字段 | `GetStaticFieldID` + `SetStaticObjectField` / `SetIntArrayRegion`；**Java 层看到的数组可能只是 shell** | 在 SO 里搜 `SetStatic*` / `FindClass` 的字符串引用（`so.py strref`） |
| PE | TLS 回调（`.tls`）、`DllMain`、入口点之前的 CRT 初始化、`GetProcAddress` 动态取函数并改写 IAT/GOT | `x64dbg` 在 TLS 回调/入口下断；静态看 TLS 目录与 IAT 写入点 |
| inline hook 引擎 | `(target, replace, &orig)` 三参调用、`ldr x16,[pc,#8]; br x16` 跳板、GOT 槽写入 | **不看段属性**（无 RWX/无 mprotect 不算证据）；看写入点 |
| .NET / Unity Mono | 静态构造器 `.cctor`、`AssemblyResolve`、`Module.Initialize` 里改 `static` 字段 | `dnspy_decompile` 看 `.cctor`；必要时改 IL 让字段在 `Main` 前打印 |
| JS / Electron / Web | 模块顶层代码、getter/Proxy、`Object.defineProperty`、运行时拼字符串 | 断在比较点；grep `defineProperty` / `Proxy` |
| 自定义 VM / 字节码 | 字节码自解密、opcode 重映射、校验表在 `.bss` 里被初始化 | `vm_disasm` 切块；`emu_trace` 看首次写入 |
| 固件 / OTA | 解包后由 loader 段解密到内存的那一段才是真数据 | `firmware_package`；QEMU/Unicorn 里读内存 |
| Python 字节码 | 模块导入期计算、`exec` 解码 | `pycdc` + 反编译；看模块顶层 |

**一条通用动作**：`import`/`init` 之前取一份、之后取一份，**差分**；或者对目标地址下**写**断点（不是读断点）。

---

## 3. 诱饵 tell 清单（越"完美"越要查）

- 标准算法 + `key == iv`（或 key 就是 `01 02 … 10` 这种送分配置）→ 作者可能故意让静态路径"通"；
- 解出的字节数**刚好**等于静态可见数组的长度，且**全部**可打印 → 不代表对，只代表"自洽"；
- 有自定义 S 盒 / 非标 Rcon / 非标轮常数，但你的解**没用上**它们 → 说明真校验路径你没走到；
- 文件里有 `.init_array` / TLS 回调 / `JNI_OnLoad` 里的 JNI 写字段，而你**没读**它们；
- 有函数 `xrefs == 0`（静态没人调）却引用了 `"cmp"`、`"[I"` 这类关键字符串 → 它多半是运行期解析调用的真校验；
- 校验函数被"替换"过（hook 框架存在），但你用的是被 hook 的**原函数**。

> 口诀：**异常不解释清楚，就不许宣布答案。**

---

## 4. 反沉没成本：结论要可撤销

- 写进笔记/结论前先标 **evidence 等级**（见下表）；"待复核"是最常用的状态；
- 一旦出现"新的写者 / 新的运行期证据"，**旧结论立即降级**（不是"补充"，是"作废重来"）；
- 禁止用"已经定案 / 48/48 定案 / 前面验过了"挡住复核：这类句子会把后续所有相反信号变成噪声（实测代价：整题答错）；
- 复核成本要低：一条 30 秒内能跑完的命令；跑不了就说明你的排除不可靠。

---

## 5. 30 秒交付清单（可复制粘贴到 conclusions/notes）

```
[Oracle 同一性门禁]
Q1 比对目标 = <地址/字段/字符串>；它的写者 = <无 | 列出每个写者地址与写入内容>；
   枚举方式 = <命令/模式/断点>；静态那份是否运行期那一份 = <是/否/已复原>
Q2 我的验证证明 = <明文 == 运行期比对目标；依据：原程序回显 / 运行期读到 / 平台 accepted>
   （若只有自证：标 oracle:contract，只许写"候选"）
诱饵 tell 检查：key==iv? 标准算法? 未解释的自定义表/hook/构造器? 0-xref 关键函数? = <逐项结论>
结论等级 = <L0 静态读到 | L1 写者枚举后排除 | L2 运行期取值 | L3 oracle 对拍；交付需 ≥L2（或 L3）>
```

**等级表**：L0 = 只静态读了值；L1 = 枚举写者后证明"没有改写"（或已复原改写）；L2 = 运行期读到了比对目标；L3 = 原程序/平台判定通过。**L0/L1 只够写假设，不够出 flag。**

---

## 6. 案例：RE1-app-debug（`wdflag{40da497b…}` 才是真的）

| 候选 | 来源 | 门禁判定 |
|---|---|---|
| `wdflag{a3b40f2e…}` | 标准 AES-128-CBC(key=iv=01..10) 解 `Checker.cmp` 48 字节，48/48 相等 | **诱饵**：Q1 的写者没查——`sub_1B090` 会用 `.rodata 0x10E28` 的 48 字节 `SetStaticObjectField` 覆盖 `cmp`；静态那份根本不是运行期那份 |
| `wdflag{620e6b93…}` | 伪 oracle（拿的是过期/静态函数指针的路径） | 作废：oracle 不是运行期的 |
| `wdflag{40da497b…}` | 用 `.rodata 0x10E28` 的自定义 S 盒 AES 解密，并以 `sub_1B090` 的 JNI 写入点封闭证明 | **通过**：写者已复原 → 比对目标锁定为运行期写入值；验证命题 = "明文 == 运行期比对目标" |

**这件事三个可复用教训**：
1. Q1 要先于 Q2：写者没查，Q2 的"48/48"再漂亮也无效；
2. 有自定义 S 盒、有 `DobbyHook` 类 hook 引擎、有无静态 xref 的孤立函数时，静态"完美解"默认按诱饵处理；
3. "定案"两个字不能写；写成"L0/L1 假设 —— 待运行期复核"就不会锁死。

---

## 相关

- `wiki/reverse/method_runtime_override.md`（写者面更细的 SO 版：`.init_array` → 构造器 → 线程体 → GOT/函数指针）
- `wiki/reverse/method_static_first_dynamic.md`（什么时候值得动调取运行期值）
- `wiki/reverse/method_emulation_oracle.md`（把真函数/模拟器当 oracle）
- `wiki/reverse/method_obf_judgment.md`（否定断言纪律 / 可读性门禁）
- `skills/ctf-reverse-total/SKILL.md` §十三（验证闭环，本页是它的第 0 关）
- `skills/ctf-mobile-re/SKILL.md` §7（native 专属踩坑：静态 0 命中 / inline hook 判据）

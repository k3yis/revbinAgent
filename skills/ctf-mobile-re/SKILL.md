---
name: ctf-mobile-re
description: 移动端 native 层深挖（SO/JNI/离线仿真/反调试/壳）：so.py（ELF 侦察·字符串·按虚址 dump·反汇编·字符串引用·调用者·SVC·JNI 调用点）与 emu_run.py（Unicorn 单函数离线仿真，脱开 App 复算校验函数）两条确定性通道。APK 带 lib/*.so、拿到 .so、JNI RegisterNatives、静态读不动要"真跑一遍"、Frida/反调试被拦时使用；与 ctf-reverse-android（Java 层与脱壳总流程）、ctf-frida-dynamic（真机 hook）、ctf-antidebug 配套。
license: MIT
metadata:
  user-invocable: "true"
---

# Native SO / JNI 深挖（so.py + emu_run.py）

> **一句话**：APK 里只要有 `lib/**/*.so`，Java 层往往只是门面——校验/解密在 SO 里。
> 先 `read_skill ctf-reverse-android` 走 Java 层定位调用点，再回本篇打 native 层。
> 工具都在本仓库 `tools/mobile/`，用 `bash` 调本机 `python`（3.14，已装
> unicorn/capstone/keystone/pyelftools/lief/z3；**androguard 未装**，别写 `import androguard`）。
> 知识库正文在 `wiki/mobile/`（`wiki_search` / `wiki_read` 读，见 §6）。

## 0. 什么时候读这篇

| 触发 | 走哪几节 |
|---|---|
| APK 里有 `lib/arm64-v8a/*.so`，且 Java 层只看到 `native`/`System.loadLibrary` | §2 → §3（静态）→ §4（仿真/真机） |
| 单独给了一个 `.so`（无 APK） | §2 → §3 |
| 看到 `RegisterNatives` / 没有 `Java_*` 导出 | §2 的 `so.py jni` + `wiki/mobile/android-internals.md` |
| 静态读不懂、想"真跑一遍这个函数"看输入→输出 | §4（emu_run.py） |
| App 起了 Frida 就崩 / 检测到 root·调试器·hook 后退出 | §5 + `wiki/mobile/anti-detection.md` |
| APK 加壳、DEX 加密、内存里才出现真 dex | §5 末 + `wiki/mobile/unpacking.md` |
| 算法已经认出来、只差"常数/key/密文在哪" | §3 的 `so.py dump` / `so.py strings` / `so.py strref` |
| `adb devices` 空 / frida 连不上（还没进 `so.py`） | 先 `emu_boot.py status` → `boot -w` → `frida-server --start-only`（§1 表末三行） |

**先做 30 秒确定性侦察，再决定路线**（顺序别倒）：

1. `diec_scan({path})` —— 是 ELF 还是 PE、有无壳、编译工具链。
2. `elf_anomaly({path})` —— 段尾缝隙藏数据 / TEXTREL / 空壳函数（SO 特有的藏法）。
3. `so.py info <so>` —— 段/节、`PT_LOAD` 的 `raw=YES/NO`、导出/导入、重定位、vaddr↔offset 换算。
4. 需要 IDA 时：直接调 `ida_open_file({path})`（**离开"未连接"三个字**，见 §3.0）。

## 1. 命令行速查（`bash` 里用 cmd 语法；路径加引号）

> `$T` 只是本文缩写，代表本仓库的 `tools/mobile` 目录。**实际命令把路径写全**——
> cmd.exe 里没有 `$T` 这个变量（把 `<repo>` 换成你的仓库路径，写 `python "<repo>\tools\mobile\so.py" info "x.so"`）。

| 想干什么 | 命令 |
|---|---|
| ELF 侦察（段/导出/导入/依赖） | `python "$T\so.py" info "<so>"` （`--json` 结构化；`--v2o 0x1234` 换算偏移；`--grep PAT` 过滤） |
| 列字符串 | `python "$T\so.py" strings "<so>" --min 6 --grep key` |
| 按**虚址**读字节（hex+ascii） | `python "$T\so.py" dump "<so>" 0x1a2b0:64` （`--off` 表示按文件偏移） |
| 快速反汇编 | `python "$T\so.py" disasm "<so>" --symbol Java_pkg_Cls_chk` 或 `--addr 0x10e0 --count 40`（`--grep` 过滤行） |
| 反查"谁引用了这个字符串/常量表地址" | `python "$T\so.py" strref "<so>" 0x2a8e1 [更多地址]` |
| 反查"谁调用/跳转到这个函数" | `python "$T\so.py" callers "<so>" 0x9a10`（`--bl-only` 只看 BL） |
| 扫内联 `SVC` + syscall 号（反调试/ptrace 检测的机器码层证据） | `python "$T\so.py" svc "<so>"` |
| JNI 调用点 + Java 第 1 参类型推断（`GetStringUTFChars` 的 jstring 来自哪个参数） | `python "$T\so.py" jni "<so>" --symbol Java_...` 或 `--addr 0x33a4` |
| 离线跑一个导出函数 | `python "$T\emu_run.py" "<so>" --sym <name> --args "0,0" --timeout 5` |
| 离线跑一个地址（无符号） | `python "$T\emu_run.py" "<so>" --off 0x1234 --args "..."` |
| JNI 风格调用（自动桩 env/jobj） | `python "$T\emu_run.py" "<so>" --sym <name> --jni --args "env,0" --trace-stubs --log-jni` |
| 加壳 APK 拆包/取内存 dex | `python "$T\unpack.py" --help`（先看 help 再决定，见 §5） |
| Frida 脚本按文件跑（Python 侧） | `python "$T\frida_run.py" --help`（见 §5.2） |
| 模拟器/adb 端口/config 三件事体检 | `python "$T\emu_boot.py" status` |
| 一键起 MuMu 实例 + 回写 `emulator.adb_port` | `python "$T\emu_boot.py" boot -w`（`--timeout 180`） |
| 拉起设备侧 frida-server + forward + 自检 | `python "$T\emu_boot.py" frida-server --start-only`（设备上没那份才加 `--download`） |

**输出解释要守住的一条**：`so.py` 的结果是**文件字节的确定性事实**（地址、字节、引用关系），
不是"我觉得"；把它当证据写进结论，而不是再手写 capstone 脚本复算同一件事。

## 2. 分流决策树

```
拿到 APK / .so
├─ 有 lib/*.so？ ── 否 ─→ 回 ctf-reverse-android（纯 Java 层）
└─ 是
   ├─ ① 取 so 到本地：读 zip（file_digest 列条目 / bash unzip / apktool d）→ 记下 ABI
   │     · 多个 ABI 时优先 arm64-v8a（真机/模拟器都是 64 位；32 位版可作对照）
   ├─ ② 先 so.py info：看导出符号有没有 Java_* 或 JNI_OnLoad
   │     ├─ 有 Java_pkg_Cls_method → 那就是入口，直接 §3 反编译它
   │     ├─ 只有 JNI_OnLoad / 没 Java_* → RegisterNatives 动态注册：
   │     │     `so.py jni <so>` 看 RegisterNatives 调用点，再用 `so.py strref` 找名字字符串
   │     └─ 导出被剥（strip 过）→ 用 `so.py strings` + `so.py strref` 从错误串/常量表反推函数
   ├─ ③ 静态能读懂校验式（IDA 反编译 + 常量表到位）→ 直接写解密脚本（run_python）
   ├─ ④ 读不懂 / 花指令·VM·自解密 → §4 离线仿真跑一遍；仍不行 → §5 真机 hook
   └─ ⑤ App 有壳/反调试（attach 就死、frida 一挂就退）→ §5.3 + wiki/mobile/anti-detection.md
```

**三条铁律（别重踩）**：

1. **只给代码不给常量表 = 无解**。校验在 SO 时，密钥/密文/S 盒/VMP 字节码都在 `.data`/`.rodata`；
   必须 `so.py dump`（或 `ida_get_bytes`）把**被引用地址**的字节取出来，别只看反编译文本。
2. **别在没确认入口前就批量反编译**。先 `so.py info` 看导出 → 锁定 1~2 个入口 → 才展开。
3. **`so.py`/`emu_run.py` 能确定的事，不要手写 unicorn/capstone 重造**（见 §4 末尾）。

## 3. 静态：IDA（主）+ so.py（补）

### 3.0 IDA 不可用 ≠ "未连接"

- 系统提示里 `IDA MCP：未连接` **只表示此刻 13337 没监听**；调 `ida_open_file({path:"<so>"})`
  会自动拉起 IDA（`-A` 自主模式，最多等约 120 秒）再把 MCP 接上。
  **不要因为"未连接"就绕开 IDA 去手写 capstone**——先调一次 `ida_open_file`。
- 真失败（`tools.ida` 没配 / 拉起后端口仍不通 / 插件没加载）时错误信息会直说；这时才退回
  `so.py`（静态字节）+ `emu_run.py`（仿真）+ `elf_anomaly`。
- IDA 里打开 `.so` 时**地址就是 vaddr**：`ida_get_bytes({address:"0x1a2b0"})` 不用换算；
  要文件偏移才 `so.py info --v2o 0x1a2b0`。

### 3.1 Ghidra 术语 → 本仓 IDA 工具对照（MobileRE 手册里的写法按这张表替换）

| MobileRE 手册里的 Ghidra 动作 | 本仓做法 |
|---|---|
| `ghidra_get_current_program_info` / `ghidra_get_function_count` | `ida_list_functions({})`（自动分页）/ `ida_open_file` 回执 |
| `ghidra_decompile_function` | `ida_decompile({function_name:"Java_pkg_Cls_chk"})` 或 `{address:"0x9a10"}` |
| `ghidra_get_xrefs_to` | `ida_get_xrefs({address:"0x2a8e1"})`（字符串/表地址） |
| `ghidra_list_strings` / 搜字符串 | `ida_find_strings({regex:"flag|key|nonce"})` |
| `ghidra_read_bytes` / dump 数据段 | `ida_get_bytes({address:"0x..."})`（hex+ascii） |
| `ghidra_list_globals` / 全局表 | `ida_list_globals({count:500, offset:0})`（分页） |
| `ghidra_run_script`（`tools/ghidra/*.java`） | **未移植**：用 `so.py` 的 info/strings/strref/callers/jni 代替 |
| `so_apply_rename.java` 批量改名 | 现场写 10 行 IDAPython（`ida_py_eval`）比搬脚本省事 |
| `so_vm_*.java`（VMP 拆 handler） | 未移植；先 §4 仿真跑通再考虑手写 IDAPython |

### 3.2 从 Java 层找到 native 入口

1. `read_skill ctf-reverse-android` §0 走 JEB/jadx，找出 `System.loadLibrary("xxx")` 的类和
   `public static native ...` 声明（**类全名 + 方法名 = `Java_<类>_<方法>`**；转义规则：
   `_`→`_1`、`/`→`_`，如 `com.a.b.C.d_e` → `Java_com_a_b_C_d_1e`）。
2. `so.py info <so> --grep Java_` 看导出里有没有；没有 → RegisterNatives，见 §2 ②。
3. 反编译入口，**同时**取它引用的常量表（§1 的 `dump`/`strref`）。
4. 不确定参数/缓冲区 → `so.py jni <so> --symbol ...` 看它对 `env` 调了哪些 JNI、`jstring` 来自第几参。

### 3.3 SO 特有的"藏数据"位置（静态必查）

- `.rodata` / `.data` 高熵块（密钥、密文、S 盒、VMP 字节码）
- `PT_LOAD` 的**段尾缝隙**（filesz < memsz 那段；`elf_anomaly` 会点名）
- 初始化函数（`.init_array` / `JNI_OnLoad`）里被 `memcpy`/循环还原的数据 → 静态看不到明文，必须 §4/§5
- **`.init_array` 的指针要去重定位表读**（文件里那 16 个 0 是占位，值由 `R_AARCH64_RELATIVE` 填）→ 构造器 → 它起的线程体
  → 看它是否 `SetStaticObjectField` 改写 Java 静态字段 / 写 `.bss` / 写 GOT 槽。**Java 层那个"密文数组"可能是诱饵**（见 `wiki/reverse/method_runtime_override.md`）
- `so.py strings --grep` 找 `flag`/`key`/`nonce`/`salt`/`Error`，再 `so.py strref` 反查引用点
- 字符串被**单字节 XOR** 化时 grep 会全空：先整文件 `b ^ k` 试一遍（用 `com/`、`/system/`、`/proc/` 这类已知前缀求 `k`）再搜

## 4. 离线仿真：`emu_run.py`（Unicorn，不启动 App）

**何时用**：试上万个输入/穷举、反调试挂不上、只想看"这个函数对给定输入输出什么"、
或函数完全不依赖 JNI/网络/文件系统。**何时不用**：能真机 hook 一次就拿到 → 用 `frida_hook`
（便宜、真值）；要单步断点 → `ida_dbg` / x64dbg（`emu_run` 不是调试器）。

```bash
# 最小可用：按导出符号跑，打印 x0=... insns=...
python "$T\emu_run.py" "<so>" --sym <name> --args "0,0" --timeout 5
# 按偏移（无符号函数）：--off 0x1234
# JNI 形态：--jni --args "env,0" --trace-stubs --log-jni
```

| 现象 | 含义 / 下一步 |
|---|---|
| 正常返回 `x0=0x… insns=N` | 成功；把 输入→输出 记成一条硬事实 |
| 一取指/取数就错（UNMAPPED） | 映射方式错：`so.py info` 看 `PT_LOAD` 的 `raw`，必要时 `--raw` |
| `[!] unstubbed: <name>` | 导入没桩：`--imp <name>` 或 `--stub <name>=<值>`（如 `getpid=1234`） |
| TLS 崩 / `__stack_chk_fail` | 走 Harness：`--setup hooks.py` + `emu_setup.py` 的 `setup_tls()` |
| 一直不返回 | 加 `--timeout`；多半死循环/等输入，先用 `--trace` 看卡在哪 |
| JNI 返回 NULL 后崩 | `--trace-stubs` 看命中槽位，按槽补桩 |
| 结果像垃圾 | 参数没按 ABI 传（`w0/w1/x2…`、64 位指针要先写到内存再传地址）；先跑最小实例 |

观测层（**先想清楚要看什么再跑**）：

```bash
--watch-code 0x…             # 到某条指令停下，打印寄存器
--watch-regs x0,x1           # 到 watch-code 时顺便打印这些寄存器
--watch-buf "x19+0x61f0:16"  # 按寄存器+偏移 dump 缓冲区（解出的明文/密钥这样看）
--watch-read lo-hi --watch-write lo-hi --watch-max 8   # 谁读/写了这段内存（查表访问模式）
--scan <hex> [--scan-at 0x…] # 在内存里扫特征字节（找被解出的明文/常量）
--trace                      # 执行轨迹（量大，先窄窗口）
--dump-jni-out out.bin       # 把 NewStringUTF/SetByteArrayRegion 内容落盘
--ret-str / --out-arg N:LEN  # sret 返回 std::string / dump 第 N 个参数缓冲
```

复杂签名（`std::string`、`std::vector`、C++ `this`、GOT 桩）用 `--setup hooks.py` +
`emu_setup.py` 的 `std_string` / `std_vector` / `call_sret` / `install_stub`。
细节与卡壳树：`wiki_read(path=mobile/so-emulation.md)`、`wiki_read(path=mobile/troubleshooting.md)`。

**结论带置信度**：仿真里的桩值（`getpid`、`rand`、时间）是猜的，靠桩跑通的结论标
"依赖桩值，未真机复核"；能上真机就用 `frida_hook` 复核一次。

> ⚠️ **别手搓**：`emu_run.py` 已处理 AArch64 栈对齐、`adrp` 页基、导入桩、JNI 桩槽位、
> TLS/stack_chk、段映射；自己从零 `import unicorn` 等于把这些坑全踩一遍。
> 要自定义行为就在 `--setup hooks.py` 里插函数，别重写它的活。

## 5. 动态与对抗

### 5.1 先判断要不要动调（省时间）

- 静态已读得出校验式 + 常量表齐全 → **不动调**，直接写脚本。
- 静态看不到明文（运行时解密 / 自修改 / VM）→ 仿真或动调。
- 动调前一问：**`frida-ps -H 127.0.0.1:27042` 能列进程吗？** 不能 → 先修 Frida 环境
  （见 `skills/ctf-frida-dynamic/SKILL.md` 的"环境"段），别急着写脚本。

### 5.2 Frida 脚本库（46 个模块，已搬到本仓）

位置：`tools/mobile/frida_scripts/`（相对仓库根）

| 目录 | 有什么 | 用途 |
|---|---|---|
| `core/utils.js` | 公共层（`CONFIG_OVERRIDE` 合并、hexdump、地址工具） | **必须先加载**，其余模块依赖它 |
| `monitors/` | `native_crypto_monitor.js`、`jni_bridge_monitor.js`、`native_hooker.js`、`memory_scanner.js`、`svc_tracer.js`、`thread_monitor.js`、`crypto_monitor.js`… | native 加解密参数/明文、JNI 调用流、SVC、检测线程 |
| `bypass/` | `root_bypass.js`、`ssl_unpinning.js`、`fingerprint_bypass.js`、`frida_feature_hider.js`、`exit_blocker.js`、`dlsym_tracer.js`… | 反调试/反 hook/root 检测绕过 |
| `utils/` | `dex_capture.js`、`dex_cache_dump.js`、`codeitem_dump.js`、`so_dump.js`、`scan_register_natives.js` | 内存 dex 抓取、RegisterNatives 定位、SO dump |
| `checklist/` | `keystore_audit.js`、`webview_ssl_check.js` | 存储/WebView 审计 |

**三条注意（MobileRE 原文假设与本机不同）**：

1. **加载顺序**：模块是 `-l scripts/core/utils.js -l scripts/monitors/xxx.js` 两段式；
   本仓 `frida_hook({script, target})` 只吃一个 script → 把 `utils.js` 正文**拼前面**再拼目标模块
   （或顶部 `var CONFIG_OVERRIDE = {...}` 覆盖默认配置）。
2. **连接参数**：模块注释写 `frida -H 127.0.0.1:8888` + `su -c`；本机约定 **`127.0.0.1:27042`**。
   `su -c` 只在 root 设备有效；模拟器非 root 用 `frida -H 127.0.0.1:27042 -f <包名>` 或 attach。
3. **别整份贴进上下文**：脚本几 KB~几十 KB，先 `grep` 出函数名/配置键，再只拼需要的模块。

### 5.3 反调试 / Frida 检测（一挂就退、一 attach 就崩）

先做**特征扫描**（确定性）：在 so 里搜 `frida`、`gum`、`/proc/self/maps`、`/proc/self/status`、
`TracerPid`、`ptrace`、`PR_SET_DUMPABLE`、`__system_property_get`、`getppid`、`kill`、`exit`、
`abort`、`/data/local/tmp`、`magisk`、`xposed`，以及 `so.py svc <so>` 扫出的内联 `SVC`。
完整 Phase 0~6 与 9 类指纹见 `wiki/mobile/anti-detection.md`；hook 框架检测面见
`wiki/mobile/android-internals.md` §12。

处置顺序（成本从低到高）：

1. **绕**：`frida_feature_hider.js` / `root_bypass.js` / `thread_blocker.js`（先让检测看不到你）。
2. **堵**：`exit_blocker.js` 拦 `exit/_exit/killProcess`（同时先看清它为什么退）。
3. **改**：hook 检测函数返回常量（`native_hooker.js` 的 `Interceptor.replace`），记下"改了哪个函数"。
4. **不动它**：走 §4 离线仿真——反调试在仿真里不会跑（除非你 stub 了它）。

> 铁律：**先定位检测点，再决定绕/堵/改**。直接上"全套 bypass"会把检测点和业务逻辑一起盖住。

### 5.4 壳 / 加密 DEX

- 判断：`diec_scan` 报 packer；类列表里出现 `StubApp`、`com.secneo`、`com.tencent.StubShell`；
  或 `classes.dex` 只有几百字节。
- 入口：`python "$T\unpack.py" --help`（先看支持哪些模式）；内存 dex 用
  `frida_scripts/utils/dex_capture.js` + `dex_cache_dump.js`（需真机/模拟器在跑）。
- 脱出的 dex 合并/去重：`dex_rebuilder.py` / `dex_dedupe.py`（`--help` 看参数）。
- 完整流程：`wiki_read(path=mobile/unpacking.md)`；内存 dump 路线见 `ctf-frida-dynamic`。

## 6. 知识库索引（`wiki/mobile/`，用 `wiki_search` / `wiki_read`）

| 页 | 内容 | 什么时候读 |
|---|---|---|
| `mobile/so-analysis-pipeline.md` | SO 分析方法论主线 | 第一次做 SO 题，先通读 |
| `mobile/so-emulation.md` | 仿真的定位 + 卡壳树（JNI 槽位/TLS/syscall/死循环） | emu_run 跑不通时 |
| `mobile/troubleshooting.md` | 疑难症状 → 原因 → 处置 | 卡住时按症状查 |
| `mobile/android-internals.md` | ART/JNI/RegisterNatives/dex 结构、hook 检测面 | 看 JNI 参数、动态注册 |
| `mobile/anti-detection.md` | 反调试/反 hook 9 类指纹 + Phase 0~6 | frida 一挂就退 |
| `mobile/crypto-hook.md` | 密码学 hook 点（native 对称/哈希/白盒） | 要抓 key/IV/明文 |
| `mobile/unpacking.md` | 壳类型与脱壳路线 | APK 加壳 |
| `mobile/static-analysis.md` / `mobile/behavior-analysis.md` | 静态 / 行为分析手法 | 要方法论细节 |
| `mobile/native-audit.md` | 漏洞与可达性视角（判断"哪个校验真被调用"） | 不确定哪个函数在用 |
| `mobile/api-reference.md` | Frida/NDK/JNI API 速查 | 写 hook 忘接口签名 |
| `mobile/native-so-pipeline.md` | 本仓版：Ghidra→IDA 映射 + so.py/emu_run 工作流 | 从别的 SO 手册迁过来时 |

> 这些页是 MobileRE-Skill（MIT）原文搬入（未改工具名），其中 `ghidra_*` 一律按 §3.1 换成 `ida_*`。

## 7. 踩坑清单（native 专属）

- **`adb`/`su` 假设**：MobileRE 手册默认已 root（`su -c`）+ frida-server 在 8888；本机是
  模拟器 + 27042。照抄命令前先 `frida-ps -H 127.0.0.1:27042` 自检。
- **ARM64 vs ARM32**：`x0..x7` 传参、`x0/w0` 返回；32 位 so 用 `w0`；64 位指针先写内存再传地址。
  混用会得到"垃圾结果"而不是报错。
- **`--args` 里的数是指针/寄存器值**，不是"我传个字符串"；字符串缓冲区要 `--setup hooks.py` 里 map 再传址。
- **JNI `env` 是桩**：仿真里的 `GetStringUTFChars` 返回内容由桩决定，拿到的"明文"可能是占位符
  —— 看到可疑常量先 `--trace-stubs` 核对来源。
- **strip 过没有符号**：`so.py info` 里 dynsym 为空；用 `strings` + `strref` 找入口，
  或 `ida_list_functions` 后按"引用了错误串的函数"倒推。
- **混淆/花指令**：先 `so.py disasm` 看是否 `BL` 到怪地址的假跳转；SO 侧优先靠"仿真跑真路径"绕开静态误判。
- **VMP/解释器**：不要逐个反编译 handler（烧光预算）。先取常量表 + `--watch-code` 抓一回派发，再决定正向模拟。
- **别跨层搬结论**：Java 层的字符串常量与 native 层的密文常量是两码事，写结论标清"来自哪个文件/地址"。
- **静态 0 命中 + 算法骨架完整 = 先换"数据来源"假设**：不是"key 不在文件里"，而是"我手上的密文/常量/被调函数不是运行期那一份"。
  按 `.init_array` → 构造器 → 线程体 → JNI 写静态字段 / GOT 槽 / 函数指针 这条链查，10 分钟能证伪（`wiki/reverse/method_runtime_override.md`）。
- **判"有没有 inline hook"不看段属性**：没有 RWX 段 / 没有 `mprotect` 调用 / `.text` 没静态写入点，**都不算证据**（hook 框架常自带 `mprotect`，且静态链进 `.text`）；
  要看的是 GOT 槽与函数指针表的**写入点**、`ldr x16,[pc,#8]; br x16` 型 trampoline、`(target, replace, &orig)` 三参调用。
- **自建分组密码的 `dec(enc(x))==x` 只证明实现自洽**，不证明轮序/状态布局/填充与真程序一致；对不上密文时排查顺序是 **密文来源 → key/IV 来源 → 轮状态布局 → 填充**，
  用 `emu_run.py` 把真函数当 oracle（喂输入看输出是否等于程序里比对的那串）。
- **交付前两问（通用门禁，别只当踩坑）**：① 谁在运行期写这份"比对目标"？（枚举**写者**：`.init_array`/`JNI_OnLoad`/线程体 → `SetStaticObjectField`/GOT 槽/函数指针/hook 框架）
  ② 我的验证证明的是"明文 == 运行期比对目标"，还是只有 `dec(enc(x))==x` / 本地契约命中？
  答不上第二问只许写"候选"；`key==iv`、标准算法一次解出 48/48 可打印、自定义 S 盒/hook 引擎/0-xref 孤立函数没被解释 = 诱饵 tell。
  完整页与 30 秒清单：`wiki_read(path=reverse/method_oracle_identity.md)`。
- **实战模拟器是 MuMu NX12（装哪个盘都行，以 `emu_boot.py` 探测到的为准；探测顺序 `MUMU_MANAGER` → `MUMU_HOME` → `%ProgramFiles%`），不是 Nox**：
  没有 `Nox.exe`，控制面是 `<安装目录>\nx_main\MuMuManager.exe`（`control --vmindex N launch|shutdown|restart`、
  `info --vmindex all`、`adb --vmindex N --cmd ...`）；Nox 的 `-clone:<name>` 它**不认**（多余参数被忽略），
  所以 config 的 `emulator.nox_path` 指到 `tools/mobile/mumu_launch.bat`（由 `emu_boot.py write-config` 生成）而不是 exe。
- **adb 端口按实例各存一份**：`<安装目录>\vms\MuMuPlayer-12.0-<N>\configs\vm_config.json` →
  `vm.nat.port_forward.adb.host_port`（实测实例 1 可能是 **16416**，别照抄网上的 16384/62025/5555）。
  端口的唯一可靠来源是这个文件，`emu_boot.py status` 会直接读它（`--manager` 可指定 MuMuManager.exe）。
- **用模拟器自带的 `adb.exe`**（`<安装目录>\nx_main\adb.exe`）：PATH 里那份版本不一致会表现为
  「刚 `adb devices` 在线，下一秒 `Can't find service: package`」（`electron/app.js` 里同因注释）。
- **frida-server 已在镜像里**：`/data/local/tmp/frida-server`（x86_64，17.31.1，与 PC 端 frida 同版本），
  `adb shell id -u` 是 2000 但要 root 才能起，走 `su -c 'nohup ... &'`（`emu_boot.py frida-server --start-only` 已封装）。

## 8. 产出契约（与本仓其他技能一致）

- 每条 native 结论带**地址/符号 + 值**：`0x9a10 (Java_..._chk) 引用 0x2a8e1 = "…"`。
- 跑过仿真或 hook 的贴**真实输出**（`x0=… insns=…` / hook 日志原文），不要只写"我认为"。
- 多候选（多组密文/S 盒/多 ABI）→ 先确认"哪条被真正引用"，再出 `[HYPOTHESES]`/`[VERIFY]`。
- 失败也要写清：卡在哪层（Java/native/壳/反调试）、已排除哪些路线、下一步缺什么（一个具体动作）。
- 最后按系统提示输出 `[EXPERIENCE]…[/EXPERIENCE]`（把坑写进去更有价值）。


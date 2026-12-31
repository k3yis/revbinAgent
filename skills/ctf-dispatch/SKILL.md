---
name: ctf-dispatch
description: CTF 逆向题总调度：题目分类 → 选择专项方法 → 卡题换路（pivot）→ 汇总输出。开始分析一道新题、或卡住不知道下一步时使用（Windows PE 动态调试走 x64dbg）。
license: MIT
metadata:
  user-invocable: "true"
---

# CTF 逆向题调度与卡题决策

> **入口提示**：若不确定该走哪条路，先读 `ctf-reverse-total`（全流程总纲）。
> 它把判型、结构检测、算法识别、求解选型、动调纪律、验证闭环串成一条主线，
> 并按症状给出踩坑速查表。本文负责"分流 + 卡题换路"，总纲负责"整体顺序"。

## 分流表

| 输入特征 | 类型 | 方法路径 |
|---|---|---|
| URL / 抓包流量 / 加密参数（sign/token/X-Bogus 类）| Web/JS | ctf-jsreverse（Burp 联动五阶段） |
| `.js/.mjs` 混淆代码 | JS | ctf-jsreverse 路径A（四板斧/AST） |
| `.apk` / `.dex` / `.jar` | Android | ctf-reverse-android（Java 层：JEB MCP 装了就用；`jeb_*` 报「未配置 tools.jeb」= 本机没装 JEB → 直接 `jadx -d out_jadx --no-res --show-bad-code x.apk`，见其 §0.2，别在 JEB 上反复重试）|
| `.exe/.dll`（含 mscoree）/ `Assembly-CSharp.dll` / `GameAssembly.dll`+`il2cpp_data` | .NET / Unity | `dnspy_decompile`（`mode:"decompile"` 整包导出 C#；`mode:"type", type_name:"命名空间.类型"` 看单类——命名空间须与源码 `namespace` 一致，也可给短类名，拿不准先整包导出 grep `namespace`；`mode:"gui"` 改 IL）→ 再按 `ghidra-re-loop` §5；Mono 可编辑，IL2CPP 回 native 轨（§4）|
| `.exe/.dll`（native）| PE | ctf-reverse-binary；要运行时值 / 脱壳 dump / 反调试验证时上 `x64dbg`（`action:"launch", path:"<目标exe>"` → `debug.state` → `modules.list`/`disasm.at` → `bp.set_software` → `debug.run` → `regs.all`/`mem.read`；`dump.module`+`dump.fix_iat` 脱壳；不用手动开 x64dbg：桥不通自动拉起、exe 免配置自动查找（设置页「工具路径 → x64dbg」可留空），只需 x64dbg 的 plugins 里有 x64dbg_mcp 插件）|
| `.so/.elf/.out` | ELF | ctf-reverse-binary（+ ptrace 反调试预案）|
| `.pyc/.pyo` / PyInstaller 打包 exe / PyArmor | Python | ctf-reverse-langs §1 |
| Go 二进制（`gopclntab`/`main.main`）| Go | ctf-reverse-langs §2：`goresym_recover({path})` 恢复符号并回填 IDA（加壳/自解压先脱壳，再对解出的二进制跑——GoReSym 读不到 gopclntab 会直接报错）|
| Rust 二进制（`core::panicking`/mangled 符号）| Rust | ctf-reverse-langs §3（rustfilt demangle）|
| `.luac` / LuaJIT / 加密 Lua | Lua | ctf-reverse-langs §4；注意版本字节匹配 |
| `.wasm` | WASM | wasm2wat / wasm-decompile |
| `.pcap/.pcapng` / 抓包文件 / usb 流量包 | 流量分析 | ctf-pcap（先 `traffic_extract` 看每流端口/包数/熵/hex 预览；它只解析 Ethernet+IPv4+TCP —— pcapng/USB/UDP/ICMP 要按它的 §1 骨架自己剥；USB HID 键盘、DNS/ICMP 隧道、TLS keylog、私有协议解码链都在正文） |
| 固件/无扩展名 bin / 路由器 dump / OTA 包 | IoT 固件 | ctf-iot-firmware（binwalk→解包→rootfs 找后门/口令→QEMU 仿真）|
| `.dmp`/`.vmem`/`.raw` 内存镜像 / `hiberfil.sys`（`file` 看到 `MDMP`、`hibr`、或一片纯二进制）| 内存镜像 | 本工具**没有**专门技能：`run_python` 扫 ASCII + UTF-16LE 串（内存里的 flag 大多是字面量，宽字符也要扫）→ 找不到再按页切块比熵、找高熵区或进程名（`EPROCESS` 里的 image name）；`x64dbg`/`cheatengine` 只作用于**活进程**，不能"打开"镜像；机器上装了 Volatility 才走 `vol -f x.raw windows.pslist/malfind/cmdline` |
| 迷宫/棋盘/状态机（输入是方向串 wasd/udlr）| 迷宫题 | ctf-reverse-tooling §迷宫 |
| 逻辑读懂但手算不完（逐字节校验/大循环/约束方程）| 自动化求解 | ctf-reverse-tooling（Z3/暴力）|
| 输入经大量分支，静态读不动 | 自动化求解 | ctf-reverse-tooling（angr 符号执行）|
| 自写 VM/自定义字节码/虚拟机保护（大数组、switch 大循环、`~(a&b)` 单指令、分段 dispatch）| VM/字节码 | ctf-vm（先判型：`vm_disasm` 切基本块 / `emu_trace`+`ida_apply_trace` 连段 / 复刻模拟器 / z3 / Frida 爆破；只需黑盒模拟时才用 ctf-reverse-tooling 的 Unicorn）|
| 静态读不动 / 需要**运行时值**（解出的字符串、展开的密钥、真实分支走向）| 定向动态调试 | ctf-reverse-binary §6.1 入场纪律 + wiki `reverse/method_static_first_dynamic.md` |
| SMC 自修改 / 反调试 / GUI 对话框校验 | 定向动态调试 | 同上；SMC 在解密循环结束处下断后 dump，再对新字节静态分析 |
| 表达式是 MBA 味 / 每块都跳回同一个 switch / 一堆恒真分支 | 编译器级混淆 | `ctf-obf-llvm-mba`（先删谓词 → 化简 MBA → 再重建控制流；msynth+oracle）|
| IDA/JEB 不可用、MCP 采集为空、要跨架构看窗口、要对比 patch 前后两份 | 工具链兜底 | `ctf-tool-fallback`（Ghidra headless 坑表 / radare2 / RetDec / BinDiff·Diaphora / Triton）；**APK 无 JEB 别走 Ghidra** → `ctf-reverse-android` §0.2 jadx → §0.3 apktool/smali → §0.4 androguard |
| 要无头批量导出全量反编译产物 / 要最小字节补丁并回读验证 / 要去掉授权·试用门 | 导出 + 补丁循环 | `ghidra-re-loop` §4（analyzeHeadless → all_decomp.c / by_callers.txt / patch_sites.txt）+ §6 双核查 + §7 改副本 |

## 解题顺序原则

1. **先查经验库**：系统提示已注入历史经验（近15条），同类场景优先复用
2. **先白盒后黑盒**：能静态读出来的逻辑不要急着跑程序
3. **先便宜后昂贵**：strings(1秒) → 反编译(1分钟) → **静态取数并锁定函数(1~2分钟)** → 定向动态调试(5分钟) → 爆破(不确定)
   - ⚠️ **动态调试是取证不是探索**：直接 start 然后随机单步，会在系统 DLL/消息循环里漫游几十轮零信息。
     入场前必须有函数清单 + 候选职责 + "断点处读什么"的假设（见 ctf-reverse-binary §6.1）
4. **每一步产出一个证据**（函数地址/输出快照），写进当前 case 的记录
5. **每完成一个阶段，给用户 3-5 个编号的下一步选项**（下一步菜单模式），不要闷头跑偏
6. **数据不充分不臆测**（2026-09 验收教训）：逆向工具（IDA/JEB MCP）采集为空时，
   先排查工具链本身（MCP 端口是否就绪、返回信封是否解包、入口函数名是否猜对），
   修好采集再分析——**禁止**让 AI 在无数据/残缺数据下"脑补" flag
7. **代码与数据同等重要**：VM/查表题光有反编译代码不够，被引用的常量数据表
   （`.data` 的 `src_`/密文表）必须一并采集进上下文，否则不可解
8. **交付前先过 oracle 同一性门禁（两问）**：① 谁在运行期写这份"比对目标"？（枚举写者，不是读者）
   ② 我的验证证明的是"明文 == 运行期比对目标"，还是只有 `dec(enc(x))==x`？
   答不上第二问只许写"候选"（详见 `wiki/reverse/method_oracle_identity.md`）

## 解题学习闭环（建议每题走一遍，不是硬性流程）

本工具的知识库是活的：`experience.md`（经验速查，自动注入系统提示）+ skills（方法论）。
**每一道题都要走完"查→用→学"三步，漏了不算错（但知识库就白建了）**：

1. **查（解题前）**：先读系统提示的「历史经验速查」，命中同类题型特征时
   直接复用已验证的套路与避坑点，不重新摸索；需要完整方法论时 `read_skill`
   加载对应专项（binary/android/jsreverse…）
2. **用（解题中）**：严格按知识库流程执行。经验库已记录的坑
   （VM 题常量表必采、mingw `_main`、CRT 噪声降权、信封解包等）
   **不得重踩**；踩到新坑时在过程记录中标注"新坑"
3. **学（解题后，成败都算）**：回答最后输出经验块，工具自动写入经验库：
   ```
   [EXPERIENCE]每条一行，格式"题型特征→关键套路/踩过的坑→下次怎么做"，最多5条[/EXPERIENCE]
   ```
   - 写"学到了什么"，不写"做了什么"（流水账不入库）
   - 失败题的经验往往比成功题更值钱：记录哪条路走不通、为什么、下次直接换哪条
   - 确无新收获写"无新增经验"，禁止为凑数硬编

## 卡题 Pivot 清单（按症状）

| 症状 | 换路方向 |
|---|---|
| **动态阶段"整段落空"、Hook 0 命中** | 先查环境，别改脚本：`frida-ps -H 127.0.0.1:27042`。报 `queryIntentActivities` NPE 或 `major versions match` = **client 与 server 版本不一致**，两端对齐同一版本（并覆盖工具用的 `/data/local/tmp/frida-server` 主路径）；spawn 失败改 attach。详见 `wiki/frida/environment-troubleshooting.md` |
| **工具说 IDA/JEB "已启动"却看不到窗口** | 环境问题，非题目：GUI 程序需 `cmd /c start` 方式启动（本工具已修）。详见 wiki 环境排障页 |
| **装 APK 反复失败**（`Broken pipe`/`Can't find service: package`） | 双 adb 互杀 或 package 服务未就绪：统一用 nox_adb；装前等 `service check package`=found。详见 wiki 环境排障页 |
| 反编译看不懂/控制流爆炸 | 确认是否 OLLVM（平坦化→deflat）；或放弃静态直接动态，Hook 输入输出对 |
| **反编译是一个大 `switch(pc[ip])` 循环 / 几万项平坦数组 / 一条 `~(a&b)` 反复执行 / 大量短段 + `jmp rax`** | 这是 VM 题，别手撕：先 `ctf-vm` 判型（`vm_disasm` 切基本块 / `emu_trace`+`ida_apply_trace` 连段），bytecode 常量表与解释器反编译必须一起采集 |
| 输入对但说 wrong | 有隐含变换：Hook 比较函数看"期望值"到底是什么 |
| 找不到比较点 | 搜"成功/失败字符串"的交叉引用；或动态对输入下内存写断点 |
| 算法认出但解不出 | 字节序/编码搞错 → 列假设组合交给工具 `[HYPOTHESES]` 枚举 |
| 有壳静态看不了 | upx -d / dump；VMP 类直接动态，Hook 加密 API 拿数据 |
| .so 太复杂 | 只还原 JNI 入口函数调用的关键子函数，其余当黑盒 |
| 多个 flag 候选 | **不按"解得漂亮"排序，按 Oracle 同一性排序**（`wiki/reverse/method_oracle_identity.md`）：原程序 accept/回显 > 运行期读到的比对目标 > 平台 accepted > 自写脚本复现（弱证据，可能正是诱饵）> 字符串里裸躺的 > 假 flag。先答两问——① 谁在运行期写这份比对目标？② 我的验证证明的是"明文 == 运行期比对目标"还是只有 `dec(enc(x))==x`？ |
| **解得太顺**：静态读密文→标准算法→一次解出可打印；或 48/48 全等、`key==iv` | 先当诱饵查：**枚举比对目标的写者**（`.init_array`/TLS 回调/`DllMain`/`JNI_OnLoad`→构造器→`SetStaticObjectField`/GOT 槽/函数指针/cctor/JS 顶层/VM 自解密）；文件里有自定义 S 盒、hook 引擎（Dobby/Detours）、0-xref 孤立函数却没用上 = 真校验路径还没走到 → `wiki/reverse/method_oracle_identity.md` |
| MCP 采集为空/连接失败 | IDA 冷启动慢于重试窗口是常事：等 MCP 就绪（端口监听）后重触发即可；接口返回 `[{data:...}]` 数组信封须先解包 |
| **JEB 反复拉不起来**（`未配置 tools.jeb` / `scripts 目录未找到 MCP.py` / `未找到 JDK 17+`） | 这台机器就是没装 JEB，**换 jadx**：`bash({command:"\"<jadx>\" -d out_jadx --no-res --show-bad-code x.apk"})` → `read_file`/`grep` 读 .java；反编译不全改 `apktool d` 读 smali。见 `ctf-reverse-android` §0.2~§0.3；别再重试 `jeb_*` |
| 反编译 Not found | 函数名不对，不是题目难：mingw 入口 `_main`、C++ mangled 名（`__Z9vm_operadPii`）按候选序列/子串重试 |
| 函数列表全是 CRT 噪声 | `__decode_pointer`/`_add_key_dtor`/`__matherr` 等是运行时噪声（名字恰好含 decode/key），降权后真函数才浮出 |
| 逻辑读懂但要手算上千字节 | 别手推 → ctf-reverse-tooling：逐位独立用暴力，有跨位依赖用 Z3 |
| 输入经过大量分支/跳转，静态跟不动 | ctf-reverse-tooling 的 angr：给 find/avoid 地址直接符号执行 |
| 自写 VM，人肉复刻解释器太慢 | 先 `ctf-vm` 判型：大数组/分段 dispatch 先 `vm_disasm` 或 `emu_trace`；真要只模拟执行不翻译逻辑才用 ctf-reverse-tooling 的 Unicorn |
| exe 解出来像 Python / 二进制有 go/rust 味 | 判型 → ctf-reverse-langs（PyInstaller/PyArmor、gopclntab、mangled 符号、luac 版本）|
| 输入是方向串/走到终点 | 迷宫题 → ctf-reverse-tooling §迷宫（提取地图+BFS，别手走）|
| 拿到固件/无扩展名大文件 | ctf-iot-firmware：先 file/strings 侦察，binwalk 提取后**常需二次解包**（.squashfs→unsquashfs）|
| 固件里某个二进制是 ARM/MIPS，想跑起来 | ctf-iot-firmware §QEMU：user-mode `qemu-arm/mipsel -L .` 最实用；别一上来全系统仿真 |
| 在固件里搜 password/key 类词搜不到 | 那是**符号名**不是字符串 → IDA 换 `Names` 视图（Shift+F4），别死磕 Strings |
| 流量包 `traffic_extract` 报 `success:true` 但 `flows: []` | 不是"包里没数据"：pcapng 只给包数、USB/UDP/非 Ethernet 链路一律不出流 → 看魔数 + linktype，按 `ctf-pcap` §1 骨架自己剥头 |

## 输出契约（本工具约定）

- Flag：`[FLAG]flag{...}[/FLAG]`
- 验证数据：`[VERIFY]{"algo":"...","key":"...","ciphertext":"...","encoding":"hex|base64","expected":"..."}[/VERIFY]`（custom 算法附 `code`）
- 候选组合：`[HYPOTHESES][{...},{...}][/HYPOTHESES]`
- 证据：分析中发现的函数名/地址/关键字符串 → 报告给用户，由工具存入 case 证据目录

### 思考型模型（GLM 等）输出纪律

- 推理放 thinking 里进行，**正文直接给结论**：先 `[FLAG]...[/FLAG]`，再简短依据（函数名/地址/关键步骤）
- 不要在正文里长篇逐项验算——会耗尽 max_tokens 导致"token 用完自己停止"，结论反而丢失
- 若输出被截断，工具会自动续写（最多 2 轮），续写时直接给最终结论即可

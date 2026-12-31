---
name: ctf-tool-fallback
description: 主工具链不给力时的兜底工具与陷阱处置：Ghidra 无头 MCP（major.minor 硬门槛、8089 端口冲突、`--no-lazy`、**默认关掉的两个分析器导致 32 位 PE 反编译丢参数/丢 flag 串**、33KB 函数反编译超时、`program=` 只能放 query）、radare2 批处理（wx 补丁必须 `-w` 且要回读验证、`cmdj` 而非 `cmdJ`、r2ghidra ABI 锁定、ESIL 单函数模拟的 aeim/io.cache 坑）、RetDec 多架构、Rizin/Cutter、BinDiff/Diaphora 双版本 diff、Triton 单路径符号工程、Qiling 带 OS 语义仿真。遇到"IDA 没 license / MCP 采集为空 / 本机没装 JEB（APK 只有 jadx·apktool）/ 架构不支持 / 要对比 patch 前后两个版本 / 反汇编器报超时"时使用。
license: MIT
metadata:
  user-invocable: "true"
---

# 工具链兜底（Ghidra / radare2 / RetDec / diff / Triton）

> 骨架改写自 ctf-reverse skill pack（MIT，© Lukasz Jagiello）。已按本地规范重写：只留通用方法与工具约束，剔除赛题名与硬编码常量。

## 0. 症状 → 兜底哪一把（按成本从低到高）

| 症状 | 兜底 | 节 |
|---|---|---|
| IDA/JEB MCP 采集为空、没有 license、想纯无头跑 | Ghidra headless + 桥 | §1 |
| **APK / Java 层没有 JEB**（`jeb_*` 报「未配置 tools.jeb」/ 自动拉起失败）| **不用 Ghidra**：`jadx -d out --no-res --show-bad-code x.apk` 读 .java → 反编译不全改 `apktool d` 看 smali → 最后 androguard / `.class` 常量池 | `ctf-reverse-android` §0.2~§0.4 |
| 只想看一段窗口 / 要脚本化批处理 / `objdump` 不认这个架构 | radare2 | §2 |
| 想要"接近可编译的 C"、多架构（ARM/MIPS/PPC） | RetDec | §3 |
| 给了两份二进制（原版 vs 改版 / patch 前后） | BinDiff / Diaphora / `radiff2` | §4 |
| 需要单路径符号跟踪/去混淆（不是全路径探索） | Triton | §5 |
| 反调 + 跨架构一起要 | Qiling（同时见 `ctf-antidebug` 绕过优先级第 1 条） | §6 |

**总纪律**：工具报"超时 / 空结果"时，先问"是不是我参数没配对"，再问"是不是它真的没有"。

## 1. Ghidra MCP（无头，坑密度最高）

### 1.1 门槛与启动

- **版本硬门槛**：桥里 `versioning.py` 精确比 `major.minor`，pom 里 pin 了 `12.1.2` → 必须装 Ghidra **12.1.x**，11.x 不是"差不多"。核对：`cat $GHIDRA_HOME/Ghidra/application.properties`。
- 安装：Releases 拿 `GhidraMCP-<ver>.zip`（含 headless 类）+ `ghidra_mcp_bridge-<ver>-py3-none-any.whl`；`uv tool install` 装 wheel，`unzip` 拿 `GhidraMCP/lib/GhidraMCP-<ver>.jar`。**不用 Maven / Docker**（仓库只写了 Docker 入口，classpath 自己拼得出来）。
- **端口 8089，两个前端默认同端口**（headless 与 GUI 插件）。GUI 插件发现端口被占会自己漂到 8090… → 你这边还留着 headless 没关，GUI 静默换端口，桥仍指着 8089 → 你以为在看 A，其实在分析 B。**一次只跑一个**。
- 起 headless（把 SDK 的 jar 拼进 classpath）：

```
for d in Framework Features Processors; do
  for j in "$GHIDRA_HOME"/Ghidra/$d/*/lib/*.jar; do CP="$CP:$j"; done
done
java -Xmx4G -Dghidra.home="$GHIDRA_HOME" -cp "$CP" com.xebyte.headless.GhidraMCPHeadlessServer \
     --port 8089 --bind 127.0.0.1 --file /path/target.bin &
curl -s http://127.0.0.1:8089/check_connection
```

- 桥端参数 **`--no-lazy`**：实测 lazy 只暴露 96 个工具（默认 `listing,function,program` 组），`--no-lazy` 才 222 个；缺的 126 个要客户端做一次 `tools/list_changed`，客户端没刷 → 症状是"这个工具不存在"而不是报错。
- 环境变量 `GHIDRA_MCP_URL` 指到 `http://127.0.0.1:8089/`；桥的 MCP 配置里 `"args": ["--transport","stdio","--no-lazy"]`。

### 1.2 三个真的会导致误判的坑

**(1) 分析不是自动的**：刚 `--file` 载入的 program 报 `Function Count: 0`。不 `POST /run_analysis`（小二进制 3~12 秒）就反编译 = 得到空/无意义结果。

**(2) 默认关掉的两个分析器会把 flag 藏起来（"以为这题没逻辑"的头号原因）**：
- 32 位 PE 默认反编译成一串**无参调用**（`___main(); puts(); printf(); scanf();`），所有字符串常量——**包括 flag**——全部消失。
- `GET /list_analyzers` 确认这两项是关的：`Stack.Create Param Variables`、`WindowsPE x86 Propagate External Parameters`。
- 打开再重跑分析：

```
for a in "WindowsPE x86 Propagate External Parameters" "Stack.Create Param Variables"; do
  curl -s -X POST --data-urlencode "name=$a" --data-urlencode "enabled=true" \
       http://127.0.0.1:8089/configure_analyzer
done
curl -s -X POST http://127.0.0.1:8089/run_analysis
```

- **判据**：无参反编译**不是**"程序很空/没有字符串"的证据，是分析器没配好。

**(3) `program=` 只能放 query，放 JSON body 会被静默忽略**：
- `/load_program` 反而**要** JSON body（README 里 form 编码的例子是错的，`-d "file=..."` 会报 `file path required`）。
- 加载第二个程序**不会**改默认目标：`/load_program` 返回 `success`，但 `/get_metadata` 还是第一个程序。所有端点都有可选 `program=<name>`。
- 把 `program=` 放 body 里：`/run_analysis` 会返回 `success:true` 但 `"program"` 字段仍是旧程序 → **每次响应都核对 `program` 字段**。
- 传个不存在的名字能把已加载列表逼出来：`{"error":"Program not found: __nope__ Available programs: a, b"}`。

### 1.3 其它坑（全部实测）

- `list_functions` **没有 limit/offset**（签名就是 `list_functions(program)`，传了无效）—— 但它**不截断**，真函数全给；要分页用 `list_functions_enhanced(offset,limit,program)` 或 `search_functions(name_pattern,offset,limit,program)`。
- `/get_metadata` 的 `Function Count` > `list_functions` 条数：**差的是 EXTERNAL imports**，不是被藏的隐藏函数（`list_imports` 里形如 `EXTERNAL:0000000N`）。
- `search_functions` 是**子串匹配**且诱饵排前面：`name_pattern="main"` 先返回 `__libc_start_main` → 拿它去反编译得到 `void __libc_start_main(void){ halt_baddata(); }`，看起来像反编译器坏了。**知道名字就锚精确名**。
- MinGW/PE 符号带 `_` 前缀：`\bmain\b` 匹配不到 `_main` → 先宽搜再精确挑。
- **反编译有尺寸墙**：Ghidra 一次反编译整个函数，成本超线性。先 `get_function_by_address` 看 `Body: 起始-结束`（例：`0x81CB` 字节 ≈ 8300 条 AArch64 指令）→ 超了就三选一：
  1. 只反编译字符串 xref 附近几百字节（`get_xrefs_to` 拿地址 → disasm 一个窗口）；
  2. `decompile_function(address, program, timeout=1200)` 丢后台跑（实测能回来，~1MB C，10~20 分钟，别阻塞会话；出来一片 `undefined1 auVar[16]`，可读性常不如汇编）；
  3. 换 `r2 -q -c "s <addr>; pd 50" bin` 立刻看窗口。
- MCP schema 与 HTTP 端点参数不一致时**以 MCP 为准**（例：`disassemble_bytes` 的 `start_address` 走裸 HTTP 被拒，走 MCP 正常）。
- 都不行 → `analyzeHeadless` + 后脚本（小 PE 导入+全分析约 13 秒）。

### 1.4 判定顺序（起来之后按这个顺序过，不过就不要拿结论）

1. `check_connection` → 不通先查服务/端口，别一路往参数上找；
2. `GET /list_analyzers` 看那两个分析器；
3. `run_analysis` 后 `get_metadata` 看 Function Count 是否非零；
4. 反编译前 `get_function_by_address` 看尺寸。

## 2. radare2（批处理 / 脚本化）

- **分析不是自动的**：没 `aaa`/`-A` 时 `afl` 什么都不打出来且**退出码仍是 0**。判据：`r2 -q -A -c 'afl~?' FILE 2>/dev/null` 有数字才算分析过。
- **所有 flag 必须在文件名前**：`r2 -w -q -c 'wx 9090 @ 0x1169' FILE` ✅；`r2 -q -c '...' FILE -w` 会 `ERROR: Cannot open '-w'`，什么都不改。
- **漏 `-w` 静默不写**：stderr 只有一句 `Cannot write. Use omp/io.cache or reopen in rw`，退出码仍 0 → 必须回读。
- **r2 的退出码不可信**（命令失败、写失败都可能是 0；只有"输入文件打不开"是 1）→ 判定只看回读结果。
- **补丁后必须回读**：`r2 -q -c 'p8 3 @ 0x1169' FILE` / `xxd -s 0x1169 -l 3` / `radiff2 -q a b`。`rabin2 -S` 只打段表，**不能**证明字节被改。
- **符号版地址要先分析过**：`@ dbg.check+0x50` 不带 `-A` 报 `ERROR: Invalid tmpseek address`；纯算术 `@ 0x1119+0x50` 不需要 `-A`。
- **paddr ≠ vaddr**：PIE ELF 的 `.text` 常相等，但 `.init_array`/`.data` 不等 → 一律用 vaddr 命令，别拿"上次相等"当规律。
- **r2pipe**：
  - `cmd()` **不 strip**（返回带 `\n`）；用 `cmdj()` **不要** `cmdJ()`（后者把连字符键改写：`is-pure` → `_3`）；
  - `cmdj('notacommand')` 返回 `{}`、非 JSON 输出返回 `None`，**都不抛异常** → 用 `isinstance`/`None` 判空，别用 `try/except` 包；
  - 一个句柄 = 一个 radare2 进程；open+aaa+quit 约 22ms → **在一个会话里批量干完**，别逐字节重开；
  - 调试会话 `r2pipe.open('BIN', flags=['-d'])`，只允许 `db` / `dc` / `dr rip` / `ds n`；**`dcs` 反例**：在 `-d` 会话里实测会进入无界 SIGSEGV 循环（60 秒 1.88M 行 / 80MB 输出）。
- **r2ghidra 与 r2 版本/ABI 锁**：ABI 不匹配报 `WARN: ABI mismatch: Expect 142 vs 152 from '.../core_ghidra.so'`，之后只会劝你 `r2pm -ci r2ghidra`（源码编译，分钟级）。要配版本的 asset（`.deb` 可用 `ar x` + `tar xJf` 解包，不需要 root，装到 `~/.local/share/radare2/plugins/`）。加载后 `pdg @ sym.check` 出伪 C；`pdgj` 是 JSON（文本在 `code` 键）。
- **ESIL 单函数模拟**（小解密/校验循环最快，不用调试器也不用 Unicorn）：

```
s sym.decrypt
aei          # 初始化 ESIL VM
aeim         # 初始化栈；不要传参！
aeip         # PC = 当前 seek
aer rdi=<栈内 scratch 地址>; aer rsi=<.rodata 地址>; aer rdx=<n>
aesu <ret 的地址>
ps @ <dst>
```

  - `aeim` **不要传参**：传了会静默把栈映射挪到低地址、遮住 LOAD 段，所有写入被丢，`rip` 照样走到 `ret`（表现：输出全 0 且无报错）。
  - 写真实 `.bss`/`.data` 前必须 `e io.cache=true`（事后设置无效）。
  - `aesu <addr>` 停在 `addr` **但不执行**该指令 → 停在 `ret`，不要越过去。
- `axt` = "谁引用/调用我"（**不是 callee**）；callee 用 `axff @ fn`；`axtj` 里的数值是**十进制**。
- 安静化：`2>/dev/null` 或 subprocess `capture_output=True`；`e scr.color=0` 钉死（`scr.color=1` 会在输出里插 ANSI 转义）；长分析 `e anal.timeout=5`。

## 3. RetDec / Rizin

- **RetDec**：**不是 PyPI 包**（别装同名包）—— 从 Releases 下压缩包解压（Linux `.tar.xz` / Windows `.7z`），`retdec-decompiler binary` 产出 `binary.c` + `binary.dsm`；`--select-ranges 0x..-0x..` 只反编译窗口。多架构（x86/ARM/MIPS/PowerPC/PIC32），产出接近可编译的 C；上游已停更（v5.0 / 2022-12）。
- **Rizin / Cutter**：radare2 的维护分支（Cutter 是 Qt GUI，自带 r2ghidra 反编译）。命令兼容 r2：`rizin -d ./binary` → `aaa` / `afl` / `pdf @ main`；`cutter binary` 开图形界面。

## 4. 双版本 diff（材料给了"原版 + 改版"两份时）

- **先问：是不是给了两份**？是的话先 diff —— 它直接指出"改了哪里"，比从零读快一个量级。
- **BinDiff**：IDA / Ghidra 导出 BinExport（IDA: File → BinExport；Ghidra: BinExport 插件）→ `bindiff a.BinExport b.BinExport`；看匹配函数对相似度（0~1）、未匹配 = 新增/删除的函数。
- **Diaphora**：免费的 IDA 插件（Ghidra 版 `diaphora_ghidra.py`）：先导出一份，再打开另一份做 diff。
- 命令行兜底：`radiff2 -q a b`（字节差异）；两边有符号时更好用。
- **判据**：diff 出来的"小改动"通常就是题目故意留的入口（多一个校验 / 少一个分支 / 常量被改）→ 从改动处往调用点回溯，别把整份重读一遍。

## 5. Triton（单路径符号执行 + AST 化简）

- **适用**：已经知道只有一条有效路径，要在该路径上把"输入 → 比较点"的关系带符号地拿下来。它不是 angr 的替代（angr 用于探索多路径）。
- 骨架：`ctx = TritonContext(ARCH.X86_64)` → `setConcreteMemoryAreaValue(base, image)` → `symbolizeMemory(MemoryAccess(input+i, CPUSIZE.BYTE), f"in_{i}")` → 逐条 `Instruction(pc, ctx.getConcreteMemoryAreaValue(pc,16))` + `ctx.processing(inst)` → 到比较点 `ctx.getPathConstraintsAst()` / `ctx.getModel(ast)`。
- 成本对照：Triton 是"具体执行 + 符号跟踪"（快、路径不炸）；angr 是全符号探索（慢、易炸）。**单路径去混淆 / 污点追踪 → Triton；多路径 → angr**。
- 坑：Triton 不替你跑库函数/系统调用（要自己 `setConcrete*` 补语义）；每条指令字节要喂对；拿到 AST 后必须化简（`simplify` + z3），否则模型里全是噪声。
- Manticore：EVM / 简单 Linux 场合适用；复杂题 angr 更成熟，别为此换工具。

## 6. Qiling（带 OS 语义的仿真）

- 与 Unicorn 的分界：Unicorn 只跑"一段代码"，Qiling 要"带 OS 语义跑一个程序"（syscall / 文件 / 注册表 / rootfs）。
- 用途：异架构（ARM/MIPS/RISC-V）不用真机；**天然没有调试器痕迹**（反调试最省的一招）；`@ql.hook_address` 改寄存器，`@ql.hook_syscall(name="ptrace")` 直接短路返回 0。
- 成本：要 rootfs；缺库函数时补 stub 会反复拉锯 → 只仿真"必须跑"的那段，别把它当全量模拟器。

## 7. 高频坑（跨工具）

- "工具说没有/为空" ≠ 题里没有：先走一遍 §1.4 的判定顺序。
- 跨工具搬地址：r2 的 paddr/vaddr 别混；Ghidra 与 IDA 的 image base 可能差一个基址 → 用**节内偏移**或**字节签名**对齐，别硬搬绝对地址。
- 兜底的每个结论都要**第二种手段复核**（r2 补丁回读 / Ghidra 改分析器前后对比同一函数 / diff 结论回反汇编）。
- 别为了"环境更顺手"装第五个工具：到 §1.4 / §2 这条线够用就停。

## 8. VERIFY / 负对照

- **VERIFY**：兜底工具产出的地址/补丁/结论，用第二条路径确认（回读字节 / 第二把反汇编器 / 命中与否的断言）。
- **负对照（必做）**：确认你的"检查"真的能失败：
  - r2：故意不传 `-w` 打补丁 → 回读应显示**没改**（证明回读有效）；
  - Ghidra：故意把 `program=` 放 body → 响应里的 `program` 仍是旧程序（证明这个校验点有效）；
  - diff：同一份二进制自比 → 应 100% 匹配（证明不是"全不匹配"在糊弄）。
- **输出契约**：`[VERIFY]` 里写清"用哪两条路径对过 + 对拍结论"。

## 9. 输出契约

- 兜底得出的事实（地址 / 字节 / 匹配函数）写进过程记录与证据；
- 结论性算法还原 → `[VERIFY]`（`algo:"custom"` + 完整 Python）；
- 装不上 / 读不动 → 明确写"卡在哪一步、缺什么、下一步需要什么材料"，**不要**在没有数据时给结论。


---
name: ghidra-re-loop
description: 二进制与托管代码的"导出 → 挑函数 → 反编译 → 双核查 → 最小补丁"固定循环：Ghidra analyzeHeadless 批量导出（all_decomp.c / by_callers.txt / patch_sites.txt 与 VA↔文件偏移对照）、capstone 确认原字节 + keystone/radare2 打字节补丁、dnSpy.Console / ilspycmd 反编译 .NET 与 IL 级修补、Unity Mono 与 IL2CPP 分流；带证据台账、限次重试、改副本 + 回读验证。遇到 .NET/Unity 程序集、要去掉授权/试用/功能门、要字节级或 IL 级最小改动、或要用无头 Ghidra 一次导出全量反编译产物时使用。
license: MIT
metadata:
  user-invocable: "true"
---

# RE Loop：无头 Ghidra（native）+ dnSpy（托管）的定长循环

> 骨架改编自 Dryxio/auto-re-agent 的有界 `investigate → reverse → check → fix` 循环（双核查 / 候选台账 / 按调用关系挑函数 / 保守验收）。已按本工具重写：去掉对宿主专属能力的假设，全部步骤改成 `run_python` / `bash` / `write_file` / `read_file` 能直接跑的自包含做法；原包依赖的 5 个脚本一律给了内联替代。

**为什么是这个形状**：逆向是"先生成再验证"的活 —— 读反编译的模型会说圆，单次自评看不见自己的错。对策是**有界的"重建 → 核查 → 修"循环 + 两个独立核查**：一次逐行复核（重新读原始反编译，不凭记忆）+ 一次机械核查（脚本数调用/分支/常量，结构对不上就拒）。这条是承重结构，别省。

## 0. 判定表（先定轨，再动手）

| 目标 | 判据（便宜的先看） | 走哪 |
|---|---|---|
| native PE / ELF / Mach-O（C/C++/Rust/Go） | 无 CLR 引用；无 `Managed\` 目录 | §4 Ghidra headless |
| .NET / Mono 程序集 | 文件里出现 `mscoree.dll` / CLR 头 | §5 dnSpy / ilspycmd |
| Unity **Mono** 发行 | `<Game>_Data\Managed\Assembly-CSharp.dll` 存在 | §5（可改，最舒服的一路） |
| Unity **IL2CPP** 发行 | `GameAssembly.dll` + `<Game>_Data\il2cpp_data\` | §4 native 轨 + Il2CppDumper 恢复符号 |

读字节判型（不依赖任何工具）：

```powershell
[bool]([Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($target)) -match 'mscoree\.dll')
```

- 命中 `mscoree` → 托管，走 §5。反向确认：`dnSpy.Console.exe <target>` 能开才是托管；纯 native 会报错。
- Android 侧的 IL2CPP/APK 已由 `ctf-reverse-android` 覆盖；本技能补的是 **Windows/独立发行** 那半（`GameAssembly.dll` → Ghidra）。

## 1. 开工前问三句（最多三句）

1. **哪个文件 / 哪个安装目录**？（绝对路径；32 还是 64 位）
2. **目标是什么**：解锁某功能 / 追清一段逻辑 / 出最小补丁 / 搞清一种格式。
3. **有没有第二份**（旧版 / demo / 试用版 / 别人已改的）能按字节 diff？通常直接指到门。

题目、附件、目标已在上下文里时**不要重问**；只在缺项时补一句。归属/授权按工具既有约定（本地题目、自有样本、授权目标）。

## 2. 工具发现（只查固定目录，禁止全盘递归）

```powershell
$gh = (Get-Command analyzeHeadless.bat -EA SilentlyContinue).Source
if (-not $gh) {
  $gh = (Get-ChildItem 'C:\ghidra*','C:\Program Files\ghidra*','C:\Tools\*ghidra*',
         'D:\ghidra*','D:\Tools\*ghidra*',"$env:USERPROFILE\*\ghidra*" `
         -Depth 3 -Filter analyzeHeadless.bat -EA SilentlyContinue | Select -First 1).FullName
}
```

- **JDK 17+**（Ghidra 11/12 都要）：`$env:JAVA_HOME` 指 JDK 根，或改 `<ghidra>\support\launch.properties` 里的 `JAVA_HOME_OVERRIDE=<jdk-root>`。Ghidra 起不来先查这一条。
- **dnSpy 三件**（同样只在这些目录 `-Depth 3` 找）：`dnSpy.Console.exe`（无头反编译）、`dnSpy.exe`（GUI 改 IL 并保存）、`de4dot.exe`（去混淆）。
- **替代路线**：`ilspycmd -p <target> > decompiled.cs`（有 dotnet tool 时）；`pip install ghidrecomp`（同 Ghidra 引擎，按函数出 .c）；radare2 / RetDec 见 `ctf-tool-fallback`。
- **字节工具**：`run_python` 里 `import capstone, keystone`。没有 keystone 就退回 r2 `wa`/`wax`（`ctf-tool-fallback §2`：必须 `-w` 且回读验证）或直接手算字节。

## 3. 主循环（4 轮封顶）

| 环节 | 在本工具里怎么落 |
|---|---|
| **investigate** 取证 | `read_file`/`grep`/`glob` 读导出产物；缺证用 `ida_*`、`x64dbg`（Windows PE 动态调试：`launch`/`bp.set_software`/`debug.run`/`regs.all`/`mem.read`）、`func_probe`、`analyze_structure` 补 |
| **reverse** 重建 | 自己读反编译 → 写 `cand.c`（重建）+ `golden.c`（黄金反编译切片），放当前 case 目录 |
| **check** 核查 | §6 两道：逐行复核清单 + `run_python` 机械比对 |
| **fix** 修 | 把复核的 `ISSUES`/`FIX_INSTRUCTIONS` + 机械比对的分歧喂回下一轮；4 轮封顶 |

### 3.1 侦察（最便宜先做）

- `strings`（ASCII + UTF-16LE 都看）、URL、格式串（`%03d` 这类）、错误文案、类名（MSVC RTTI `.?AVFoo@@`）、授权/试用/功能词：`license` `trial` `premium` `activation` `daysLeft` `unlock` `IsPremium` `IsTrial`。
- 有第二份就 **diff**：散落的 `00→01`（`.data`/`.rdata` 里的布尔）或 `mov [global],reg` → `mov [global],1` 通常就是门。
- ELF 先跑 `elf_anomaly`；拿到加密数据/打包载荷先 `blob_decrypt` 或 `extract_payload`，别急着手推。

### 3.2 挑下一个函数（每次只选一个，并说明选的是哪种策略）

- **依赖序**：被调者先于调用者（重建逻辑时默认）。
- **最易先**：小而封闭、一眼能读完的函数。
- **影响优先**：字符串 / xref 命中 + 调用者多的函数（找门最快）。
- 硬证据（字符串引用、xref、调用者数）**排在**"这函数看着像"之前。先查台账，已试地址跳过；同一函数连续 ≤3 次不变量尝试 → 换看它的调用者 / 被调者 / 全局量。
- 每个候选只给 **≤8 次只读取证查询**：函数上下文/反编译 → 调用者与被调者 → CFG/反汇编 → 结构体/枚举 → 被引用的全局量与字符串。决定点已有证据支撑、或预算耗尽即停。

### 3.3 取证写进 `re-evidence.json`（按地址记）

```json
{ "facts": { "0x401ad0": { "kind": "branch", "text": "jz 跳过弹窗", "status": "confirmed" } },
  "hypotheses": [ { "addr": "0x401a80", "text": "返回值来自 license 校验", "status": "unverified" } ] }
```

- 确认过的事实**合并**进 `facts`，别重复堆；假设一律标 `unverified`。
- 新证据与旧假设冲突时，**新证据赢**；把被推翻的假设删掉或标 `refuted`。

### 3.4 重建

对每个强候选：写 `golden.c`（该函数反编译原文，不改一个字符）与 `cand.c`（你的重建：干净伪 C + 一句"判据在哪 + 怎么翻"）。要求：

- 每个分支、每个调用、每个算术运算都要对上；**表达式求值顺序**要对（乘法/加减混排顺序会变）。
- 偏移要落到含义：`param_1 + 0x88` → 是哪个字段/成员。
- 超出反编译支撑范围的别猜（猜的要标 `unverified`）。

### 3.5 补丁 → §7；记台账 → §8。

## 4. Native 轨：Ghidra headless 批量导出

```powershell
& $gh <projDir> <projName> -import "<target>" `
  -scriptPath "<放 exportDecomp.py 的目录>" `
  -postScript exportDecomp.py "<outdir>" "<逗号分隔的文件偏移，可省>"
```

- 复查不重导：把 `-import "<target>"` 换成 `-process <name>`（持久化工程 = 秒级重跑）。
- 产物（都在 `<outdir>`）：
  - `all_decomp.c` —— 全函数反编译，**grep 这个文件**；
  - `functions.txt` —— 入口 VA → 名字 + `callers=` / `callees=`；
  - `by_callers.txt` —— 按调用者数排序（挑函数用）；
  - 传了文件偏移才有 `patch_sites.txt`（文件偏移 → VA → 所在函数）与 `patch_functions.c`。

### 4.1 没有 exportDecomp.py 时的最小可用版（`write_file` 出来即可用）

```python
# exportDecomp.py —— analyzeHeadless 的 -postScript（Jython 2.7，Ghidra 自带）
import os
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

args = getScriptArgs()
out = args[0] if args else os.path.join(os.getcwd(), "out")
if not os.path.isdir(out):
    os.makedirs(out)
prog = currentProgram
di = DecompInterface(); di.openProgram(prog)
mon = ConsoleTaskMonitor()
fm = prog.getFunctionManager()

rows = []
with open(os.path.join(out, "all_decomp.c"), "w") as f:
    for fn in fm.getFunctions(True):
        r = di.decompileFunction(fn, 60, mon)
        body = r.getDecompiledFunction().getC() if (r and r.decompileCompleted()) else "// decompile failed\n"
        f.write("// ==== %s @ %s ====\n%s\n\n" % (fn.getName(), fn.getEntryPoint(), body))
        rows.append((len(fn.getCallingFunctions(mon)), fn.getEntryPoint(), fn.getName(),
                     len(fn.getCalledFunctions(mon))))

with open(os.path.join(out, "functions.txt"), "w") as f:
    for inc, va, name, outn in rows:
        f.write("%s\t%s\tcallers=%d\tcallees=%d\n" % (va, name, inc, outn))
with open(os.path.join(out, "by_callers.txt"), "w") as f:
    for inc, va, name, outn in sorted(rows, reverse=True):
        f.write("%3d\t%s\t%s\n" % (inc, va, name))
```

要 `patch_sites.txt` 时加一段：把传入的**文件偏移**换成 VA（Ghidra 内存块映射，或先用 pefile 按 §7.4 反算），再用 `fm.getFunctionContaining(addr)` 找所在函数，写 `patch_functions.c`（只导出这些函数的反编译）。

### 4.2 没有 Ghidra 时

`pip install ghidrecomp`（同一套反编译引擎，按函数出 `.c`，无 GUI）→ 仍是 §4 的产物形态，只是要自己 `ls` 拼 `functions.txt`。最后兜底 `angr`（纯 Python，保真度低）或静态阅读 + 动调；工具链坑见 `ctf-tool-fallback`。

## 5. Managed 轨：.NET / Mono / Unity C#

Ghidra 对托管代码是**错的工具**：CLR 程序集里是 IL + 完整元数据，C# 反编译器能还原到接近源码。走 dnSpy / ilspycmd。

### 5.1 无头反编译

优先用内置工具 `dnspy_decompile`（dnSpy.Console，需在设置页「工具路径 → dnSpy (.NET)」配 `dnSpy.exe` 或 `dnSpy.Console.exe`）：

- 整包导出：`dnspy_decompile({path:"<...>\\Assembly-CSharp.dll", mode:"decompile"})`；`path` 传目录会自动 `-r` 递归；`out` 指定输出目录；`language:"vb"` 可换 VB
- 单类型到 stdout：`dnspy_decompile({path:"<target>.exe", mode:"type", type_name:"Namespace.Type"})`；`type_name` 可给全名（`Namespace.Type`）也可给**短类名**，两者都不区分大小写。**全名的命名空间必须和源码 `namespace` 一致**（例：dnSpy 自己的 `Program.cs` 声明的是 `namespace dnSpy_Console`，要写 `dnSpy_Console.Program`，写 `dnSpy.Console.Program` 会返回用法说明）；短名按类名匹配、有重名时只命中第一个，所以类型名不唯一时用全名。拿不准就改走整包导出，grep `namespace` 找全名
- 人工改 IL/方法：`dnspy_decompile({path:"<target>.exe", mode:"gui"})` 拉起 dnSpy 界面

手工兜底（无内置工具时）：

```
dnSpy.Console.exe "<...>\Assembly-CSharp.dll" -o out
dnSpy.Console.exe -t Namespace.Type "<target>.exe"
ilspycmd -p "<target>.exe" > decompiled.cs
```

grep 出口词：`IsPremium` `IsTrial` `License` `Unlock` `CheckActivation` `daysLeft` `Expire` `Trial` `Nag` + 界面上的提示文案。在 dnSpy GUI 里用 Analyze → Used By 往上跟调用者。

### 5.2 Unity Mono 的代码在哪

`<Game>_Data\Managed\Assembly-CSharp.dll`（还有 `Assembly-CSharp-firstpass.dll`、第三方 SDK 的 dll）；引擎/UI 胶水在 `UnityEngine.*.dll`，一般只看前者。

### 5.3 改并保存（两条路）

- **方法级（高层）**：`dnSpy.exe` 打开程序集 → 找方法 → *Edit Method (C#)* → 例如 `return false;` 改 `return true;`、或整段删掉校验 → 编译 → *File → Save Module*。dnSpy 只重编这一个方法写回 IL。
- **IL 级（外科）**：*Edit IL Instructions* → `brfalse`↔`brtrue`、方法体换成 `ldc.i4.1; ret`（恒 true）、把校验调用 `nop` 掉 → Save Module。C# 重编不过（泛型、混淆、编译器生成的名字）时走这条。
- **两条路都没有**（无 dnSpy.exe / 无 GUI）：如实降级 —— 只给"判据在哪 + 应该怎么改"的评估结论，或改用 `frida_hook` / `x64dbg`（Windows PE 动态调试，`action:"launch"` 起 + `bp.set_software`/`debug.run`）做运行时验证（只对能跑的），**不许**在没有工具时声称改过文件。

### 5.4 Mono 还是 IL2CPP（别走错）

- **Mono**（有 `Assembly-CSharp.dll`）→ 托管轨，可完整编辑。
- **IL2CPP**（`GameAssembly.dll` + `il2cpp_data\`）→ 已 AOT 编成 native，dnSpy 改不了 → 回 §4 native 轨。先 Il2CppDumper（`GameAssembly.dll` + `global-metadata.dat`）产 `dump.cs` / `script.json` 恢复 C# 名字与结构体，把符号喂给 Ghidra / IDA 再反编译。

### 5.5 混淆的 .NET（ConfuserEx / .NET Reactor / Dotfuscator）

- **判据**：成员名不可打印或 `a.b.c` 式；控制流平坦化；`<Module>` 的静态构造里跑解密；dnSpy 里方法体为空/直接抛异常。
- 有 `de4dot.exe`：`de4dot.exe "<obf>.dll" -o "<clean>.dll"` → 反编译 clean 那份。
- 清不干净就沿 xref/调用者数排序，边推边改名，改 **IL 级**（混淆器常挡 C# 重编，挡不住 IL 编辑）。重建的 C# 与 IL 的一致性同样要过 §6 两道核查。

## 6. 双核查（两道都过才敢往下走）

### 6.1 第一道：逐行复核（换个"读者"）

- **换上下文**：重新 `read_file` 读 `golden.c` 与 `cand.c`，不凭上一轮记忆自评；能另起一次独立对话复核更好。
- 逐条打勾：每个分支（`if`/`else`/`switch` 各臂）→ 每个调用（目标名 + 参数个数/顺序）→ 每个偏移（`param_1 + 0x88` 有没有落到含义）→ 表达式求值顺序。
- 固定四段输出，不许改写格式：

```
VERDICT: PASS|FAIL
SUMMARY: <一句话>
ISSUES:
- <逐条>
FIX_INSTRUCTIONS:
- <逐条>
```

### 6.2 第二道：机械核查（`run_python`，非 LLM 判断）

写 ~25 行脚本比对 `cand.c` 与 `golden.c`，只统计可机械数的量：

- 调用数：正则 `[A-Za-z_]\w*\s*\(`，去掉 `if|for|while|switch|return|sizeof|defined`；
- 分支数：`if|while|for|switch` 的出现次数 + 三目 `?`；
- 常量集合：`0x[0-9a-fA-F]+` 与十进制字面量；
- 偏移集合：`\+\s*0x[0-9a-fA-F]+` 与 `->` / `.` 后的字段名集合。

判据（照着用，别放宽）：

| 档 | 条件 | 处置 |
|---|---|---|
| **FAIL** | 调用数少 ≥3，或分支数少 ≥2，或偏移集合少 ≥2 | 拒绝这份重建，回 §3.2 重挑或重写 |
| **RED** | 上述任一强背离成立 | 硬停：不许拿它打补丁 |
| **YELLOW** | 只有 1 项不齐（或多出若干调用/分支需解释） | 动补丁前再人眼过一遍，把多出来/缺的写进说明 |
| **GREEN** | 四项都齐 | 可继续 |
| **UNKNOWN** | 脚本没跑起来 / 黄金参照缺失 / 文件为空 | 算**未通过**，不许当 PASS |

### 6.3 验收条件

`逐行复核 = PASS` **且** `机械核查 ≠ FAIL` **且** 三档 `≠ RED`。三件事分清：**接受重建 ≠ 允许打补丁 ≠ 证明补丁有效**。

## 7. 补丁纪律（native 字节）

1. **先确认，再动手**：用 capstone 反汇编 VA，确认原字节确实是 `jz/jnz/cmp/test`（或你以为什么就核什么）。
2. **最小改动**：`jz`↔`jnz`（`74`↔`75`）、`0F84`↔`0F85`、强置布尔、把一次校验调用 `nop` 掉。不重写，不加抽象。
3. **字节来源**：keystone 汇编出精确字节；没装 keystone 就 r2 `wa`/`wax`（`ctf-tool-fallback §2`，必须 `-w` 且回读验证）或手算。
4. **VA → 文件偏移别手算**：

```python
import pefile
pe = pefile.PE(target, fast_load=True)
off = pe.get_offset_from_rva(va - pe.OPTIONAL_HEADER.ImageBase)   # PE
```

5. **只改副本**：拷一份 `<name>_patched.<ext>`，原文件一个字节都不动。改完 diff 回读，确认只有预期字节变了。
6. **门槛验证**：对副本跑，命令里显式写副本路径，超时给界。命令通过只在"这个门槛被承认"时才算证明；没有有意义的门槛（跑不起来 / 门槛不可信）就报 **UNKNOWN**，不是 PASS。
7. **运行时确认**：启动并观察。线程重置标志、二次校验、定时复验都很常见 —— 静态看着对不保证有效；无效回 §3.2（多半是门在调用者或别处）。

## 8. 台账（可续跑，不自动提交）

当前 case 目录里维护两个 JSON（**不要写全局目录、不要写进 skills/**）：

- `re-evidence.json` —— 事实/假设（§3.3）；
- `re-progress.json` —— 每轮尝试一条（`write_file` 追加）：

```json
{ "attempts": [
  { "address": "0x401abc", "name": "CLicense::Validate", "component": "license",
    "rounds": 2, "verdict": "PASS", "objective": "PASS", "parity": "GREEN",
    "note": "jz @0x401ad0 门控弹窗，改 74→75" }
] }
```

- 每轮开始先读台账：已试地址跳过；同一地址 `rounds` 封顶 3，到顶写明原因换目标。
- 收尾给小结：试过哪些地址、哪条被接受、哪条还是 `UNKNOWN`。
- **未经用户同意**不提交、不覆盖、不修改原二进制。

## 9. 技巧速记

- **双版本 diff 找门**：`.data`/`.rdata` 里零散的 `00→01` 翻转 = 功能/授权布尔；`mov [global],reg` 变成 `mov [global],1` = 强置解锁。
- **capstone 确认 + keystone 组装**：先用 capstone 反汇编确认 VA 上的指令，再用 keystone 生成精确补丁字节（没装就 r2 / 手算，见 §7）。
- **经典门的翻转**：`jne`↔`je`、条件跳变 `jmp`/`nop`、`cmp` 立即数翻转；IL 侧是 `brfalse`↔`brtrue`、方法体换 `ldc.i4.1; ret`。
- **字符串去混淆**：单字节 XOR（暴力 256 个 key，按可打印字符/已知词打分）与位置/滚动 XOR。解出来的串常直接暴露门的错误文案或字段名。
- **MSVC 符号**：`.?AVFoo@@` = 类 `Foo`；`.?AV?$Singleton@VFoo@@@@` = `Singleton<Foo>`。Ghidra 的 RTTI 分析器能恢复 vftable/布局，方法名还得靠行为推。
- **别磨同一函数**：门常常在调用者或更晚的一次复检上 —— 加宽目标比在一个函数上死磕便宜。

## 高频坑

| 坑 | 症状 | 处置 |
|---|---|---|
| Ghidra 起不来 | 报找不到 JDK / JAVA_HOME | `$env:JAVA_HOME` 指 JDK 17+，或改 `support\launch.properties` 的 `JAVA_HOME_OVERRIDE` |
| 走错轨 | 拿 Ghidra 硬啃 `Assembly-CSharp.dll` / 拿 dnSpy 开 `GameAssembly.dll` | 先按 §0 判型；IL2CPP 回 native |
| 全盘递归找工具 | 卡几分钟、扫到网络盘 | §2 只查固定目录 + `-Depth 3` |
| 手算 VA→偏移 | 改坏无关字节 | pefile 的 `get_offset_from_rva` / `patch_sites.txt`；改完 diff 回读 |
| 自己看着对就当通过 | 嘴上的"应该没问题" | §6 两道都过；`UNKNOWN` 不算 PASS |
| 同一地址磨 4 轮 | 4 轮全在同一个函数 | 换调用者/被调者/全局量 |
| 判型误伤 | 纯 native 被当托管 | 反向确认：`dnSpy.Console` 能打开才是托管 |
| 混淆程序集 C# 编不过 | dnSpy *Edit Method* 报错 | 改 IL 级；先 de4dot |
| 没工具却报告改了 | "已改 IL" 但没有产物 | 无工具只给评估 + 复现脚本 |
| 台账写进全局目录 | 污染环境 | 台账/证据只写当前 case 目录 |
| 经典崩溃：下载工具进不了隔离环境 | 装不上 keystone / dnSpy | 用现有能力降级（r2 打补丁 / ilspycmd 反编译 / 只给结论），别卡在装工具上 |

## VERIFY 与负对照

- **VERIFY**：每个结论都要有**本次会话可指认的证据** —— 地址+字节（`0x401ad0: 0f 84 ...`）、产物文件的具体函数、或跑出来的输出。没验证的写"未验证"，不写"应该/大概率"。
- **负对照（判据不能放水）**：把**故意做错的候选**（删一条分支、改一个偏移、少一个调用）过一遍 §6.2 的机械核查，**必须**判 FAIL/RED。若错候选也能 GREEN，说明阈值或正则写错了 —— 先修判据再谈结论。
- 与本工具 `[VERIFY]` 契约衔接：能写成"算法 + 输入 → 输出"的结论优先给 `[VERIFY]{...}[/VERIFY]`（工具本地复现）；补丁类结论给"改前字节 / 改后字节 / 回读 diff"三件套。
- 周期性自检：长流程里每隔若干轮重跑一次 §6.2，并重新对照本技能核对一遍（有没有跳过台账、有没有把 `UNKNOWN` 说成 PASS）。

## 输出契约

- **结论先行**：改哪（地址或 `类::方法`）、为什么（判据）、验证到哪一步（PASS / YELLOW / UNKNOWN 说清）。
- **字节补丁**：`改前 <hex> @ <VA>（文件偏移 0x...）` / `改后 <hex>` / `回读：一致`。
- **IL 补丁**：`类::方法` + `原 IL → 新 IL` + 保存的副本路径。
- **评估类请求**（用户在描述问题、没让改）：只给结论 + 证据，**不动文件**。
- 只报告有证据的；账目式流水只留地址/名字/结论/note，别铺满过程。







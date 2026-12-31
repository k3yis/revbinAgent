---
name: ctf-reverse-langs
description: 语言特定逆向：Python 字节码（.pyc/PyInstaller/PyArmor）、Go（gopclntab/GoReSym）、Rust（符号/demangle/panic）、Lua（.luac/unluac/魔数版本）、**Swift（__swift5_* 段/swift demangle）**、**Kotlin（kotlin.Metadata/协程状态机/Kotlin-Native konan）**、D 语言（_D mangling/模板副本）、**Haskell（libHS*/hs_main/STG 闭包/Z-encoding/GHC 调用约定）**。拿到非 C/C++ 编译产物（.pyc/.exe 但像 Python、Go/Rust 二进制、.luac、Swift/Kotlin/Haskell 二进制）时使用；也覆盖非常规载体判型（Brainfuck/FRACTRAN/OPAL 等 esolang、Verilog 时序模型、Electron/Tauri/Godot/Roblox 容器、EBCDIC/字体编码层）。
license: MIT
metadata:
  user-invocable: "true"
---

# 语言特定逆向（Python / Go / Rust / Lua）

## 判型速查（先认语言，再选工具）

| 特征 | 语言 | 入口 |
|---|---|---|
| `.pyc/.pyo` 魔数；或 exe 里含 `python3x.dll`、`_MEIPASS`、`pyi-` | Python | 见 §1 |
| 大量 `gopclntab` / `runtime.main` / `Go build ID`；字符串含 `main.main` | Go | §2 |
| 字符串含 `core::panicking` / `rustc` / `std::io`；符号被 mangled（`_ZN...`） | Rust | §3 |
| `.luac` 文件头 `\x1bLua`；或内嵌 Lua 5.x VM | Lua | §4 |
| `.exe` 但 DIE 显示 PyInstaller/Nuitka/cx_Freeze | Python 打包 | §1 |
| Mach-O 有 `__swift5_*` 段；`swift_` 运行期符号；符号带 `s` 前缀的 mangled 名 | Swift | §5 |
| `kotlin.Metadata` 注解、`kotlin/jvm/internal/*`、`$Companion` | Kotlin（JVM） | §6 |
| 二进制里有 `konan` / `kotlin.native`，无反射元数据、像 C/C++（LLVM 后端） | Kotlin/Native | §6 |
| 符号 `_D` 前缀 + 长度前缀 mangling、`GC.malloc`/`_D3std` | D 语言 | §7 |
| `libHSbase-*` / `libHSrts-*`、入口 `hs_main`、Z-encoding 符号 | Haskell | §8 |
| 文件正文只有 `+-<>[].,` 之类符号串 / 一串分数 / `.impl`+`.sign` / `.v`/`.sv` / `.ulx`/`.gblorb` / `.asar`/Brotli 资产 / `.pck` / `.rbxlbin` / `.savf` | esolang 或非常规载体 | §9 |

## 1. Python 字节码

**版本识别（关键，版本不对反编译必错）**：`.pyc` 前 4 字节 = magic（前 2 字节）+ 后 4 字节 = 可选时间戳/哈希。用 `python -c "import importlib.util; print(importlib.util.MAGIC_NUMBER)"` 或对魔数表。

**常规 .pyc**：
1. `pycdc xx.pyc`（本工具已集成）→ 反编译成 Python 源；失败则 `pycdas xx.pyc` 看字节码
2. 反编译不全时，读字节码：`LOAD_CONST/LOAD_FAST/BINARY_ADD/CALL_FUNCTION` 栈机语义，对照 [dis 文档]
3. 直接 import 跑：版本匹配时 `python -c "import xx"` 可执行（注意别真跑恶意代码）

**PyInstaller 打包（.exe）**：
1. 解包：`pyinstxtractor.py target.exe`（或用本工具 zip-list 找 `PYZ-00.pyz`）
2. 得到 `.pyc`（通常缺 magic，需按目标 Python 版本补前 4+8 字节头）
3. 再走 pycdc 反编译；主逻辑在 `target.exe_extracted/` 下的同名 `.pyc`（**不是** `PYZ` 里的库）

**PyArmor 混淆**：
- 特征：`pyarmor_runtime`、`__pyarmor__` 调用、代码被拆成 `__pyarmor_bcc_` 块
- 思路：找 `pyarmor_runtime.pyd/so`，Hook `__pyarmor__` 函数拿**解密后的原始字节码**（运行时会解出真实 co_code）；或用内存 dump 出还原的 code object
- 别硬解混淆算法，动态 dump 更稳

**PyArmor 8/9 静态脱壳（不执行样本）**：
- 载体判型：armored 脚本 payload 通常以 `PY` + 6 位数字开头（Pyarmor 7 及更早的 `PYARMOR` 格式**不被支持**）
- 工具：`Lil-House/Pyarmor-Static-Unpack-1shot`（`shot.py`，需同级存在 `oneshot/pyarmor-1shot` 可执行文件），直接处理 armored 字节码 + 配套 `pyarmor_runtime`
- 流程：把 armored 脚本与对应 `pyarmor_runtime` 放同一目录 → `python shot.py <scripts_dir>` → 产出 `.1shot.` 前缀的反汇编 + 实验性反编译
- 参数：`-r /path/to/pyarmor_runtime.so` 显式指定 runtime；`-o <out_dir>` 换输出目录
- **以反汇编为准**：反编译结果与字节码不一致时信字节码
- 若是 PyInstaller 打包或压缩包，先解包再对解出的目录跑 1shot

**Python opcode 重映射（改了 opcode 表的标准解释器）**：
- 判型：任何反编译器都报 opcode 错误 / 指令对不上（`pycdc`、`uncompyle6`、`pycdas` 一致失败）
- 恢复：① 在 PyInstaller 包里找**被改过的 `opcode.pyc`**；② 与官方同版本 opcode 表逐项比对；③ 建映射 `{新 opcode: 原 opcode}`；④ 把目标 `.pyc` 的字节码 patch 回标准 opcode；⑤ 正常反编译
- 版本口径：`uncompyle6` 覆盖 Python 2.x–3.8；3.9+ 用 `pycdc`（本工具已集成）
- 捷径：题目自带改过的解释器（如 `./py`）时，直接把 `uncompyle2/uncompyle6` 装进**那个解释器**的环境里反编译——它认得自己的 opcode 表，不用手工恢复映射

**常见坑**：magic 不匹配导致 pycdc 输出乱码；`exec/compile` 动态执行的字符串要多跟一层；`marshal.loads` 的数据段单独 dump；opcode 重映射会同时骗过所有标准反编译器（症状是"全部失败"而不是"部分乱码"）。

## 2. Go 逆向

**符号识别（Go 的福音——默认不 strip 保留全部函数名）**：
1. **`goresym_recover({path})`（首选，已内置）**：调 GoReSym（约 1 秒）恢复函数名 / 类型 / Go 版本 / go.mod 依赖，并**默认经 IDA MCP 把函数名 + 函数边界回填当前 IDB**（先核对 IDB 打开的就是这个文件，不一致会提示先 `ida_open_file({path})`）；输出目录里有 `goresym.json`（完整 Types/Interfaces/Files/函数表）、`symbols.txt`（start end user|std 全名）、`ida_rename.py`（可重复执行的 IDAPython 脚本，人工可 File → Script file 运行）。
   - 可选参数：`filter:"main\\."`（按函数名过滤，也匹配标准库）、`with_stdlib:true`（连标准库一起列）、`limit`（默认 60）、`strings:true`（`-strings` 提取嵌入 Go 字符串）、`types:false`（超大二进制跳过 `-t` 类型枚举）、`apply:false`（只落盘不回填）。
   - **加壳/自解压的 Go 程序必须先脱壳**（`upx -d` / x64dbg `dump.module`+`dump.fix_iat` / 解包脚本），再对**解出的那个二进制**跑 `goresym_recover`——GoReSym 读不到 `gopclntab` 会直接报错（返回里会给出脱壳提示）；**别对着壳代码 / `sub_xxx` 硬猜校验函数**。
   - 若 IDA 里函数名还是 `sub_xxx`：说明符号没回填（IDB 不是这个文件 / 没重调）→ `ida_open_file({path})` 后重调 `goresym_recover({path})`。
   - 需要本机 GoReSym.exe：设置页「工具路径 → GoReSym (Go)」可填 exe 或所在目录；留空自动探测 `GORESYM_PATH` / `GORESYM_HOME` 与 `%ProgramFiles%\GoReSym`。
2. **IDA + golang_loader_assist / GoReSym 插件**：自动识别 `gopclntab`，恢复 `main.xxx` 函数名
3. 恢复后**直接搜 `main.main`、`main.check`、`main.encrypt`**，Go 函数名是明文，可读性远超 C

**关键结构**：
- `gopclntab`：函数地址→名字映射表（strip 后仍常在）；Go 1.18+ 偏移有变，工具版本要够新
- 字符串：Go 字符串是 `{ptr, len}` 结构，不是 C 的 null 结尾；IDA 里搜字符串后注意取 len 字节
- 切片 slice = `{ptr, len, cap}`；map 是 hash 表

**本工具配合**：Go 二进制先 `goresym_recover` 恢复符号（加壳先脱壳）再进 IDA；`main.check` 找到后按 ctf-reverse-binary 的静态套路还原算法。

**常见坑**：Go 1.20+ 的 `gopclntab` 布局变化导致老插件的函数名恢复失败→换新版 GoReSym；Go 的接口调用是间接寻址（interface 的 itab），交叉引用定位不到，要靠运行时类型断言点。

## 3. Rust 逆向

**符号**：Rust 符号名 mangled（`_ZN4main5check17h...E`）。用 `rustfilt` 或 `c++filt` demangle：
```
rustfilt < symbols.txt        # 或 IDA 插件 rust-demangle
```
demangle 后是 `main::check`、`core::str::...`，可读性恢复。

**特征与套路**：
- 字符串是 `&str`（ptr+len）或 `String`（ptr+len+cap），**不是 null 结尾**
- panic 路径：`core::panicking::panic_fmt`，输入错误常走 `panicked at 'assertion failed'` → 反推校验条件在 panic 调用点上方
- `Result`/`Option` 的分支判断：`is_ok/is_some` 后 `unwrap`，校验逻辑在 unwrap 之前的 match
- 大量内联：Rust release 把小函数内联进 main，反编译会很大→按字符串交叉引用切入

**常见坑**：Rust 字符是 **UTF-8**，`char` 4 字节；`wrapper` 类型零开销但反编译有噪声；iterator 链（`.map().filter().collect()`）展开成复杂循环，按语义理解而非逐指令。

## 4. Lua

**判型**：`.luac` 头 `\x1bLua` + 版本字节（`0x51`=5.1、`0x53`=5.3、`0x54`=5.4，**版本必须匹配**）。

**反编译**：
1. **unluac**：`java -jar unluac.jar xx.luac > xx.lua`（5.0~5.3）
2. **luadec**：按版本编译对应分支（5.1/5.4 各不同）
3. **LuaJIT**：特征 `\x1bLJ`，字节码是 LuaJIT 专有格式 → `luajit-decompiler`（LJD），或用 luajit 的 `-bl` dump

**加密 Lua（游戏/加固常见）**：
- 特征：加载时先 `xxtea_decrypt`/异或解密出字节码再 `loadstring`
- 思路：Hook `lua_load`/`luaL_loadbuffer`，在真正加载前 dump 出**解密后的字节码**；或在 `loadstring` 参数处断下

**常见坑**：版本字节不看导致 unluac 报错；LuaJIT 用不了 unluac；`string.dump` 出来的字节码可能是 strip 过的（去掉了调试信息，变量名丢失）。

## 5. Swift

- **判型**：Mach-O 段 `__swift5_*`；`swift_` 运行期符号（`swift_allocObject` / `swift_release` / `swift_once`）；符号带 `s` 前缀的 mangled 名。
- **符号**：`swift demangle '<mangled>'` → `MyApp.MyAppClass.checkInput(result: String) -> Bool`。
- **数据布局**：`String` 小串内联（≤15 字节），大串是指针+长度；协议 witness table = 动态派发（相当于 vtable）。
- **套路**：和 C++ 同型，从 `swift_once`（全局/单例初始化点）与 witness table 找校验入口；`String` 不是 null 结尾，按长度取字节。

## 6. Kotlin

- **JVM 侧**：`kotlin.Metadata` 注解、`kotlin/jvm/internal/*`；反编译用 jadx（首选）/ CFR（`--kotlin`）/ fernflower。
- **反编译里认这些**：`Xxx$Companion`（伴生对象）、data class 的 `copy()` / `component1()` / `componentN()`、满屏的 `Intrinsics.checkNotNull()`、`when` 被编成 `tableswitch`/`lookupswitch`、sealed class 是一串 `instanceof`。
- **协程 = 状态机**：`ContinuationImpl` + `invokeSuspend` + `switch(this.label)`，每个挂起点一个 case → 顺着 `label` 的状态机读异步流程，别被多层 lambda 绕晕。
- **Kotlin/Native**：无反射元数据、LLVM 后端（反汇编像 C/C++）、ARC 而非 GC、`InitRuntime` / `CreateStablePointer` 是关键函数；只能靠 `konan` 字符串判型，然后按 C 逆向走。

## 7. D 语言（冷门，只作判型）

- **判型**：符号 `_D` 前缀 + 长度前缀 mangling（`_D4main...`）；`GC.malloc` / `GC.free`；`_D3std...`（Phobos）。GDB 里 `set language d`，r2 的导出名可直接反修饰。
- **特征**：模板在编译期实例化 → 同一个函数有几百份"只差参数"的副本（如 `enc!("111")`、`enc!("222")`…）。
- **套路**：找出这族模板函数，按模板参数（长度/常量）**从大到小逆序**还原；每份逻辑相同、只差常量。

## 8. Haskell

- **判型**：共享库 `libHSbase-*` / `libHSrts-*`；入口符号 `hs_main`（不是 `main`）；符号用 Z-encoding（`z`=前缀、`Z`=大写、`zd`=`.`、`zi`=`$`）。
- **调用约定**：GHC 自己那套把参数放寄存器 —— 常见 `rbx`=R1、`r14`=R2（读参数靠它，别按 SysV 找 rdi/rsi）。
- **STG 闭包模型**：每个闭包首 qword 指向 info table（代码指针 + 元数据）；"函数调用"其实是闭包调用 → **按 info table 找逻辑，不要按 call 交叉引用找**。
- **工具**：hsdecomp（从二进制恢复闭包结构与模式匹配，出伪 Haskell）；GHC 的 CMM 中间语言可用来对照生成器语义。
- **递归字符串题**（`f(n) = s1 + f(n-1) + s2 + f(n-1) + s3` 形态）：直接展开是 O(2^n) → **按长度记忆化递推**（`len(n) = 2*len(n-1) + |s1|+|s2|+|s3|`），只取需要的那段下标。

## 9. 非常规语言与载体（esolang / 容器 / 编码层）

**先认载体，再逆算法**。完整判定表、惯用法速查与踩坑在 `wiki/reverse/method_esolang_and_platforms.md`，本节只留入口与最短路径：

- **Brainfuck 静态三连**：按 `,` 分段数 `+`/`-` 净增量得每字符期望值；用比较惯用法（`EQ` idiom）匹配直接读 tape 操作数；反编译失败就自己写解释器
- **Brainfuck 读入计数 oracle**（写个解释器就能用）：把「程序一共读了几个输入字节」当标量，逐字符枚举 256 个候选，**候选读数 > baseline（前缀 = 已确定前缀 + 该候选）** 即为正确字符；baseline 必须用非空已确定前缀，否则所有候选读数相同
- **纯函数式（OPAL 之类）**：沿 `f1..fN` 链逐层求逆；自指的累积偏移枚举 mod 256 的总量
- **玩具图灵机**：FRACTRAN 分子分母对调反向跑（**保持表内顺序**）；Make 题先解出 9-bit 字再重写模拟器；BWT 无终止符取 n 个候选按可打印性筛
- **硬件/内核**：Verilog 先建周期模型（每个动作数 cycle）再对 tap 贪心推进；Xtensa 用 `r2 -a xtensa -b 32` + `esp32.rom.ld`；BPF 开 `bpf_jit_enable` 从 `dmesg` 读内核译出的 x64；KDSETLED 用 `strace -e ioctl` 抓亮灭时长转 Morse
- **桌面壳**：Electron 先 `asar extract` 再盯 `.node/.so`；**Tauri 没有 asar**——搜 `index.html` 的 xref 拿资产索引表，块用 `brotli.decompress`；Godot 用 KeyDot 取 key + gdsdecomp；Roblox `.rbxlbin` 按版本号拖**旧版**再 diff `Script.Source`
- **序列化/编码层**：Rust `serde_json` 看 `visit_map` 里的键名与顺序（**不是字母序**）；主 frame 存盘文件是 EBCDIC，先 `cp500`；字体看 `GSUB` 的 `LigatureSubst`（`ttx` 转 XML 后 grep）

**常见坑**：载体认错（把 Tauri 当 Electron、把 Xtensa 当 ARM）会让整条路线白走；`reads > base` 的方向先做负对照；容器类题最新版本常是 decoy。

## 输出契约

- 反编译/还原的算法 → `[VERIFY]`（`algo:"custom"` + 完整 Python 脚本），或 `[HYPOTHESES]` 枚举
- Python 题可直接给解密脚本；Go/Rust 若算法已还原，给等价 Python 复现脚本核对
- 语言判型结论写进过程记录（`read_skill` 命中本 skill 时，正文说明"判为 X 语言，走 §N"）

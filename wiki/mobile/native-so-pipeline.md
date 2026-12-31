# Native SO 分析流水线（本仓版：IDA + so.py + emu_run.py）

> 本页把 MobileRE-Skill 的 SO 主线（Ghidra 路线）**改写成本仓工具链**（IDA MCP + `tools/mobile/*.py`）。
> 原文页在 `mobile/so-analysis-pipeline.md`，其中 `ghidra_*` 请按下面映射替换。

## 0. 0→1 的固定顺序

1. `diec_scan({path})` → 确认 ELF/ARM64、有没有壳、编译器特征。
2. `elf_anomaly({path})` → 段尾缝隙 / TEXTREL / 空壳函数（SO 特有的藏数据位）。
3. `python tools/mobile/so.py info <so>` → 段/节、`PT_LOAD raw=YES/NO`、导出/导入、重定位、`--v2o` 换算。
4. `python tools/mobile/so.py strings <so> --grep <pat>` → 错误串/关键字，再 `strref` 反查引用点。
5. `ida_open_file({path})` → 需要反编译时（**不要因"未连接"放弃**，会自动拉起 IDA）。
6. `ida_decompile` 入口函数（`Java_*` / `JNI_OnLoad` / 被错误串引用的函数）+ `ida_get_bytes` 取常量表。
7. 跑不通就 `python tools/mobile/emu_run.py <so> --sym <name> --args ...`；还不行 → `frida_hook`。

## 1. Ghidra → 本仓映射（原文里的调用一律替换）

| 原文（Ghidra） | 本仓 |
|---|---|
| `ghidra_get_current_program_info` | `ida_open_file` 回执 / `ida_list_functions` |
| `ghidra_decompile_function` | `ida_decompile({function_name})` / `{address}` |
| `ghidra_get_xrefs_to` | `ida_get_xrefs({address})` |
| `ghidra_list_strings` | `ida_find_strings({regex})` |
| `ghidra_read_bytes` / `ghidra_list_globals` | `ida_get_bytes({address})` / `ida_list_globals({count,offset})` |
| `ghidra_run_script tools/ghidra/*.java` | **未移植**：`so.py` 的 info/strings/strref/callers/svc/jni |
| 批量改名/打类型（`so_apply_rename` 等） | 现场 10 行 IDAPython（`ida_py_eval`） |

## 2. 静态：入口怎么定

- 导出里有 `Java_<pkg>_<Cls>_<method>` → 直接就是它（转义：`_`→`_1`，`/`→`_`）。
- 只有 `JNI_OnLoad` → `RegisterNatives` 动态注册：`so.py jni <so>` 找调用点，`so.py strref` 找名字串。
- 没有符号（strip）→ `strings` + `strref`，或按"引用错误串的函数"倒推。

**常量表必须取**：`so.py dump <so> 0xADDR:LEN`（或 `ida_get_bytes`）。只有反编译文本 = 无解。

## 3. 数据藏在哪（SO 专属清单）

| 位置 | 怎么发现 | 怎么取 |
|---|---|---|
| `.rodata/.data` 高熵块（key/密文/S 盒/VM 字节码） | `so.py info` 的节信息 + `strings` | `so.py dump` / `ida_get_bytes` |
| `PT_LOAD` 段尾缝隙（filesz < memsz） | `elf_anomaly` | 按段尾 memsz 读 |
| `.init_array` / `JNI_OnLoad` 里运行时还原 | 静态看不到，需仿真/hook | `emu_run --watch-write` / `--scan` |
| 编译期常量被拆成多条 hex 字符串 | `strings --grep` | `strref` 确认校验函数真引用哪一条 |

## 4. 仿真（emu_run）要点

- 首选 `--sym`；无符号 `--off`。
- 桩：`--imp` / `--stub name=val`；JNI 桩槽位用 `--trace-stubs`、`--log-jni` 看。
- 观测：`--watch-code` + `--watch-regs` + `--watch-buf "xN+0x…:LEN"`（解出的明文/密钥这样看）。
- 复杂签名：`--setup hooks.py`（`emu_setup.py` 提供 `std_string`/`std_vector`/`call_sret`/`install_stub`/`setup_tls`）。
- 卡壳树见 `mobile/so-emulation.md`；症状表见 `mobile/troubleshooting.md`。

## 5. 结论形态

每条结论 = 地址/符号 + 值 + 来源（哪个文件、静态还是仿真/hook）：

```
Java_com_x_y_chk @ 0x9a10 → 调 sub_8f20（对照表 @0x1a2b0，64 字节）
[VERIFY]{"type":"custom","code":"def decrypt(...)...","input":"..."}
```

真机/仿真不一致时**以真机为准**，并把差异写进结论（桩值是不可信来源）。

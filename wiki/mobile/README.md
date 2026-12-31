# mobile/ —— 移动端 native 知识库（MobileRE-Skill 移植）

本目录内容移植自 MobileRE-Skill（MIT 许可，上游同名开源项目），
原文未改工具名。
**在本仓使用时**：文中的 `ghidra_*` / `tools/ghidra/*.java` 未移植，一律按下表换成 IDA/so.py。

| 需求 | 本仓工具 |
|---|---|
| 开 so 反编译 | `ida_open_file({path})`（未连接会自动拉起） |
| 反编译函数 | `ida_decompile({function_name}|{address})` |
| 取常量/字节 | `ida_get_bytes({address})` / `so.py dump <so> 0xADDR:LEN` |
| 找字符串/引用 | `ida_find_strings({regex})` / `so.py strings` + `so.py strref` |
| 找调用者 | `ida_get_xrefs({address})` / `so.py callers` |
| 离线跑函数 | `emu_run.py`（见 `skills/ctf-mobile-re/SKILL.md` §4） |

## 页面

| 文件 | 说明 |
|---|---|
| `native-so-pipeline.md` | **本仓版** SO 流水线（Ghidra→IDA 映射，先读这页） |
| `so-analysis-pipeline.md` | 原文：SO 分析方法论主线 |
| `so-emulation.md` | 原文：离线仿真的定位与卡壳树 |
| `troubleshooting.md` | 原文：疑难症状 → 原因 → 处置 |
| `android-internals.md` | 原文：ART/JNI/RegisterNatives/dex 结构、hook 检测面 |
| `anti-detection.md` | 原文：反调试/反 hook 9 类指纹 + Phase 0~6 |
| `crypto-hook.md` | 原文：密码学 hook 点（native 对称/哈希/白盒） |
| `unpacking.md` | 原文：壳类型与脱壳路线 |
| `static-analysis.md` / `behavior-analysis.md` | 原文：静态 / 行为分析手法 |
| `native-audit.md` | 原文：漏洞/可达性审计视角 |
| `api-reference.md` | 原文：Frida/NDK/JNI API 速查 |

## 相关技能

- `skills/ctf-mobile-re/SKILL.md` —— 本仓 native 层入口（so.py + emu_run 速查）
- `skills/ctf-reverse-android/SKILL.md` —— APK 总流程（Java 层/脱壳）
- `skills/ctf-frida-dynamic/SKILL.md` —— 真机 hook（本机端口 27042）
- `skills/ctf-antidebug/SKILL.md` —— 反调试通用手段

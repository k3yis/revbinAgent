# RevBin（二开版）

> 本项目基于 [ip2867/ctf-re-tool](https://github.com/ip2867/ctf-re-tool) 二次开发。
> 原项目作者：[ip2867](https://github.com/ip2867)
> 基于版本：**v1.12.0**（上游 tag `v1.12.0`，对应 commit [`b03ce92`](https://github.com/ip2867/ctf-re-tool/commit/b03ce92dce8e75fa7bedb9e444a11cd9136e3fa6)）
> 本项目许可证：与原项目一致 —— MIT，Copyright (c) 2026 ip2867（见 [LICENSE](LICENSE)，未作修改）

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-lightgrey)
![Electron](https://img.shields.io/badge/Electron-35-47848F?logo=electron&logoColor=white)
[![Fork of](https://img.shields.io/badge/fork%20of-ip2867%2Fctf--re--tool%20v1.12.0-informational)](https://github.com/ip2867/ctf-re-tool)

基于 Electron 的 **CTF 逆向 AI 解题工作台**（Windows 桌面应用）：静态分析 → 动态 Hook → 算法还原 → 本地验证，并通过 MCP 接入多种逆向tool。
本仓库在上游 v1.12.0 上做二开：**20 个方法论技能 / 85 篇知识库 / 69 个 AI 工具**（上游 v1.12.0 为 14 / 65 / 64）。

- 上游 README 原文（**逐字保留、未作修改**）：[README.original.md](README.original.md)（含上游全部功能说明、截图与 v1.12.0 及更早的更新日志）
- 本仓库新增的命令行 / 桥接用法：[docs/USAGE.md](docs/USAGE.md)、[docs/BRIDGE-TOOLS.md](docs/BRIDGE-TOOLS.md)

## 二开修改的具体内容说明

### 主要修改内容概括：
原项目主要针对做中档题如何减少模型反复踩坑+快速解出中档题设计了相关约束，二开项目则针对长链推理题越来越多，为了适配长达小时级的长链推理逆向题，将原作的轮数制约，定点催促，强制收尾/换方向等机制放松/删除，提升针对长链推理题的解出率。
尝试优化长链推理时，上下文漂移等问题：新增case-note功能（和原作的经验库独立），针对长链推理频繁压缩上下文且题目还未解出场景，使模型推理时会在case-note实时存入/更新关键信息(但不完全置信，每次读取时模型会先验证其正确性，以防在同一小错误上深度推理，造成蝴蝶效应)，每次压缩上下文后模型会自行读取case-note等等
扩展了其他逆向常用tool.
增加/细化了部分skill.
原System prompt基础上增添了与联网搜索学习资料相关的引导。百度/必应
将解题时间与所耗token数显式展现
修复了一些bug.

### 其余修改了
- **AI 题解（WP）链路**：删掉上游的 `wp` / `aiwp` 命令与「生成WP」按钮，改为**自动生成**；题解规范逐字使用上游 `skills/ctf-writeup/SKILL.md`
- **题解落盘位置与自查**：落盘 `source/<题名>/<题名>_wp.md`（草稿 `<题名>_wp.draft.md`，重写一次仍不合规就降级为草稿）；自查只保留 格式（围栏闭合 / python 脚本块 / 无图片）、事实溯源、末尾脚本实跑 三项
- **案件目录命名**：统一为 `cases/<题名>/`，分析日志 `cases/<题名>/<题名>_logs.md`
- **经验库**：全局 `experience.md` 沿用上游口径（解出已验证 flag 自动入库 / `经验` `查经验` 手动）；本题 `case-notes.md` 为二开新增（harness 独占写入 + V1/V2/V3 机械核验，见 `docs/CASE-NOTES.md`）；题目暂存经验不再落盘（上游与本仓库都没有 `experience-pending.md` 这个文件；本题跨轮记忆只留 case-notes，`pendingExperience` 只在内存，发「保存」才写进 `experience.md`）
- 推理分析日志导出：更加详细地展现推理日志
- 修改了主题配色
- **`[VERIFY]` 校验加强**：`electron/verify-discipline.js` 新增 `SOLVER_ALGOS` / `CODE_ALGOS` 两组本地求解器实现清单与 `algoIsImplemented` / `algoRequiresCode` / `algoNamesForPrompt`；`validateCandidateAttempt` 会拒绝不在实现清单里的 `algo`，并对需要写脚本的算法要求给出 `code`

### 新增了

- **5 个 tool**（64 → 69）：`diec_scan`、`dnspy_decompile`、`godot_unpack`、`goresym_recover`、`x64dbg`
- **6 个方法论技能**（14 → 20）：`ctf-mobile-re`、`ctf-pcap`、`ctf-vm`、`ctf-obf-llvm-mba`、`ctf-tool-fallback`、`ghidra-re-loop`
- **20 篇知识库**（65 → 85 篇）：新增 `wiki/mobile/` 13 篇、`wiki/reverse/` 7 篇 method 页（85 篇里含 3 篇顶层说明文件 `README.md` / `AI-SEARCH-INDEX.md` / `PAYLOAD-CHEATSHEET.md`，实质 wiki 页 82）
- **`tools/` 命令行**（上游没有 `tools/` 目录，只有 Electron GUI）：5 个入口脚本 —— `re.mjs` 案件/尝试/进度/知识库管理、`bridge.mjs` 把 AI 工具与 IPC 通道以 CLI 暴露、`setup.mjs` 换机自检、`verify.mjs` `[VERIFY]` 契约无头复现、`package.mjs` 可分发打包；另有支撑文件 `tools/lib/` 19 个模块、`tools/headless/` 2 个 shim、`tools/mobile/` 20 个 Frida / 模拟器脚本（`tools/mobile/frida_scripts/` 下另有 46 个 Hook 脚本）

### 修复了

- CLI / 档案层的 12 项缺陷：分支角色泄漏、时间线泄漏、分支否定越权、摘录校验缺失、basis 约束、待复核传播、并发写笔记丢失、附件批量失败回滚、只读查询写盘、活动排序、Skill 默认查询、导出链接有效性（这 12 项为第 2 轮修复项；现存限制与后续建议见 [docs/KNOWN-ISSUES.md](docs/KNOWN-ISSUES.md)）
- wp无法生成问题：部分逆向题(例如wasm等)无法与程序进行交互/无程序进行flag验证，导致无法满足生成wp前需要与程序交互验证这一前置条件，已修复，现在均可生成wp

## 与原项目的差异

| 模块 | 上游 v1.12.0 | 本仓库（二开版） |
|---|---|---|
| AI 题解入口 | `wp` / `aiwp` 命令 + 「生成WP」按钮，模板轨 / AI 轨双轨 | 手动入口全删，解出已验证 flag 后自动生成 |
| 题解规范 | `skills/ctf-writeup/SKILL.md` | **与上游逐字相同** |
| 题解落盘 | 旧路径 + 占位模板 | `source/<题名>/<题名>_wp.md` |
| 本题临时经验库 | 无（只有跨题经验 `experience.md`，位于用户数据目录 `userData/`，运行时生成、不在仓库里） | `case-notes.md`：harness 独占写入 + V1/V2/V3 机械核验（[docs/CASE-NOTES.md](docs/CASE-NOTES.md)） |
| AI 工具 | 64 个 | **69 个** |
| 方法论技能 | 14 个 | **20 个** |
| 知识库 | 65 篇 | **85 篇**（新增 20 篇） |
| 命令行 | 只有 Electron GUI（无 `tools/`） | `tools/` 5 个入口脚本（+ `lib/` 19、`headless/` 2、`mobile/` 20 个支撑文件 + `mobile/frida_scripts/` 46 个 Hook 脚本） |
| 开发文档 | 复现 / 实测报告 | `docs/` 15 篇运行文档 |

**与上游一致、未改动的部分**：MCP 接入（IDA / JEB / Burp）、`skill` / `wiki` 双检索体系、花指令识别与修复、运行期取证 5 工具（`elf_anomaly` `blob_decrypt` `smc_dump` `func_probe` `riscv_probe`）、`[HYPOTHESES]` 本地枚举、`z3_solve` 符号求解、许可证。

> `[VERIFY]` 闭环的契约仍 是上游那一份，但实现文件 `electron/verify-discipline.js` 有改动（3696 字节 → 6465 字节，见上文「其余修改了」里的「`[VERIFY]` 校验加强」一条），所以不列在「未改动」里。

## 安装与运行

```bash
# 克隆本仓库（fork）
git clone <本仓库地址>
cd "revbin"   # 本仓库目录名；clone 出来的名字不同就换成实际的名字

npm install
npm start             # 或双击 启动.bat
```

首次运行请在「设置」页填写 IDA / JEB / jadx 等外部工具路径（本工具是调度框架，不含这些工具）。

本仓库新增的无头 / 命令行用法：

```bash
node tools/setup.mjs --json                 # 本机环境自检
node tools/re.mjs case new --title 题名 --competition 比赛名
node tools/bridge.mjs selftest              # 工具与 IPC 连通性自检
node tools/bridge.mjs call read_file --arg path=README.md
```

功能说明、界面截图、每个工具的详细用法请直接看上游原文 [README.original.md](README.original.md)。

### 与上游同步

本仓库从上游 v1.12.0 分叉，上游迭代时按常规 fork 流程合并：

```bash
git remote add upstream https://github.com/ip2867/ctf-re-tool.git
git fetch upstream
git log --oneline HEAD..upstream/main     # 上游新增了什么（若上游默认分支为 master 则换 upstream/master）
git merge upstream/main                   # 或 rebase
```

- 冲突通常集中在 **`README.md`（本文件）**、**`electron/main.js`**（改动量最大：672 KB → 850 KB）与 **`src/js/app.js`**（795 KB → 929 KB，题解链路与联网指引等）；`electron/` 下另有 13 个新增模块、加上 `tools/` 属于纯增量，合并时一般不冲突
- 上游若改了 `skills/ctf-writeup/SKILL.md`，请**直接采用上游版本**，本仓库不再改它
- 上游若重写了 `README.md`，同步时用上游版本覆盖 **`README.original.md`** 即可（它是上游原文的镜像），本文件不动

## 更新记录

### fork-2 (2026-12-29) — 经验库收口（只留一份「本题记忆」）

- **删掉 `experience-pending.md`**：落盘函数（`persistPendingExperience` / `readPendingExperienceFile`）、全部落盘调用点、以及「本题上一轮未入库结论」注入段（`pendingExperienceSection` 及其选条辅助）一并移除；`pendingExperience` 只在内存，发「保存」才写进全局 `experience.md`，解题成功仍自动入库（不再生成该文件，磁盘上的旧文件可手动删）
- **临时经验库（case-notes）补可用性**：提示词 `BUDGET_RULES` 补上 `[NOTE]/[卡点]/[建议]/[排除]` 四种标记行写法（此前后端 W2 通道在跑，但没有任何提示词教模型写，实际收不到条目）；`notesPath()` 在 `currentCaseDir` 缺失（`clearFile` 之后）兜底到工作目录根，避免库只活在内存不落盘
- **同步**：`docs/CASE-NOTES.md`

### fork-1 (2026-12-29) — 本仓库相对上游 v1.12.0 的增量

- **AI 题解**：`wp` / `aiwp` 与「生成WP」按钮全部删除，`finalizeSolve` 拿到已验证 flag 自动入队；落盘 `source/<题名>/<题名>_wp.md`，不合规重写一次后降级 `_wp.draft.md`；自查改为 格式 + 事实溯源 + 末尾脚本实跑
- **能力扩充**：工具 64 → 69、技能 14 → 20、知识库 65 → 85（`wiki/mobile/` 13 篇 + `wiki/reverse/` 7 篇）
- **新增**：`tools/` 命令行 5 个入口脚本（另有 `lib/`、`headless/`、`mobile/` 支撑文件）、`docs/` 15 篇开发文档
- **案件目录**：`cases/<题名>/`；附件名兜底（1 个附件用附件名、多个用 `_` 占位）与同名不同题 `-2` 去重
- **README**：拆为「本文件（二开说明）+ [README.original.md](README.original.md)（上游原文）」两份
- 上游 v1.12.0 及更早的更新日志、实测数据、截图均归上游作者，原文见 [README.original.md 更新日志](README.original.md#更新日志)

## 许可证与署名

- MIT，Copyright (c) 2026 ip2867 —— 本仓库 `LICENSE` 与上游**完全一致、未修改**
- 本仓库的增量改动同样以 MIT 发布；二次分发 / 转载请保留上游仓库地址与作者署名
- 上游 README 的正文、实测数据、截图与历史更新日志版权归上游作者所有，本仓库未作改写


| 项 | 内容 |
|---|---|
| 原项目 | [ip2867/ctf-re-tool](https://github.com/ip2867/ctf-re-tool)（基线 **v1.12.0**） |
| 上游 README 原文 | [README.original.md](README.original.md) |
| 上游 LICENSE | MIT，Copyright (c) 2026 ip2867（本仓库 [LICENSE](LICENSE) 逐字相同） |
| 本仓库 | 二开版：叠加 CLI / 桥接 / 手机与固件技能 / 自动题解，见 [二开修改的具体内容说明](#二开修改的具体内容说明) |

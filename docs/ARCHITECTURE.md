# 架构说明

## 1. 目标与原则

- **原项目全部非 GUI 能力保留**：69 个 AI 工具、86 个 IPC 后端通道、19 个方法论技能、69 篇 Wiki、`[VERIFY]` 本地验证闭环。
- **原 Electron 前端替换为 DeepSeek Harness 对话**：不启动 Electron、不建窗口、不写三栏 GUI。
- **工作区就是本项目目录**（`revbin`）：`skills/` 下 20 个技能随仓库分发，数据（cases/knowledge）也在目录内，可整体迁移/备份。
- **最小侵入**：`app/` 原源码只改了一处（`app/electron/main.js` 末尾追加 `module.exports`，无行为改变）；其余通过 Node 模块钩子把 `require('electron')` 指到 `tools/headless/electron-shim.cjs`，无头加载原主进程。

## 2. 分层

```text
DeepSeek Harness 会话（聊天 / 消息队列 steering / 会话 fork / 附件 / 历史 / 压缩）
  ├── skills/（20 个技能，每个技能一个目录含 SKILL.md）
  ├── tools/bridge.mjs       原项目工具的 CLI 门面
  │     └── tools/headless/bootstrap.cjs → electron-shim.cjs → app/electron/main.js
  │          ├─ getToolDefinitions()/executeToolCall()（69 工具）
  │          └─ ipcMain.handle() 捕获（86 通道，shim.__shim.invoke）
  ├── tools/re.mjs + lib/    题目档案 / 附件 / 证据与判断 / 进度 / 会话分支 / 知识检索 / 题解 / 可视化 / 备份 / doctor
  └── tools/verify.mjs       原渲染层 [VERIFY] 闭环（纯函数抽取到 lib/verify-core.cjs）
```

### 无头加载（关键设计）

`app/electron/main.js` 在顶层 `require('electron')`、调用 `app.getPath('userData')`、`app.whenReady().then(loadConfig + createWindow)`、注册 86 个 `ipcMain.handle`。`electron-shim.cjs` 提供：

- `app`（`getPath`/`getAppPath`/`isPackaged=false`/`whenReady` 同步执行回调/`on` 等）
- `BrowserWindow`/`WebContents` 空实现（`createWindow` 无害返回）
- `ipcMain.handle` 捕获到 Map；`dialog`/`shell`/`Tray`/`Menu` 等最小桩
- `__shim.invoke(channel, ...args)` 直接调用处理器

`bootstrap.cjs` 用 `Module._load` 钩子把 `'electron'` 改为 shim，先创建 userData 目录（原 `saveConfig` 假设存在），再 `require(app/electron/main.js)`。`main.js` 末尾导出 `getToolDefinitions`、`executeToolCall`、配置读写（`getConfig`/`applyConfig`）与运行时上下文（`setRuntimeState`/`getRuntimeState`）。

path 约定：`app.getAppPath()` = `<工作区>/app`（开发态语义），`app.getPath('userData')` = `<工作区>/runtime-data`（可用 `CTF_USER_DATA` 覆盖）。因此原 `writableBase()` = `app/`，原 `cases`/`wiki`/`skills` 仍指向 `app/` 下既有目录；新工作区层的题目在根 `cases/`，bridge 通过 `setRuntimeState({workDir, caseDir})` 把原工具的 `currentCaseDir`/`currentWorkDir` 指向当前题目档案。

### 参数传递（Windows PowerShell 5.1）

实测 DSH 的 `pwsh` 在本机走 Windows PowerShell 5.1，会把原生命令参数里的双引号吞掉（`'{"path":"x"}'` → `{path:x}`）。因此 `bridge.mjs` 支持：

- `--arg key=value`（可重复；同 key 成数组；数字/布尔自动类型）——首选
- `--args-file <json文件|->`（`-` 读 stdin；配合 PowerShell here-string `@'...'@ | node ...`）
- `--args-b64 <base64>`、`--args '<json>'`（PS7/其他 shell）
- `ipc call`：位置参数逐个自动 JSON 解析失败则按字符串；或 `--args-json-file|-`、`--args-json-b64`、`--args-json`

### 上下文绑定

`re.mjs case open <题目>` 关联 `DSH_SESSION_ID` 到题目（`sessions.json`）。`bridge.mjs` 每次调用按 `DSH_SESSION_ID` 查 `cases/` 找到题目目录，设置 `workDir=caseDir`，因此 `read_file scripts/x.py`、`write_file`、`run_python`（默认 `<caseDir>/scripts` 并登记 `evidence/artifacts.jsonl`）都落在题目内；`--case`/`--case-dir`/`--workdir` 可显式覆盖。

## 3. 能力对应

- 原 69 工具：名称/描述/schema 均来自 `getToolDefinitions()`，调用走 `executeToolCall()`（工具清单见 `docs/BRIDGE-TOOLS.md`）。
- 原 86 IPC：`ipc list/call` 直接调处理器（文件识别、解包、pyc、字符串、流量、MCP、Kali、adb、frida 等）。
- 原技能：`app/skills/*` 复制到 `skills/*`（名字与目录一致），每条开头插入 bridge 映射说明；按需加载。
- 原 Wiki：仍在 `app/wiki`；`re search` 自动索引（`paths.wikiDir=app/wiki`），`wiki_search/wiki_read` 工具也可用。
- 本地验证闭环：从 `app/src/js/app.js` 抽取纯函数（`parseVerifyContracts`/`parseHypotheses`/`buildSolvePython`/`extractFlags`/`isDecoyFlag`/`looksLikeFlag` 等）到 `tools/lib/verify-core.cjs`，`tools/verify.mjs` 生成并运行脚本、解析 `[HIT]`。
- 题目档案层（新）：`tools/re.mjs` 提供稳定 ID、输入附件去重、会话多对一、证据来源与 sha256、Fact/Hypothesis/Conclusion/Rejected/UserCorrection、冲突与用户纠正、进度摘要、知识库/参考/偏好、SQLite FTS5 检索、6 风格题解、HTML 可视化、备份/doctor。

## 4. 与原项目的行为差异（非缺失）

- 原 `app.js` 里的 **AI 调用循环/提示词编排/自动分析流水线**（`autoAnalyze`、`toolUseDeepSolve`、`finalizeSolve`、自动题解队列、经验自动入库）由 Harness 代理循环 + 技能规范替代；它们调用的底层工具、技能、验证脚本仍然可用。GUI 专属交互（拖拽、按钮、弹窗、窗口状态、自动截图占位等）不迁移。
- 原 `pruneCases` 自动归档/删除不启用（新层不删除题目）。
- 原 `app/cases` 旧案例目录保留原样；新流程使用根 `cases/`（支持中文分层与同名不同比赛）。可用 `re import legacy` 把旧案例规范化导入。

## 5. 模块规模

- 新增/桥接脚本：`tools/bridge.mjs`（约 360 行）、`tools/headless/*`（约 300 行）、`tools/verify.mjs`（约 160 行）、`tools/lib/verify-core.cjs`（抽取约 830 行）、`tools/re.mjs` + `lib/`（约 3900 行）。
- 原项目：`app/electron/main.js` 15121 行（+24 行导出）、`app/src/js/app.js` 16915 行（未改）。

## 6. 第二轮：工作流与可靠性优化（2026-12-24）

- **场景驱动交互**：`re-workspace` 总 Skill 精简为"场景判断表 + 入口 + 摘要规则 + references 指针"；纯讨论/只读查询/历史恢复/正式记录/复盘整理各自有明确写盘边界；`case resume` 默认简洁摘要（`progressBrief`），`--detail`/ `progress show` 展开完整 progress.md。
- **只读查询不落盘**：移除 CLI 入口统一 `initWorkspace`；`init` 显式执行；查询命令不重写 preferences/config/index，doctor 无 `--repair` 不创建文件；空目录只读查询后保持为空。
- **档案来源与生成物分离**：活跃档案统一在根 `cases/`；`app/cases/` 仅作只读旧来源（`case legacy` 查看）；`progress.md` 带生成标记由 `progress.json + findings.json + timeline.jsonl + sessions.json` 渲染；题解为草稿/手写。
- **分支隔离与待复核**：`mainScopeTimeline` 过滤分支事件；分支否定主记录延迟到 `branch merge` 才生效；上游被否定沿 `basis` 链传播 `needsReview`；`basis` 仅接受已确认且未待复核判断；摘录校验原文存在。
- **并发与回滚**：所有 case 变更锁内重读；笔记/附件唯一命名与失败回滚；批量附件三阶段提交；doctor 只读体检并检查登记↔文件、分支会话、生成标记与索引顺序（先重渲染再重建索引）。
- **状态口径**：`bridge.mjs status` 报告已登记/已加载/已配置/环境；文档与 `docs/STATUS.md` 区分四态；`docs/ROUND2-REPORT.md` 给出逐项修复前后对照与 47 项测试结果。

## 7. 第三轮：独立尝试、隔离与运行生命周期（2026-12-24）

- 新增 `tools/lib/attempts.mjs`（attempt 元数据/解析/会话绑定/笔记/无损迁移/共享附件联接）、`tools/lib/runs.mjs`（运行生命周期与快照）；`re.mjs` 增加 attempt/run 命令、`--attempt`、`--readonly`、`case review`、`case legacy`、`migrate`。
- 各数据模块（findings/attachments/writeup/search/viz/bridge/verify）统一通过 `resolveAttemptContext` 定位尝试目录；搜索索引 schema v2 按尝试拆分文档并做 scope 过滤；`search --readonly` 内存扫描不写索引。
- 导出从整目录复制改为当前尝试主范围白名单 + manifest + 链接检查；`doctor` 支持旧结构迁移、按尝试检查、运行记录与快照检查；只读体检不写盘。
- 隔离在数据层强制（CLI/搜索/bridge 上下文/知识/视图/导出）；不是 OS 安全沙箱（见 ROUND3-REPORT 限制）。
- 运行原因限制、unknown 兜底、Harness 可获取信息边界见 RUN-LIFECYCLE.md。
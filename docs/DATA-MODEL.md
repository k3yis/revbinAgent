# 数据存储结构（第 2 轮：原地工作区）

工作区根 = `revbin`。所有数据都在目录内，UTF-8，档案默认相对路径。

## 1. 目录

```text
revbin/
├── app/                          # 原项目（未移动）：electron/ src/ skills/ wiki/ cases/ source/ assets/ node_modules/
│   ├── wiki/                     # 原 69 篇 Wiki（检索来源、wiki_search/wiki_read 来源）
│   ├── skills/                   # 原 19 个技能（运行时读取来源）
│   ├── cases/                    # 原项目旧案例（保留，未改）
│   └── electron/main.js          # 原主进程；末尾追加 24 行 module.exports 供无头桥接
├── runtime-data/
│   ├── config.json               # 原项目配置（工具路径/MCP/Kali 等；无头首次加载生成；gitignore）
│   ├── config.redacted*.json     # 原项目脱敏备份（未改）
│   └── experience.md 等           # 原运行数据（保留）
├── skills/                       # 20 个技能（含 bridge 说明），每个技能一个目录
├── tools/
│   ├── bridge.mjs                # 原 69 工具 / 86 IPC 无头 CLI
│   ├── headless/electron-shim.cjs, bootstrap.cjs
│   ├── verify.mjs + lib/verify-core.cjs
│   ├── re.mjs + lib/             # 工作区管理层（题目/证据/进度/知识/检索/题解/可视化/备份/doctor）
│   └── 其他原项目脚本（如有）
├── cases/<比赛>/<题目>/           # 一题一档案（新格式，根目录）
│   ├── case.json progress.json progress.md findings.json findings-history.jsonl
│   ├── timeline.jsonl sessions.json writeup.md
│   └── attachments/ evidence/ notes/ scripts/
├── knowledge/  references/  preferences/  templates/
├── config/config.json            # 工作区层配置
├── index/                        # 可重建缓存：cases.json、search.sqlite、search.meta.json、locks/
├── exports/  backups/            # 可视化/验证脚本输出、备份
├── docs/  README.md
├── mcp-harness/  misc/  scan/    # 原项目附带内容（保留）
```

## 2. 题目档案（根 `cases/`）

字段与第 1 轮相同：`case.json`（`schemaVersion/id/title/competition/status/tags/attachments/notes/legacy`）、`findings.json`（`Fact/Hypothesis/Evidence/Rejected/Conclusion/UserCorrection` + `sources/evidenceIds/basis/supersedes/conflictsWith/history/branch/merged`）、`progress.json` + `progress.md`（渲染摘要）、`timeline.jsonl`（只追加）、`sessions.json`（多会话/分支）、`writeup.md`、`attachments/`、`evidence/`、`notes/`、`scripts/`（bridge 的 `write_file` 相对路径、`run_python` 的 `_last_run.py/_runs.md/_history`、`verify-*.py` 落在这里）。

- `scripts/` 是原工具链约定的脚本/产物目录（`run_python` 自动归档、产物登记到 `evidence/artifacts.jsonl`）。
- `evidence/artifacts.jsonl` 由原 `run_python` 追加；`re evidence/finding` 用 `findings.json`。
- 旧 `app/cases` 格式（`findings.json`+`re_logs.md`+`timeline.jsonl`）保留不动；`re import legacy` 可规范化导入并保留冲突。

## 3. 原项目配置与上下文

- `runtime-data/config.json`：原 `DEFAULT_CONFIG` 深合并结果（`tools`/`emulator`/`web`/`mcp`/`x64dbg`/`kali`/`claude`/`cases`/`workspace`/`platform`）。`bridge config set` 用 `deepMerge` 写回原文件。
- Bridge 每次调用：`setRuntimeState({workDir, caseDir, targetFile, targetKind})`；`caseDir` 来自 `--case` / `--case-dir` / `DSH_SESSION_ID` 对应题目（`sessions.json`）；否则 `caseDir=null`、`workDir=工作区根`。原工具的相对路径锚定 `currentCaseDir || currentWorkDir`；`run_python` cwd 优先级：显式 cwd > `<caseDir>/scripts` > `workDir` > 临时目录。
- 验证脚本输出：`<caseDir>/scripts/verify-<time>.py`（`verify.mjs --case`）或 `<工作区>/exports/verify-*.py`。

## 4. 知识/检索/偏好/备份

- `knowledge/*.md`、`references/*.md`：Frontmatter + 正文（`origin/status/version/confirmedBy/caseRefs/...`）；`knowledge/.versions/<id>/` 存旧版。
- 检索索引：`index/search.sqlite`（表 `docs` + FTS5 trigram）；来源包括 cases、notes、attachments 元数据、knowledge、references、`app/wiki/**/*.md`（`origin: original-project`、`status: draft`）；`index/search.meta.json` 存指纹。可随时 `re index rebuild`。
- 偏好：`preferences/preferences.json` + `.md`。
- 备份：`backups/<时间戳>/` 复制 `cases/ knowledge/ references/ templates/ preferences/ config/` + `app/wiki`（按 `config.paths.wikiDir`）+ `index/cases.json`、`knowledge-history.jsonl`，附 `manifest.json`（逐文件 sha256、`items` 列表）；恢复默认写新目录，按 manifest.items 还原。
- 锁/原子写/崩溃恢复：同第 1 轮（临时文件+fsync+rename；JSONL 追加+fsync；`index/locks` 死进程/超时清理；doctor --repair）。
- 敏感隔离：`runtime-data/config.json`（可能含 Kali 口令/MCP）、`config/secrets.json`、`private/`、`preferences/private.md`、`.env` 全部 gitignore；不写入档案。

## 10. 第二轮补充（工作流与可靠性）

- **生成文件标记**：`progress.md` frontmatter 增加 `generated: true`、`generator: "re progress render"`、`do_not_edit: true`、`sources: [progress.json, findings.json, timeline.jsonl, sessions.json]`；`doctor` 对缺少标记的旧版/手改 progress.md 给出警告，`doctor --repair` 重渲染。`index/`、`exports/`、`backups/` 与可视化 HTML 均为派生/辅助产物。
- **待复核字段**：findings 记录新增 `needsReview: true`、`needsReviewReasons: []`、`needsReviewAt`；`history` 新增 `needs-review` 动作（含 upstream/reason）；`confirmFinding` 写入 `confirmed { reviewed: true }` 并清除 needsReview。待复核记录不进入"已确认事实"，而是在 progress/题解的待复核/未决问题中展示。
- **时间线范围**：分支会话产生的记录类事件带 `scope: "branch"`（旧事件按 sessionId∈branch 会话 + 类型前缀兜底过滤）；主摘要/题解使用 `mainScopeTimeline()`；`viz timeline` 仍可看全量。
- **否定延迟**：分支纠正记录带 `reason`、`supersedes`、`branch`、`merged:false`；合并时在 `history` 标记 merged 并对目标记录应用 `rejected`（含 `supersededBy`）。
- **来源统一**：活跃档案唯一来源 = 根 `cases/<比赛>/<题目>/`；`app/cases/` 是原项目旧档案只读来源（不写入）；`re case legacy` 列出对应关系（按 `case.json.legacy.source` 判断已导入）。
- **并发/失败语义**：`addNote` 锁内重读 case.json、文件名含毫秒+序号、登记失败删除新文件；`addAttachments` 先全量校验→临时名复制+sha256 校验→追加时间线（记录原长度，失败截断）→原子保存 case.json，任一失败回滚文件/时间线/内存登记；同一批重复 sha 跳过。
- **只读查询**：`case resume/list/current`、`pref list/get`、`finding/evidence/progress` 的 list/show、`knowledge list/show`、`doctor`（无 --repair）、`writeup check`、`case legacy` 不写任何文件；`init` 才创建目录/配置/偏好；`case list` 不再写 `index/cases.json`。
- **最近活动**：progress/finding/evidence/note/attachment/timeline/writeup 等写操作在写锁内刷新 `case.json.updatedAt`。
- **导出**：`writeup export` 生成自包含目录（完整复制题目档案 + `<题目名>.md`），返回 `linkCheck {ok, issues}`；禁止导出到档案目录内部；非空目标需 `--force`（覆盖同名文件而非清空目录）。

## 11. 第三轮：独立尝试布局（schema v2）

- `case.json.schemaVersion=2`：`attempts: ["att-0001", ...]`、`defaultAttemptId`、共享 `attachments`；`notes` 移入各尝试 `attempt.json.notes`。
- `attempts/<att-id>/attempt.json`：`schemaVersion:1, id, caseId, label, mode(main|redo|blank), isolation(normal|blank), status(active|paused|solved|abandoned), createdAt, updatedAt, baselineAttemptId, notes[], activeRunId`（`legacy:true` 表示由旧平铺迁移/虚拟读取）。
- 尝试独占：`progress.json/md`、`findings.json`、`findings-history.jsonl`、`timeline.jsonl`、`sessions.json`、`writeup.md`、`evidence/`、`notes/`、`scripts/`、`runs/`；`attachments` 为指向题目根 `attachments/` 的目录联接。
- 运行记录 `runs/run-NNNN.json` 字段与快照 `runs/<id>/snapshot/` 见 RUN-LIFECYCLE.md；结束原因枚举 + 未知兜底；`doctor --repair` 自动关闭遗留 running（unknown+快照）。
- 搜索索引 schema v2：docs 增加 `attempt_id`、`case_refs`；`case` 文档只含共享元数据；`attempt`/`note` 文档按尝试隔离；分支记录不进入主范围文档；查询 scope 过滤（空白强制）。
- 导出（`writeup export`）默认只写当前尝试主范围白名单 + `export-manifest.json`，不再整体复制题目目录；`--copy-evidence` 仅兼容保留。
- 旧平铺 v1 兼容读取为虚拟 `att-0001`；`migrate`/首次写入/`doctor --repair` 无损迁移；迁移规则见 ATTEMPTS-ISOLATION.md。

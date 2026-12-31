# 独立尝试与隔离实现说明

## 目录与归属

| 数据 | 归属 | 位置 |
|---|---|---|
| 题目元数据、题目状态、标签、别名 | 题目（共享） | `case.json` |
| 原始附件 | 题目（共享，只增不改） | `attachments/` |
| 尝试元数据/状态/笔记登记/activeRunId | 尝试 | `attempts/<id>/attempt.json` |
| 进度、发现、证据、时间线、会话、题解 | 尝试（独占） | `attempts/<id>/{progress.*, findings.*, timeline.jsonl, sessions.json, writeup.md, evidence/, notes/}` |
| 脚本 | 尝试（独占） | `attempts/<id>/scripts/` |
| 运行记录/快照 | 尝试（独占） | `attempts/<id>/runs/` |
| 生成文件 | 派生（可重渲染） | `progress.md`、`index/`、`exports/`、`backups/`、可视化 HTML |
| 原项目旧档案 | 只读来源，不写入 | `app/cases/`、`app/wiki/` |

`attempts/<id>/attachments` 是指向题目共享 `attachments/` 的目录联接（Windows junction / 其他平台 dir symlink）；无法创建联接时共享附件仍可按题目根路径访问，但尝试内 `attachments/...` 相对路径不可用（doctor/日志可排查）。

## 尝试生命周期

- ID：`att-0001`（主尝试，旧结构虚拟 ID 亦为此）；`attempt new` 递增 `att-0002`...
- `mode`：`main`（默认）、`redo`（独立重做）、`blank`（空白评测）；`isolation`：`normal` 或 `blank`。
- `status`：`active`、`paused`、`solved`、`abandoned`；与题目 `status`（active/paused/solved/archived）分离。
- 不提供删除；重命名/状态变更只改元数据；新建尝试不复制旧尝试记录，只共享题目附件。
- 会话绑定按尝试存储（`attempt.json` 同级 `sessions.json`）；同一会话在同一题目只绑定一个尝试；显式 `case open --attempt` 可切换并清理旧绑定。
- 独立重做/空白评测必须由**未关联任何题目的新会话**发起（数据层校验）；同一会话不能创建新尝试。

## 可见性统一规则

| 模块 | 普通尝试默认 | 指定其他尝试 | 空白尝试 |
|---|---|---|---|
| progress/findings/evidence/notes/timeline/writeup/run | 仅本尝试 | 显式 `--attempt`（仅普通） | 仅本尝试；其他尝试拒绝 |
| case resume/review | 默认尝试 / `--attempt`（只读） | 允许（普通） | 仅本尝试；拒绝其他 |
| case list | 全部题目（可筛选） | — | 仅本题目；尝试列表只显示自己 |
| attempt list | 全部尝试 | — | 仅自己 |
| search | 绑定/指定尝试；无上下文不返回尝试内记录 | `--attempt`；`--all-attempts` 同题全部尝试 | 仅本尝试 + 本题共享元数据/附件 + 无 caseRefs 通用知识；拒绝跨题/跨尝试/全尝试 |
| knowledge/reference | 全部 | — | 隐藏/拒绝带 `caseRefs` 的条目；禁止修改既有条目；可新增无 `--case` 通用条目 |
| writeup export | 当前尝试主范围自包含档案 | `--attempt` 选当前尝试 | 仅本尝试；拒绝其他 |
| viz | 当前尝试主范围 | `--attempt`；compare 可 `--attempt2` | 仅本尝试视图；禁止 cases/knowledge/stats 与 compare 跨题/跨尝试 |
| backup/doctor/migrate/import/index rebuild/init/case legacy/attach add | 允许（普通） | — | 全部拒绝（防止管理视图泄露其他题目/改写共享状态） |
| bridge | 会话绑定尝试目录；显式 `--case [--attempt]` | 普通可显式指定 | 只允许本尝试目录/共享附件（经联接）；显式其他题目/尝试/工作目录拒绝 |

## 搜索实现

- `collectDocs` 按尝试生成独立文档：`kind=attempt`（docKey `attempt:<caseId>:<attemptId>`）只包含该尝试主范围内容（progress.md、writeup、主范围 notes、主范围 findings、主范围 timeline）；`kind=note` 每主范围笔记一条；`kind=case` 只含共享元数据（标题/比赛/标签/别名/共享附件清单），不含尝试内容；`kind=attachment` 为共享附件。
- 索引 schema v2：`docs` 表包含 `case_id`、`attempt_id`、`case_refs` 列；`search.meta.json` 的 `schemaVersion=2`，旧索引判为不可用并提示/重建。
- `scope={caseId,attemptId,blank,allAttempts}`：
  - attempt/note 文档：无 scope 不返回；有 scope 时要求同 case，且同 attempt（或普通尝试的 allAttempts）；空白只允许自身。
  - case/attachment 文档：空白仅允许 own case；普通不限制题目（共享元数据/附件）。
  - knowledge/reference 文档：空白要求 `case_refs` 为空；普通不限制。
  - 过滤在 SQL 行映射后（JS）及 JS 扫描路径均执行；结果中的 `scope` 字段回显，便于验证。
- 只读搜索：`search --readonly`（CLI 全局 `--readonly`）在索引缺失/过期/schema 旧时使用内存 `collectDocs` 扫描；不创建/改写 `index/search.sqlite`、`index/search.meta.json`。若索引新鲜则只读打开 sqlite，仍不写。
- 未合并分支：收集文档时 findings/evidence/notes/timeline 均按主范围过滤；分支会话笔记带 `branch` 且不进主范围。
- `runtime-data/experience.md` 不在索引中；无 `caseRefs` 的通用知识/参考/Wiki 在空白尝试仍可见（通用安全知识，不含旧题目记录）。与题绑定的知识用 `caseRefs` 表达，空白的搜索/列表/题解/显示层过滤。

## 导出实现（默认隔离）

`writeup export` 仅复制当前尝试的白名单：

1. `<题名>_<尝试ID>.md`（尝试 writeup）；
2. `progress.json`、`progress.md`、`attempt.json`（主范围 notes）；`findings.json` 过滤为主范围；`timeline.jsonl` 仅 mainScopeTimeline；`sessions.json` 剔除 branch 会话；`case.json` 的 `attempts` 仅当前尝试、`defaultAttemptId` 指向当前尝试；
3. 主范围 notes 文件；主范围 findings 引用的来源文件；共享 `attachments`；写稿中出现的本地相对链接目标（如 scripts/evidence 文件）逐个复制；
4. `export-manifest.json` 声明 `scope: current-attempt-main-only` 与排除项；
5. 导出后执行相对链接检查返回 `linkCheck`；目标已存在非空需 `--force`；禁止导出到题目档案目录内部。

不包含：其他尝试目录/数据、未合并分支 findings/evidence/notes、branch 会话、未链接的 scripts、索引/备份/其他题目。

## 迁移（旧平铺 v1 → attempts/att-0001）

- 兼容读取：`listAttempts` 在无 attempts 布局时返回虚拟 `att-0001`，目录=题目根；所有读命令/检索/可视化/体检（无 --repair）不写盘、不迁移。
- 触发迁移：`re migrate`、`doctor --repair`、任意需要写布局的命令（progress/attach/note/evidence/finding/writeup/run/attempt/link 等）在锁内调用 `ensureAttemptsLayoutLocked`。
- 步骤（无损）：创建 `attempts/att-0001/{evidence,notes,scripts}` → 复制旧平铺文件/目录（progress/findings/timeline/sessions/writeup/notes/evidence/scripts）→ 链接共享 attachments → 写 `attempt.json`（notes 来自 `case.json.notes`，标 `legacy:true`）→ 原子写 `case.json`（schemaVersion 2、attempts、defaultAttemptId，删除 `notes`）→ 清理旧平铺副本。
- `case.json` 若只是缺 schemaVersion/attempts 元数据（attempts 目录已存在），只补元数据、不改尝试数据。

## 明确不能实现的隔离

- 操作系统/安全沙箱级隔离：Harness 文件/Shell/桥接工具按用户权限可读任意路径；工作区无法阻止模型主动读取旧档案绝对路径。强隔离需独立 workspace/用户/系统沙箱。
- 搜索缓存文件本身包含全工作区可索引文本（`index/search.sqlite`）；空白隔离是查询结果层强制，拥有文件系统权限者仍可直接读该缓存文件。
- Harness 内部会话日志不解析；空白评测要求用户真正新开会话（CLI 通过“会话未关联任何尝试”校验，但无法验证宿主 UI 中该会话是否曾人工贴入旧信息）。

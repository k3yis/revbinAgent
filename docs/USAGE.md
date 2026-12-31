# 使用说明

## 1. 开始

1. 打开 DeepSeek Harness。
2. 工作区选择器里添加解压/克隆后的 `revbin` 目录（工作区根），在其中新建会话；首次在新机器使用先运行 `node tools/setup.mjs --write --discover-tools`。
3. 直接用自然语言说话；`skills/` 下 20 个技能（原项目 19 个 + `tool-evolution`）可按需读取。不需要启动 Electron/服务/PM2，不需要记命令。

> 必须把 `revbin` 本身作为工作区打开（技能在仓库根 `skills/` 下）；打开它的父目录找不到这些技能。

## 2. 做题的典型流程（模型自动完成）

| 你说 | 模型实际做什么 |
|---|---|
| 「新建一道题『ez_vm』，比赛 2026 某杯，这两个附件放一起」 | `re case new` + `re attach add`（复制附件、sha256 去重、中文/同名安全）→ 题目 ID 与档案目录；当前会话自动关联 |
| 「先看看题目里都有什么」 | `re case open`（bridge 自动把相对路径锚到题目目录）→ `bridge call file_digest --arg dir=attachments` / `list_dir` / `detect-file-type` IPC |
| 「开始分析 / 用 IDA 看看 main」 | 加载 `ctf-dispatch`/`ctf-reverse-binary` 等技能 → `bridge call ida_open_file --arg path=...` → `ida_list_functions` / `ida_decompile` …（需已配置 IDA MCP/工具路径） |
| 「跑一下 Python 看看（解密/爆破）」 | `bridge call run_python --args-file -`（脚本经 stdin JSON 传入）；脚本与产物落在 `<题目>/scripts/`、`evidence/` |
| 「用 z3 解这组约束」 | `bridge call z3_solve --args-file -`（或 `schema z3_solve` 看参数）；本机 Python 已装 z3-solver |
| 「按这个契约本地验证一下」 | 把含 `[VERIFY]{...}[/VERIFY]` 的文本交给 `tools/verify.mjs run --text-file - --case <题目>`；生成 `scripts/verify-*.py` 并运行，解析 `[HIT]` |
| 「暂停，保存进度」 | `re progress set --status paused --interruption ...` + `progress add --completed/--question`；摘要写入 `progress.md` |
| 「继续昨天那道题」 | `re case list --sort recent`（默认含 active/paused/solved）定位 → `re case open` 关联当前会话（分支角色保留）→ 默认简洁摘要；细节用 `case resume --detail` 或 `progress show` |
| 「你刚才理解错了，密钥不是硬编码的」 | `re finding reject <旧> --reason ... --by user` 保留否定与纠正记录；必要时 `finding add --type UserCorrection` |
| 「这个结论的原始依据是什么」 | `finding show` + `evidence list` → 给出记录 ID、来源文件相对路径、位置/原文片段、sha256 |
| 「把这道题整理成详细学习笔记」 | `re writeup draft <题目> --style detailed`（6 种风格）；草稿只引用已有证据/事实/时间线 |
| 「导出到 <导出目录>」 | `re writeup export <题目> --to <目录> [--copy-evidence]`（只在用户明确给出目录时才执行） |
| 「画个时间线/关系图」 | `re viz timeline|graph|matrix|progress ... --html`（Markdown 表格 + 独立 SVG HTML） |
| 「之前记过类似知识点吗」 | `re search <词>`（索引含原 `app/wiki` 69 篇 + 知识库 + 题目） |
| 「新开个分支讨论另一种解释」 | 用 Harness 原生会话 fork；`re branch link ... --label ... --parent ...`；分支中新记录自动隔离，选定后 `branch merge` |

## 2.1 交互场景与写盘边界（第 2 轮）

- 纯讨论 / 只读查询：不初始化、不写盘（`case resume`、`case list`、`case current`、`finding/evidence/progress show`、`search`、`knowledge list/show`、`doctor` 无 `--repair`）。`case open` 会关联会话写盘，只用于历史恢复/正式流程。
- 正式记录：附件/证据/判断/进度/笔记；分支不直接改主档，合并选中纠正后才生效；上游被否定 → 依赖项待复核，`finding confirm` 复核。
- 复盘：`writeup draft` 按需；`writeup export --to <目录>` 生成**自包含档案**（复制整个题目档案，`progress.md`/`findings.json`/`timeline.jsonl`/`evidence`/`attachments` 相对链接全部有效，导出时自带链接检查）。
- 活跃档案唯一来源是根 `cases/`；`app/cases/` 是旧档案只读来源（`re case legacy` 查看、`re import legacy` 导入）。`progress.md` 是生成文件（`generated: true`），不要手改。

## 3. 工具配置（外部依赖）

原项目工具封装已全部可用，但 IDA/JEB/x64dbg/Frida/DIE/GoReSym/dnSpy/GDRE/apktool/jadx/Kali SSH/Burp MCP 等依赖本机安装与配置：

```powershell
node tools/bridge.mjs config get              # 查看全部（runtime-data/config.json）
node tools/bridge.mjs config set tools.ida "C:\Tools\IDA\ida64.exe"
node tools/bridge.mjs config set tools.diec "<工具目录>/diec.exe"
node tools/bridge.mjs config set mcp.ida "http://127.0.0.1:13337/mcp"
node tools/bridge.mjs paths
```

也可以直接让模型改（说「把 DIE 路径设成 …」）。未配置/未安装时工具会返回明确错误，模型会如实转告，不会假装成功。

本机已完成：`app/node_modules` 生产依赖（crypto-js/sm-crypto/ssh2）、Python `z3-solver`、`pycryptodome`、`capstone`。`node tools/bridge.mjs status` 可查看已登记/已加载/已配置/依赖状态；真实跑通清单见 `docs/STATUS.md`。其它 Python 包（PyCryptodome/angr/unicorn/capstone 等）与外部程序按需安装；用 `bridge call run_python` 可自行装包/验证。

## 4. 恢复、暂停与分支

- 所有状态在磁盘（`cases/`、`knowledge/`、`runtime-data/`）；关掉 Harness/重启/新会话后用 `case open`/`case resume` 找回。每道题可关联多会话。
- 运行中继续发消息走 Harness steering/队列，不等于停止；只有明确「停止/取消」才取消。用户说暂停时模型先落盘再回。
- 分支优先用 Harness 原生 fork；本层只记录分支会话元数据并隔离/合并记录。
- 异常中断：原子写保护 JSON；JSONL 截断尾行读取时跳过；`node tools/re.mjs doctor --repair` 清理过期锁、重建索引、刷新进度。

## 5. 常见问题

- **为什么命令里 JSON 参数总是解析失败？** Windows PowerShell 5.1 吞双引号。改用 `--arg key=value`；复杂 JSON 用 `@' ... '@ | node tools/bridge.mjs call <tool> --args-file -`。写法见 `tools/bridge.mjs` 头部用法与 `docs/BRIDGE-TOOLS.md`。
- **工具说 IDA/JEB/Frida 不可用？** 检查 `bridge config get` 与对应程序是否安装/启动（如 IDA MCP 端口 13337）。这不是桥接问题；`selftest` 的纯函数部分可用于确认桥接本身正常。
- **`bridge call` 的相对路径在哪？** 当前会话已 `case open` 时在题目档案目录（`cases/<比赛>/<题目>/`）；否则在工作区根。`--case`/`--case-dir`/`--workdir` 可指定。
- **旧 `app/cases` 里的题怎么继续？** `node tools/re.mjs import legacy app --apply --case-dir cases/re`（保留原记录/冲突）或直接用 `bridge` 指定路径分析；新流程建议用 `re case new`。
- **想用原 `wiki_search` 还是新搜索？** 都可以：`bridge call wiki_search --arg query=...` 走原加权检索；`re search <词>` 走统一索引（含 69 篇 wiki）。

## 6. 第三轮用法：多次尝试、空白评测、运行记录

- 查看旧题：`re case resume <题> [--attempt ID] [--detail]` / `re case review <题> [--attempt ID] [--detail]`（只读、不绑定会话）。
- 继续旧题：`re case open <题> [--attempt ID]`（绑定当前会话到现有尝试；不新建；分支角色保留）。
- 独立重做：新开会话后 `re attempt new <题> --mode redo --label <名> --session <新会话>`；旧尝试保留。
- 空白评测：新开会话后 `re attempt new <题> --mode blank --label <名> --session <新会话>`；只可见本尝试+共享附件/元数据+无 caseRefs 通用知识；跨题/跨尝试/改共享附件/重建索引/备份/体检/迁移被拒。
- 仅查尝试：`re search <词> --readonly`（严格只读不写索引）；`--attempt ID` 指定尝试；`--all-attempts` 同题全部尝试（空白禁止）。
- 生命周期：`re run start <题> --note ..` → `re run event <题> --type tool --summary ..` → `re run end <题> --reason user-stop|user-pause|model-error|tool-error|context-limit|budget-exhausted|unknown [--error ..]`；`run list/show`；无依据原因落 unknown 并保留原文。
- 迁移：`re migrate`（无损；旧平铺→attempts/att-0001）；`re doctor` 只读检查，`--repair` 才迁移/刷新/重建/关闭遗留运行。
- 隔离与导出规则详见 [ATTEMPTS-ISOLATION.md](ATTEMPTS-ISOLATION.md)、[RUN-LIFECYCLE.md](RUN-LIFECYCLE.md)、[ROUND3-REPORT.md](ROUND3-REPORT.md)。
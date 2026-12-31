# 可移植性与新机器自适应

目标：把工作区复制/打包给另一台电脑（Windows / Linux / macOS）后，接收方的 DeepSeek 只运行少量命令即可完成自适应，不需要知道原作者电脑的任何盘符/用户名/绝对路径。

## 1. 入口

| 命令 | 作用 |
|---|---|
| `node tools/setup.mjs [--json]` | 只读自检：Node/Python/依赖/技能/Wiki/模板/工具探测/本机路径/个人数据卫生；输出可操作提示 |
| `node tools/setup.mjs --write` | 初始化工作区目录/配置/偏好；修复 `runtime-data/config.json` 中不属于当前工作区的 `platform.downloadDir` |
| `node tools/setup.mjs --write --discover-tools` | 额外把 PATH/环境变量发现的工具填入 `tools.*` 的空值（不覆盖已有配置） |
| `node tools/setup.mjs --write --prune-missing` | 清除指向不存在文件的旧机器 `tools.*` 路径（先报告，再清） |
| `node tools/setup.mjs --install-deps` | 缺少 `app/node_modules` 时运行 `npm install --omit=dev` |
| `node tools/package.mjs [--zip]` | 生成默认排除个人数据的便携包目录/zip |

`setup.mjs` 不要求是管理员，不会删除任何题目/备份；不加 `--write` 时为零写入。

## 2. 跨平台策略

- **工作区根**：`tools/*.mjs` 以脚本自身位置定位根（`tools/..`），可用环境变量 `CTF_WORKSPACE_ROOT` / `RE_WORKSPACE_HOME` 覆盖；`app/` 以 `CTF_APP_ROOT` 或 `../app` 定位；运行时配置在 `CTF_USER_DATA` 或 `runtime-data/`。目录可以整体改名/移动。
- **Python**：`tools/lib/python-detect.cjs` 按 `CTF_PYTHON`/`RE_PYTHON`/`PYTHON` → Windows(`python`,`python3`,`py -3`) → Unix(`python3`,`python`) 探测；`verify.mjs` 直接使用探测结果；桥接在加载原 main.js 前包装 `child_process` 的 `python` 调用（不改原项目源码），因此原工具的 `run_python` 在只有 `python3` 的 Linux/macOS 上也能工作。未找到 Python 时给出明确错误与提示。
- **Node**：推荐 >=22.5（`node:sqlite` FTS5 trigram）；更旧版本时索引自动回退 JS 全文扫描，工作区读写/隔离/运行记录不受影响。无需 root 依赖。
- **app 依赖**：`app/node_modules` 是纯 JS（无 `.node` 原生文件），可随便携包携带；也可用 `cd app && npm install --omit=dev` 重建。`--no-node-modules` 可生成不带依赖的小包。
- **配置**：`config/config.json` 默认全相对路径；`runtime-data/config.json` 是原 app 的机器配置（凭据/工具路径/下载目录），**不随便携包分发**；`setup --write` 在新机器上创建/修复它。工具路径可由 `bridge config set` 或环境变量配置（`IDA_PATH`、`IDA64_PATH`、`DIE_PATH`、`DIEC_PATH`、`JEB_PATH`、`JADX_PATH`、`X64DBG_PATH`、`UPX_PATH`、`APKTOOL_PATH`、`GORESYM_PATH`、`DNSPY_PATH`、`GDRE_TOOLS_PATH`、`BURP_PATH` 等）。
- **路径分隔符**：工作区代码使用 `node:path`；数据里的附件相对路径统一以 `/` 保存/比较；测试使用临时目录与 `os.tmpdir()`。
- **目录联接**：各尝试的 `attachments` 用目录联接（Windows junction / Unix symlink）指向题目共享附件；创建失败时不阻断，但尝试内 `attachments/...` 相对路径可能不可用（可用题目根附件路径）。
- **原项目的 Windows 偏向**：IDA/JEB/x64dbg/adb/Frida/Kali/Voice 等外部工具集成来自原项目，部分调用/默认探测面向 Windows（如 adb/x64dbg/IDA 可执行路径）；在 Linux/macOS 上核心工作区、Wiki、密码/脚本/文件工具、验证闭环可用；外部工具需按本机安装方式配置（必要时由接收方 AI 调整 `runtime-data/config.json` 的工具路径/环境变量）。`app/` 源码除无头导出与 Python 探测包装外保持原样，便于需要时继续适配。
- **Skills**：`skills/`（20 个技能，每个技能一个目录含 `SKILL.md`）必须随包保留。

## 3. 便携包内容（`tools/package.mjs`）

默认包含：`tools/`、`docs/`（部分，见下）、`skills/`、`templates/`、`wiki/`、`electron/`、`src/`、`assets/`、`config/config.json`、`README.md`、`README.original.md`（上游 README 原文）、`LICENSE`、`package.json`、`package-lock.json`、`.gitignore`、本说明，以及 `PORTABLE-MANIFEST.json`。

默认排除（个人/本机/可重建）：`cases/`（除非 `--include-cases`）、`runtime-data/`（除非 `--include-runtime`；含 experience.md、日志、本机 config）、`backups/`、`index/`、`exports/`、`preferences/`、`references/`、`scan/`、`misc/`、`mcp-harness/`、`dist/`、`node_modules/`、`.git/`、`.dsh/`、`.env`、`config/secrets.json`、`private/`，以及私有文档（`docs/PROJECT-FRAMEWORK.md`、`docs/CHANGELOG-ARCHIVE.md`、`docs/CONSTRAINT-*.md`）、`solved-challenges.json`、`skipped-challenges.json`、`_last_run.py`、`_runs.md`、`assets/screenshots/main-ui.png`。不跟随目录联接。

## 4. 接收方自适应的实际命令序列（给 DeepSeek）

```powershell
cd <解压后的工作区目录>
node tools/setup.mjs --write --discover-tools
# 若输出提示 app 依赖缺失：
node tools/setup.mjs --write --install-deps
# 验证：
node tools/bridge.mjs selftest
node tools/bridge.mjs status
# 打开 DeepSeek Harness 工作区到本目录，新开会话，先让它读 README.md 与 docs/USAGE.md
```

- 外部工具按需：`node tools/setup.mjs --json` 会列出 PATH 可发现的工具与缺失提示；也可让接收方 DeepSeek 根据本机安装位置执行 `node tools/bridge.mjs config set tools.<key> "<路径>"` 并实测对应工具（`selftest` 只证明无头加载，不等于外部工具可用）。
- 若换平台后 `app/node_modules` 有问题：`rm -rf app/node_modules && cd app && npm install --omit=dev`。

## 5. 已验证与限制

- 已在 Windows + Node 24 + Python 3.14 上验证 `setup.mjs`、`package.mjs`、便携包内测试、桥接 selftest 与无头 Python 映射逻辑；Linux/macOS 的代码路径通过 `python3` 探测/相对路径/无 Windows 专属调用（工具层）支持，但未在真实 Linux/macOS 机器跑全量测试。
- 原项目中依赖 Windows 的外部工具（IDA/JEB/x64dbg/Nox/adb 等）在非 Windows 上可能不可用，属原项目能力边界；工作区会明确报错，不会假装成功。
- 隔离是数据层强制而非 OS 沙箱（详见 `ATTEMPTS-ISOLATION.md`）。
- Harness 内部会话日志不解析；运行结束原因需显式记录（详见 `RUN-LIFECYCLE.md`）。

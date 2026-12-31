# 配置说明

## 1. 两套配置

| 配置 | 位置 | 内容 | 修改方式 |
|---|---|---|---|
| 工作区层配置（新） | `config/config.json` | `paths.wikiDir/skillsDir`、检索、题解默认风格、备份保留（预留）、workspaceName | `node tools/re.mjs config show/set` 或编辑 |
| 原项目配置（沿用） | `runtime-data/config.json` | `tools.*`（IDA/JEB/x64dbg/DIE/…）、MCP 端点、Kali/WSL/SSH、adb/frida、web 端口、`cases.keep/archiveKeep`（新流程不触发删除）等 | `node tools/bridge.mjs config get/set <键> <值>` 或编辑 |

- `runtime-data/config.json` 首次无头加载时由原 `main.js` 的 `loadConfig()` 用 `DEFAULT_CONFIG` 生成；原 `config.redacted.json` / 备份文件未改。
- `runtime-data/config.json` 含机器相关路径/端点/口令（Kali sshPass 等），已加入 `.gitignore`，不要提交。
- 原始 `config.redacted.json` 中的工具路径来自旧机器（绝对路径示例），未自动合并进新 `config.json`；请按本机实际路径设置（可用 `node tools/setup.mjs --write --discover-tools` 辅助发现，或 `bridge config set tools.<名称> "<路径>"`）。

## 2. 工作区层 config.json 字段

| 键 | 默认 | 说明 |
|---|---|---|
| `schemaVersion` | `1` | 配置版本 |
| `workspaceName` | `RevBin-Workspace` | 显示名 |
| `language` | `zh-CN` | 语言标记 |
| `paths.wikiDir` | `wiki` | Wiki 目录（检索索引与备份会包含） |
| `paths.skillsDir` | `skills` | 技能目录（每个技能一个子目录，内含 `SKILL.md`） |
| `cases.defaultStatus` | `active` | 新题默认状态 |
| `cases.defaultCompetition` | `未分类` | 未指定比赛 |
| `search.engine` | `sqlite` | 优先 SQLite FTS5；失败/短查询回退 JS |
| `search.maxBodyBytes` | `262144` | 单文档入索引正文上限 |
| `search.maxResults` | `50` | 预留 |
| `writeup.defaultStyle` | `short` | short/detailed/contest/review/knowledge/handoff |
| `writeup.vaultPath` | `""` | 仅记录，不会自动写入；导出仍需 `--to` |
| `backup.retain` | `30` | 预留，不自动删除备份 |

## 3. 环境变量

| 变量 | 作用 |
|---|---|
| `DSH_SESSION_ID` | Harness 会话 ID；`re` 关联多会话、`bridge` 自动定位当前题目的档案目录 |
| `RE_WORKSPACE_HOME` / `re --root <目录>` | 工作区根（默认 `tools/..`） |
| `CTF_WORKSPACE_ROOT` | `bridge.mjs` / `verify.mjs` 使用的工作区根（默认 `tools/..`） |
| `CTF_APP_ROOT` | 原项目 `app` 目录（默认 `<工作区>/app`） |
| `CTF_USER_DATA` / `RE_USER_DATA` | 原项目 userData 目录（默认 `<工作区>/runtime-data`；测试用临时目录隔离） |
| `CTF_PY_TIMEOUT_MS` | 原 `run_python` 超时（默认 300000，钳制 1s–30min） |
| `RE_DEBUG` | 打印 CLI 错误堆栈 |

## 4. 原项目配置键（常用）

```text
tools.ida, tools.ida64, tools.die, tools.diec, tools.jeb, tools.jadx, tools.pycdc, tools.pycdas,
tools.gdre_tools, tools.dnspy, tools.goresym, tools.x64dbg, tools.upx, tools.apktool, tools.apkckgj,
tools.vscode, tools.jebMcpPy, tools.burp, tools.nox_adb
emulator.adb_port(62025), emulator.frida_port(27042), emulator.nox_path, emulator.nox_instance
web.proxy_port(8080), web.browser_path, web.debug_port(9223)
mcp.ida(http://127.0.0.1:13337/mcp), mcp.jebMcp(16161), mcp.burp(9876), mcp.browser, mcp.ctf2, mcp.ctf2Token
x64dbg.host/port(27042)/token/timeoutMs
kali.transport(auto|wsl|ssh), kali.wslDistro, kali.sshHost/Port/User/Pass
claude.*（原 AI 循环，DSH 不使用；不需配置）
cases.keep/archiveKeep（新流程不触发自动删除）
```

设置示例：

```powershell
node tools/bridge.mjs config set tools.ida "C:\Tools\IDA\ida64.exe"
node tools/bridge.mjs config set tools.diec "<工具目录>/diec.exe"
node tools/bridge.mjs config set mcp.ida "http://127.0.0.1:13337/mcp"
node tools/bridge.mjs config set kali.sshHost "192.168.1.10"
```

## 5. 依赖说明

- Node 生产依赖已装入 `app/node_modules`（crypto-js、sm-crypto、ssh2 及传递包）；`app/node_modules` 已 gitignore。
- Python：系统 `python`（本机 3.14）已装 `z3-solver`、`pycryptodome` 4.4.0、`capstone` 5.0.9；`angr` 等按需 `python -m pip install ...`。`run_python` 用 `python` 命令（PATH 中的 Python）。
- 外部工具：IDA/JEB/x64dbg/Frida/DIE/GoReSym/dnSpy/GDRE/apktool/jadx/Kali/WSL/Burp 由用户安装并配置路径/端点；`node tools/bridge.mjs selftest` 只验证无头桥接与纯函数能力。
- 凭据隔离：不继承原项目账号/API Key；`runtime-data/config.json`、`config/secrets.json`、`private/`、`preferences/private.md`、`.env` 均在 `.gitignore`。

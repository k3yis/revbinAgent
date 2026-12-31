# 已知问题与后续优化建议（第 2 轮）

## 1. 已知限制（第 2 轮后仍存在）

> 第 2 轮已修复的 12 项问题（分支角色/时间线泄漏/分支否定越权/摘录校验/basis 约束/待复核传播/并发笔记/附件回滚/查询写入/活动排序/Skill 默认查询/导出链接）不再列为限制，详见 ROUND2-REPORT.md。

1. **外部工具依赖仍需环境**：69 个工具/86 个 IPC 全部可分发调用，但 IDA/JEB/Burp MCP、x64dbg、Frida、adb、Kali/WSL/SSH、DIE、GoReSym、dnSpy、GDRE_tools、apktool、jadx、angr、PyCryptodome、Python capstone 等需要本机安装并配置 `runtime-data/config.json`（本机当前工具路径为空）。原 `config.redacted.json` 的旧机器路径没有自动合并；请用 `bridge config set` 设置。
2. **GUI 专属通道在无头下不可用**：`select-file`/`save-file`/`open-external`/`minimize-window`/`maximize-window`/`close-window`/`quit-app`/`drive-app-ui` 等是空操作/取消；不用于任务（选文件用 `re attach add` 或直接路径）。`open-external` 仍会尝试用系统浏览器打开，但不应依赖。
3. **原渲染层自动化流水线未逐个移植**：`autoAnalyze`、`autoSolveFlag`、`autoFridaStage`、自动题解队列、经验自动收割由 Harness 代理按技能编排替代；底层工具、技能与 `[VERIFY]` 脚本全部可用。`runHypotheses` 的自动枚举未封装成 CLI（可用 `verify.mjs extract` 看候选 + 自行 run_python 验证）。
4. **Windows PowerShell 5.1 吞引号**：内联 JSON 参数会被破坏；必须用 `--arg key=value` 或 `--args-file -`（here-string 管道）/`--args-b64`。技能与 AGENTS 已写明；模型若误用会收到明确报错。
5. **无头 shim 只覆盖 main.js 实际用到的 Electron API**：本机实测加载/自检/代表性工具通过；若未来原代码新增 `nativeImage`/`Tray`/`screen` 等 GUI 调用可能需补 shim 桩。
6. **`run_python` 依赖 PATH 的 `python`**：本机 Python 3.14；已装 z3-solver、pycryptodome 4.4.0、capstone 5.0.9；angr、unicorn 未装。`blob_decrypt` 的 Node `capstone` 未装时按原代码降级为启发式。`run_python` 未关联题目时会把 `_last_run.py/_runs.md` 写到工作区根（先 `case open` 可避免）。
7. **旧 `app/cases` 与新 `cases/` 双轨**：旧案例保留原格式，新流程用根 `cases/`；`import legacy` 可迁移单个旧案例。原 `case-init` IPC 仍写 `app/cases`（不自动进入新档案层），建议用 `re case new`。
8. **摘录校验是精确连续子串**：源文件换行符不同或引文中省略内容会被拒绝，需给出真实连续原文。
9. **导出为整目录复制**：大档案导出体积大；`--force` 只覆盖同名文件，不删除目标多余文件；禁止导出到档案目录内部。
10. **`claude-chat` 旧 AI 循环仍在桥接中**：未使用；不继承原 API Key；如需完全去除可后续删（不影响工具）。
9. **技能只以 `skills/` 为准**：仓库不再附带 Harness 项目级插件目录（原 `.dsh/skills`），`re-workspace` 总规范随之移除；若你在 Harness 用户级另装了同名技能，以本仓库 `skills/` 目录内容为参考，避免两份描述不一致。
10. **每次 bridge 调用重新加载 main.js**：约 100–500ms 启动开销；适合交互式单次工具调用，不适合数百次/秒的批处理（可后续加常驻 server/批量模式）。
11. **协作式写锁的边界**：外部编辑器手改同一文件仍可能冲突；进程在附件复制中途被强杀可能残留 `.tmp-*` 文件（doctor 提示未登记附件，但不自动清理）。
12. **原 `app/electron/main.js` 有 24 行导出追加**：这是唯一业务文件改动；如需移除，删掉文件末尾
    `// ===== DeepSeek Harness headless bridge exports` 起的导出块即可。
12. **MCP 端点/CTF² 平台**：原配置地址来自旧网络环境（如 `ctf2.dasctf.com`），未验证可达；需用户按实际配置。
13. **测试未覆盖外部工具**：仅验证无头桥接分发与纯函数工具；IDA/JEB/x64dbg/Frida/Kali 等未在本机实际跑通（缺安装）。
14. **原项目 153 个测试未运行**（依赖 Electron/本地工具链与源码字符串断言）。

## 2. 后续建议

- **常驻桥接 server / MCP 暴露**：把 69 个工具注册成 Harness 原生工具/MCP（结构化参数），比 shell JSON 更省 token、更快；当前 CLI 协议可复用。
- **补齐自动化编排**：把原 `autoAnalyze`/`runHypotheses` 的确定性部分封装为 `re auto`/`verify enum`；保留“模型按技能决定”的灵活性。
- **统一旧 `app/cases`**：为旧案例提供批量导入/同步；淘汰 `case-init` 双轨。
- **依赖自检**：`bridge doctor` 检查各外部工具路径/端点/可达性并提示缺什么。
- **原 `tool-result`/`agent-runtime` 的截断与恢复**：桥接已直接输出；对话超长时由 Harness 压缩处理；可选在 bridge 侧加头部/尾部预览落盘。
- **安全加固**：为 `bridge call` 增加工作区/题目作用域白名单（当前沿用原 `writeFile` 的 allowed roots + 敏感路径保护）。

## 第三轮后仍然存在 / 明确边界

- 空白评测隔离是数据层强制（目录分离、搜索/知识/视图/导出/bridge 上下文），不是 OS 安全沙箱：Harness 文件/Shell/工具仍可按宿主权限读取任意路径；强隔离需独立工作区/系统沙箱。
- 搜索缓存 `index/search.sqlite` 是全局缓存（查询层过滤空白/尝试越权结果）；有文件系统权限者可直接读缓存文件。
- 运行结束原因不能从 Harness 自动获取（用户停止/暂停、模型/工具异常、上下文/预算）；工作区只记录显式 `run end --reason`，无依据一律 unknown；不解析宿主 zstd 会话日志。
- bridge/verify 调用不会自动创建/结束 run；`lastEffectiveEvent` 基于尝试时间线与 run event，不等于每个模型/工具事件。
- 共享附件是题目级；空白尝试可读共享附件但不能修改；`attempts/<id>/attachments` 依赖目录联接（junction/symlink），平台不支持时尝试内相对路径不可用。
- 旧平铺结构只读兼容；写入/迁移会改变布局（无损，备份见 backups/）；旧平铺虚拟尝试的 `attempt list` 标 legacy。
- 空白会话禁止 doctor/backup/migrate/import/index rebuild/attach add/case legacy/跨题 viz 等管理命令。
- 外部工具未配置/未实测的问题仍未解决（见 STATUS.md）。

## 第四轮（可移植性）已知边界

- 已在 Windows + Node 24 + Python 3.14 实测 setup/package/包内全量测试；Linux/macOS 的探测与路径逻辑已实现但未在真实机器跑全量测试。
- 原项目外部工具（IDA/JEB/x64dbg/Nox/adb/Frida 等）集成偏 Windows；非 Windows 上需按本机安装/配置（或跳过对应工具），核心工作区、Wiki、纯 JS/Python 工具、验证闭环可用。
- `app/electron/main.js` 等原项目源码中仍保留少量旧机器路径注释/自动探测回退（如 GoReSym/x64dbg 扫描根），`app/docs` 与 `app/cases` 已默认不进入便携包；需要改默认探测时让接收方 DeepSeek 按本机调整配置（config/runtime 环境变量）或源码。
- 便携包默认不携带个人 `cases/`、`runtime-data/`、`backups/` 等；若要携带自己的题库用 `--include-cases`（会包含解题记录，注意隐私）。
- 手动压缩整个目录（不用 `package.mjs`）时务必排除上述目录；`skills/` 与 `templates/` 必须保留，否则接收方缺技能与题解模板。
- 目录联接（attachments）在 Windows junction / Unix symlink 可用；若目标文件系统不支持，尝试内相对 `attachments/...` 不可用。
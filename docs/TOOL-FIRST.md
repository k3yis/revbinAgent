# 工具优先 / 技能闸（TOOL-FIRST）

> 解决"模型不调用已有工具、非要用 run_python 手搓一遍"的问题。
> 代码入口：`src/js/app.js` 的 `buildSystemPrompt()`（提示侧）+ `electron/handroll-guard.js`
> + `electron/main.js` 的 Tool-Use 循环（运行时侧）。

## 1. 症状与根因（实测，RE1-app-debug）

一轮带 `libhappymobile.so` 的 APK 题里：`ida_*` 调用 **0 次**、`read_skill` 命中 **0 次**，
十几轮全在 `run_python` 里手写 ELF/字节码解析。根因不是"没有能力"，而是三处提示/判据失衡：

| # | 根因 | 位置 |
|---|---|---|
| 1 | `mcpStatus.ida` 默认 `false` → 系统提示写 `IDA MCP：未连接` → 模型据此**断定本机没有 IDA** | `buildSystemPrompt()` 工具状态段 |
| 2 | "APK 含 `lib/*.so` → 必须打 native" 只写在 `toolUseDeepSolve()` 的 deepPrompt 里（普通对话路径看不到） | `app.js` deepPrompt |
| 3 | 没有"先调专用工具、不许手搓"的 system 级约束；技能索引只列 name+description，"建议读"没人执行 | `buildSystemPrompt()` |
| 4 | 提示里写着"本机已装 python，含 z3、androguard"，但 **androguard 实际未装** → 模型按提示写 `import androguard` 撞 ImportError | `buildSystemPrompt()` 工具使用约定 |

## 2. 修法（提示侧，`buildSystemPrompt`）

新增两段常量并注入（每轮都在，不依赖 deepPrompt、不依赖模型自觉）：

- `TOOL_FIRST_RULES`：**工具对照表**（做什么 → 用哪个工具）+ "同一件事有专用工具就必须先调它" +
  "写 `import unicorn/capstone/lief/z3/androguard` 前先停一下"。
- `MOBILE_RULES`：**"第一步先 read_skill"** 硬闸（APK → ctf-reverse-android；带 so → ctf-mobile-re；
  动调 → ctf-frida-dynamic；反调试 → ctf-antidebug）+ **"APK 带 `lib/*.so` 必须打 native 层"** +
  so.py / emu_run.py 的绝对路径用法 + Frida 脚本库位置与"utils.js 要拼在前面"。
- 工具状态段改写：`IDA / JEB` 两条例外——**未连接 ≠ 不可用**（`ida_open_file` 走
  `ensureIdaProcessForTool` 自动拉起，JEB 自动拉起），只有拿到"未配路径/拉起失败/端口仍不通"
  才判不可用。**提示里不再出现"未连接就先去问用户"对这两条通道的误导。**
- 去掉 androguard 的谎报，改成实际装的包（z3/capstone/unicorn/keystone/pyelftools/lief）。
- deepPrompt 里"IDA MCP 未连接时，用 run_python 配 capstone/pefile 手工解析"改成
  "IDA 拉起失败时先退 so.py / elf_anomaly / emu_trace，只有都不适用才手写"。

## 3. 修法（运行时侧，`main.js` 循环）

单靠提示词不够（模型会忽略），所以有两道**确定性**闸，都走既有接线口径：
**并进同一条 tool_result / 一条 user 消息，不另造 `tool_use_id`**（否则回放会 400）。

### 3.1 工具优先闸（hand-roll guard）

`electron/handroll-guard.js`：`detectHandRoll(script)` 按 8 条硬特征（`import unicorn` /
`capstone` / `lief`·`elftools`·`pefile` / `z3` / `angr` / `frida` / `androguard` / `Crypto.Cipher`）
判断"这段脚本是不是在重造已有工具"，`handRollHint()` 给出"改用哪个工具 + 为什么"。

- 只在 `run_python` **成功**分支执行；提示追加在结果文本尾部（`[工具优先提示] …`）。
- 同一规则一次求解只提示一次（`handRollHinted` Set）——不刷屏。
- 短脚本（< 40 字符）不算手搓；纯数据处理脚本（`struct` 解包那类）不命中——不做泛判。

### 3.2 技能闸（skill gate）

第 2 轮起，若"题目带 APK/.so 特征（`isMobileTask`）且整个会话 `read_skill`/`wiki_read` 命中 0 次"，
注入一条明确催读消息（只催一次）：点名 `ctf-reverse-android` / `ctf-mobile-re` /
`ctf-frida-dynamic` / `ctf-antidebug`，并同时复述"先调专用工具 + 未连接≠不可用"。

### 3.3 IDA 后台预热（P0，`idaPrewarm`）

第二轮实测又炸了一次：同一类题（`libhappymobile.so`）整轮 `ida_*` 仍是 **0 次**（36 次 `run_python`），
因为模型在自己的思考里写下"`ida_open_file` 需要 90s+…时间紧（墙钟快没）"就**主动放弃**了；
UI 上的 IDA 状态点也从未亮过（只有界面按钮 / 自动分析流程才会走 `launchTool('ida')`）。
根因两条：① `ensureIdaProcessForTool` 只在 `ida_open_file` 内部才被触发 —— 模型不调它就永远没人拉起；
② `state.mcpStatus.ida=false` 渲染成"未连接"，模型读成"本机没有 IDA"。

修法（主进程驱动，不指望模型下决心）：

- **`startIdaPrewarm(filePath)`**（`electron/main.js`，`idaPrewarm` 状态机 `idle/starting/ready/failed`）：
  只对原生二进制（`.so|dll|exe|sys|elf|dylib|drv|ocx|node|o|bin`）预热；复用 `idaReloadAndWait`
  同一条路径（拉起 → `open_file` → 等自动分析），`newDatabase:false` 保留旧 `.i64`。
- **`maybePrewarmIdaForRequest(systemPrompt)`**：`claudeChatWithTools` 一进来（工具循环之前）就调，
  目标路径取自系统提示里的 `- 文件路径：<abs>`（`targetPathFromSystemPrompt`）。不 await、不阻塞本轮。
  同一文件预热失败后 **5 分钟冷却**，避免每轮请求都去捅一次 IDA。
- **`awaitIdaPrewarmIfStarting()`**：`executeToolCall` 里凡是 `^ida_` 的工具先等预热落地 —— 
  否则第一次 `ida_decompile` 拿到 `ECONNREFUSED`，模型又判定"IDA 不可用"转头手搓。
- **`idaPrewarmReadyLines(p, wantNewDb)`**：预热已完成且同一文件 → `ida_open_file` 直接短路
  （不再让模型等一遍 `open_file` + 自动分析；`new_database:true` 时不短路）。
- **不记模型账**：预热等待在工具循环开头加回 `DEADLINE_AT`（上限 180s，且不越过 `DEADLINE_HARD`）——
  "拉 IDA 的钱由系统出"。这是针对"墙钟不够所以跳过 ida_*"的直接对策。
- **点亮状态点**：预热结果推 `webContents.send('ida-prewarm')` → `preload.onIdaPrewarm` →
  `app.js` `setMcpStatus('ida', ...)` + `state.idaPrewarm`，于是下一轮系统提示真的写
  `IDA MCP：已连接〔预热就绪…〕`；预热中会标"后台预热中，可直接调 `ida_*`，系统会替你等到就绪"。
- **提示侧补一条硬约束**：`TOOL_FIRST_RULES` 明写"**不要用「IDA 拉起要等 90s+ / 墙钟不够」当理由跳过
  `ida_*`**"（复现模型原话），并说明预热是主进程后台做的、等待不计入墙钟。
- **替代路线表**：`tool-alternatives.js` 的 `ida-static` 规则改成"先确认目标已载入（`ida_open_file`
  会自动拉起，预热通常已做好），仍不通再换 `func_probe`/`diec_scan`"；`jeb` 规则把 `.so` 指回
  `ida_open_file` / `ida_decompile`（而不是教模型去手写解析）。

## 4. 怎么验证

手工看提示词：启动应用后让 AI 走一轮普通对话，检查请求里的 system 段含
`## 工具优先：先查专用工具，别手搓（硬约束）` 与 `## 移动端 / APK 专项（硬约束）`。

手工看预热（端到端）：选一个原生二进制（如 `libhappymobile.so`）→ 发一句话触发 AI 请求 →
1) 控制台应出现 `[IDA prewarm] 开始后台预热：…`，IDA 进程被拉起（端口 13337 开始监听）；
2) 预热完成时控制台 `[IDA prewarm] IDA 后台预热完成（Ns）…`，同时**界面 IDA 状态点变绿**；
3) 该轮工具调用统计里应出现 `ida_open_file` / `ida_decompile`（不再是 0 次 `ida_*`）；
4) 下一轮系统提示的 `## 工具状态` 里 `IDA MCP：已连接〔预热就绪…〕`。
注意：`.apk` / `.py` 这类非原生目标**不会**预热（避免白开 IDA 1–2 分钟）。

## 5. 移植自 MobileRE-Skill 的部分（配套）

- `skills/ctf-mobile-re/SKILL.md`（13 KB，read_skill 一次读完）
- `wiki/mobile/*.md`（11 篇 MobileRE 手册原文 + `README.md` 索引 + 本仓版 `native-so-pipeline.md`，共 13 篇）
- `tools/mobile/`：`so.py` `emu_run.py` `emu_setup.py` `uniharness.py` `unpack.py`
  `dex_rebuilder.py` `dex_dedupe.py` `frida_run.py` `so_ledger.py` `probe_layout.py`
  `fix_elf.py` `fix_axml.py` `ptr_table.py` `trace_recon.py` `device_ui.py` `fsmon_run.py`
  `check-anti-inject.py` `check_registry.py` `emu_boot.py`（+ 它生成的 `mumu_launch.bat`）
  + `frida_scripts/`（46 个模块）
- `emu_boot.py` 是「模拟器前提」的确定性补齐：`status` / `write-config`（写
  `tools.nox_adb` + `emulator.adb_port` + `emulator.nox_path`）/ `boot`（MuMuManager
  `control --vmindex N launch` 后轮询 `adb connect 127.0.0.1:<host_port>`）/ `frida-server`
  （`--download` 取同版本、`--start-only` 直接用设备上那份、`--start` 顺带 forward + `frida-ps` 自检）。
  MuMu NX 没有 `Nox.exe`、也不认 `-clone:` 参数，所以 `emulator.nox_path` 指向生成的 `.bat`
  （`run-tool-args` 对 `.bat` 走 `cmd /s /c`，多余参数被忽略），否则 GUI 的「一键就绪」只会空转。
- **未移植**（有意）：`vmp.py`、`cipher_lab.py`、`tools/ghidra/*.java`（本仓是 IDA 路线）、
  `.kilo/` 下的二进制 dumper（`mem-dex-dumper` 等，平台相关）。
- MobileRE 原文假设（root + `su -c` + frida 8888 + Ghidra MCP）与本次不同，已在
  `skills/ctf-mobile-re/SKILL.md` §5.2 / §7 写明改法（本机 27042、`ida_*`、拼 `utils.js`）。

## 6. 长线多轮：空轮拦截 + 未解出不静默（2026-12-25）

**症状（实测，RE1-app-debug 长线多轮）**：难题要跑几十轮工具，用户每轮都得手打「继续」。
某轮 `tool_result` 回来后模型**只回了思考块**（无正文、无工具调用），旧代码走到

```js
return { success: true, text: response.text || '分析完成，但没有返回文本内容' };
```

界面/日志写成「分析完成」，日志面板停在 `判断: 分析完…` + `没有返回文本内容`（黄色"判断"行），
既不提示"未解出"也不续跑 —— 用户以为还在算，翻日志才发现早就停了。

**根因两条**：

| # | 根因 | 位置 |
|---|---|---|
| 1 | 空轮（无正文无工具调用）被当成**正常结束**，还谎报"分析完成" | `electron/main.js` 工具循环两个 return |
| 2 | 渲染层对"这轮没解出"**没有任何反应**：`hitIterationLimit` 只有主进程发、渲染层从不读；聊天路径只在用户手打「继续」时才继续 | `src/js/app.js` `callClaudeAPI()` |

**修法（主进程）**：

- 新增 `emptyNudgeCount`（额度 2，与四层催促分开计）。空轮先**催促重发**：
  注入一条点明"上一轮没有任何可见正文也没调工具，等于整轮白跑"的 user 消息（assistant 块仍走
  `assistantBlocksForHistory(response)` 保 thinking 回传；块为空时补占位块，防连续两条 user → 400），
  闸日志 `[Tool Use] 空轮拦截：…（第 N 次）`。
- 催过仍为空 → 如实回报 `{ needsContinue: true, emptyRound: true }`，文案改为
  "⚠️ 本轮没有产出任何内容…**不算完成**，回一句「继续」接着上一轮做"。
- 另两处"什么都没产出却写完成"的兜底文案一并改掉：max_tokens 截断无正文（带
  `needsContinue/emptyRound`）、轮次耗尽无正文（"轮次用尽…不算完成" + 交接单）。

**修法（渲染层）**：

- `chatRoundVerdict(text, result)`（纯函数，供单测抽取）判 `hasFlag / hasContract / statedBlocker /
  empty / hitCap / unfinished`；`unfinished = 无 [FLAG] 且（空轮 | hitIterationLimit | 既无契约也无卡点）`。
- `callClaudeAPI(userMessage, autoDepth)`：成功且**没解出**时
  - **前提闸**：这一轮真的跑过工具（`claudeToolEventCount` 前后快照差值 `roundUsedTools`）——
    普通问答（问一句"这函数干什么"）本来就没有 `[FLAG]`，不加此闸会把闲聊也当"未解出"并自动续跑。
  - `unfinished` 且 `autoDepth < AUTO_CONTINUE_MAX(3)` 且用户没点停止 → 自动补发「继续」
    （写进 `chatHistory`，与手打同一条路径；`⏩ 自动继续 n/3` 系统消息 + warning 日志），
    续跑放在 `finally` 之后（先让 `aiBusy` 归零）；点发送/停止键即中断。
  - 其余未解出情形（给了 `[VERIFY]/[HYPOTHESES]`、写了卡点、超上限）→ 明写
    `⏸ 本轮结束，还没解出` + "回一句 `继续` 就能带着上一轮的结果接着做"。
- `sendMessage()` 开头清 `state.flowAbortRequested`：否则用户点过一次停止后，自动续跑会被这个
  陈旧标志永久挡住。

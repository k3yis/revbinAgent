# 运行生命周期与 Harness 能力边界

## 三层状态

| 层 | 字段 | 取值 | 修改入口 |
|---|---|---|---|
| 题目状态 | `case.json.status` | active / paused / solved / archived | `re case status`、`case archive`、`re import legacy` |
| 尝试状态 | `attempts/<id>/attempt.json.status` | active / paused / solved / abandoned | `re progress set --status`、`re attempt status` |
| 单次运行状态 | `attempts/<id>/runs/run-NNNN.json.status` | running / ended | `re run start`、`re run end`、自动关闭（新 run start / doctor --repair） |

## 运行记录字段

```json
{
  "schemaVersion": 1,
  "id": "run-0001",
  "caseId": "c...",
  "attemptId": "att-0001",
  "attemptLabel": "主尝试",
  "sessionId": "dsh-session-id",
  "label": null,
  "note": "开始分析入口",
  "status": "ended",
  "startedAt": "ISO",
  "endedAt": "ISO",
  "lastEffectiveAt": "ISO",
  "lastEffectiveEvent": { "ts": "ISO", "type": "tool|timeline|event", "summary": "…" },
  "endReason": "user-stop|user-pause|model-error|tool-error|context-limit|budget-exhausted|unknown",
  "endReasonRaw": "请求原文（如有）",
  "endReasonDowngraded": false,
  "error": "异常信息或 null",
  "autoClosed": false,
  "caseStatusAtStart": "active",
  "attemptStatusAtStart": "active",
  "snapshot": "runs/run-0001/snapshot",
  "snapshotFiles": 12,
  "events": [{ "ts": "ISO", "type": "…", "summary": "…" }],
  "history": [{ "ts": "ISO", "event": "started|ended|auto-closed", "reason": "…" }]
}
```

- 历史快照 `runs/<runId>/snapshot/`：`attempt.json`、`progress.json/md`、`findings.json`、`findings-history.jsonl`、`timeline.jsonl`、`sessions.json`、`writeup.md`、`notes/`、`evidence/`（不含共享附件二进制与 scripts），附 `snapshot-manifest.json`（文件列表、计数）。
- `run event --type tool|message|observation --summary "…"`：记录有效事件并更新 `lastEffectiveAt/lastEffectiveEvent`；结束时再综合 run.started 之后的尝试时间线事件与 run events 取最新者作为“最后有效事件”。
- `run snapshot`：手动刷新当前运行快照。
- 自动关闭：
  - `run start` 发现本尝试已有 running：旧 run 标 `ended`、`autoClosed:true`、`endReason:"unknown"`、`endReasonRaw:"auto-closed-on-new-run"`，保存快照；
  - `doctor --repair` 对遗留 running 同样自动关闭（`endReasonRaw:"auto-closed-by-doctor"`）并保存快照。
- 按尝试隔离：`runs/` 在每个尝试目录内；不同尝试的运行列表/快照互不可见。

## 结束原因语义与“无依据 → Unknown”

| 原因 | 含义 | 记录要求 |
|---|---|---|
| `user-stop` | 用户主动停止 | 仅当用户明确表达停止/取消；不要求 error |
| `user-pause` | 用户暂停 | 仅当用户明确表达暂停/先放一放；建议同时 `progress set --status paused --interruption` |
| `model-error` | 模型接口异常 | 必须带 `--error` 或 `--detail`；否则自动降级 unknown |
| `tool-error` | 工具异常 | 必须带 `--error` 或 `--detail`；否则降级 unknown |
| `context-limit` | 上下文限制 | 仅在宿主明确报上下文限制/超限时；必须带 `--error`/`--detail`；否则降级 unknown |
| `budget-exhausted` | 预算耗尽 | 仅在预算实际耗尽/宿主明确提示时；必须带 `--error`/`--detail`；否则降级 unknown |
| `unknown` | 未知/无实际依据 | 缺省值；未传原因、非枚举值、降级原因都落此值（保留 `endReasonRaw`） |

不会把未观察到的原因默认写成 user-stop 或 tool-error；`run end` 缺 `--reason` 直接记 unknown。

## 当前 Harness（0.2.0-rc.2，Windows，Node 24.20）实际可提供的信息

本机检查结果：

- 环境变量：`DSH_SESSION_ID` 可用（工作区用它绑定会话）；同时存在 `DSH_*` 运行时变量与 cwd。无 token 用量、上下文上限、预算、停止原因等环境接口。
- 会话存储：`~/.dsh/sessions/<编码工作区>/session-<uuid>/session.v4.jsonl.zstd`（zstd 压缩、内部 v4 格式；首帧为 session 头：id/version/createdAt/cwd/agentPreset）。它不是公开稳定 API；本工作区**不解析/不依赖**它做事件或隔离。
- 宿主提供用户停止/steering/fork/compaction/预算/上下文限制等控制，但不向工作区 CLI 发回调；本工作区不改动这些边界。

| 信息 | 自动获取 | 实现 |
|---|---|---|
| 会话 ID | 可以 | 环境变量 `DSH_SESSION_ID` 或 `--session` |
| 尝试/题目上下文 | 可以 | 会话绑定到尝试；bridge/re 共用 |
| 运行开始/结束时间 | 仅调用时 | `run start/end` 时间戳；无宿主回调 |
| 最后有效事件 | 部分自动 | CLI 写操作写尝试时间线；结束时汇总 + `run event` |
| 工具错误文本 | 部分 | 代理执行 bridge/verify 时观察到的 stderr/exit 可通过 `--error` 记录；CLI 不挂钩宿主工具流 |
| 用户停止 vs 暂停 | 仅对话语义 | 代理根据用户明确消息调用 `--reason user-stop|user-pause` |
| 模型接口异常 | 不自动 | 代理观察到 API/模型错误后 `--reason model-error --error "…"` |
| 上下文限制 / 预算耗尽 | 不自动 | 无环境/API 数值；仅宿主明确报错/用户告知时记录 |
| 宿主取消/steering/预算/上下文控制 | 宿主保留 | 工作区不拦截、不替换、不绕过 |

结论：工作区能**自动保证**的是会话绑定、尝试/题目/运行三层状态分离、时间线事件、最后有效事件计算、历史快照、未知兜底与按尝试隔离；**中断原因**属于对话/宿主语义，只能由掌握上下文的代理显式记录，缺失依据时严格记 `unknown`。

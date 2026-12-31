# AI-SEARCH-INDEX — 逆向知识库全局检索索引

> **用途**：AI 收到逆向问题时，**先读本文件**定位资源，再按需 `wiki_search` / `wiki_read` 加载。
> **设计**：借鉴 Des-CTF-Knowledge 的「结构化索引 + 分段定位 + Payload 速查」范式，改造为**逆向专用**。
> 文章/工具/条目增删时同步更新本索引。

---

## 零、快速入口

| 我想要的 | 最快路径 |
|---------|---------|
| 具体 Payload/套路/脚本片段 | → [PAYLOAD-CHEATSHEET.md](PAYLOAD-CHEATSHEET.md)（直接翻对应章节） |
| 找相似题（历年大赛逆向） | → `wiki_search` 关键词，或看 [reverse/_INDEX.md](reverse/_INDEX.md) |
| 知道某类题怎么解 | → 读对应专项页（见下方「按技术标签检索」） |
| 环境/工具链故障 | → [frida/environment-troubleshooting.md](frida/environment-troubleshooting.md) |

---

## 一、按技术标签检索

### 花指令 / 反混淆（反编译失败先看这里）

- **知识**: [reverse/method_junk_code.md](reverse/method_junk_code.md)
  （花指令 = 构造永恒跳转 + 垃圾数据；识别靠互补跳转对 + 确定标志位 + push/pop 边界；
  含 IDC 批量去花模板、栈指针修正、动态 Run Trace 兜底）
- **技能**: `read_skill ctf-obfuscation`（四种经典结构 / 分析流程 / 易错点 / 判定清单）
- **工具**: `junk_scan`（递归下降识别）/ `junk_patch`（整段 nop 后重新反汇编）
- **关键词**: `花指令` `junk code` `垃圾代码` `反编译失败` `sp-analysis failed` `指令错位` `解码错位`
  `永真跳转` `永假跳转` `互补跳转` `opaque predicate` `不透明谓词` `_emit` `代码段 db`
  `函数边界错误` `栈平衡` `指令长度` `线性扫描` `递归下降` `MakeCode` `PatchByte`

### 混淆判断力 / 打补丁纪律（"要不要动手、往哪动手"先看这里）

- **知识**: [reverse/method_obf_judgment.md](reverse/method_obf_judgment.md)
  （扫描器报壳只算假设；运行态 vs 调试态差异是一等信号；可读性门禁 + 时间盒；
  补丁保语义不保整洁（确定 nop / 不确定 ud2 / 签名加长 / 手工通道）；
  写引用==0 的常量表探针；运行时生成表 + 硬件断点 → 反反调试 + 取内存；只剩验证谓词 → 搜索 + oracle）
- **技能**: `read_skill ctf-obfuscation`（去花）/ `ctf-antidebug`（绕过）
- **工具**: `junk_scan` / `junk_patch` / `smc_dump` / `func_probe` / `list_funcs` / `list_globals`
- **关键词**: `假壳` `假节区` `.vmp0` `可读性` `函数识别率` `反编译成功率` `补丁` `ud2`
  `恒等包装` `常量折叠` `movsx cs` `写引用` `交叉引用` `运行时生成` `硬件断点` `DR0`
  `验证谓词` `环境派生输入` `pid依赖` `运行态调试态差异`

### 动态调试（进入条件与定向取证）

- **知识**: [reverse/method_static_first_dynamic.md](reverse/method_static_first_dynamic.md)
  （先用 MCP 把静态数据取全、锁定 2~5 个候选函数并写出"断点处读什么"的假设，再启动调试器；
  含窗口期处理、PIE 重定位、SMC 解密后 dump、反调试、GUI 改内存、预算对照）
- **技能**: `read_skill ctf-reverse-binary` §动态调试 / `ctf-frida-dynamic`（Android 同理，断点→hook 点）
- **关键词**: `动态调试` `静态先行` `入场条件` `断点选址` `窗口期` `函数锁定` `get_process_state`
  `suspend` `PIE 重定位` `add_bpt` `linux_server` `一次多取` `离线复算` `SMC dump` `反调试`

### 运行期改写 / 静态数据是诱饵（静态 0 命中先看这里）

- **知识**: [reverse/method_runtime_override.md](reverse/method_runtime_override.md)
  （静态骨架完整 + 全窗口 key 滑窗 0 命中 + 解出乱码 → 先换"数据来源"假设而不是"key 只在运行时"；
  沿 `.init_array`/`.fini_array` 重定位 → 构造器 → 线程体 → `SetStaticObjectField`/GOT 槽/函数指针找改写点；
  **判"有没有 inline hook"不看段属性**：无 RWX / 无 mprotect 调用都不算证据；
  字符串被单字节 XOR 化时先整文件试探再搜；否定断言必须绑一条可跑的命令，前提变了旧排除作废）
- **技能**: `read_skill ctf-mobile-re`（SO 主线）/ `ctf-antidebug`（反调试与 hook 检测面）/ `ctf-reverse-android`
- **工具**: `so.py info|dump|strref|callers` / `ida_decompile` / `ida_get_xrefs` / `emu_run.py --watch-code --watch-regs` / `frida_hook`
- **关键词**: `init_array` `fini_array` `构造器` `线程体` `SetStaticObjectField` `GetStaticFieldID` `GOT槽` `函数指针表`
  `inline hook` `DobbyHook` `trampoline` `跳板` `段属性` `mprotect` `字符串XOR` `诱饵常量` `key滑窗0命中`
  `dec(enc(x))自检` `轮函数布局` `RegisterNatives` `JNI_OnLoad`

### 交付前门禁 / oracle 同一性（准备出 `[FLAG]` 前必看）

- **知识**: [reverse/method_oracle_identity.md](reverse/method_oracle_identity.md)
  （**交付前两问**：① 谁在运行期写这份"比对目标"？（枚举**写者**，不是读者；静态值只是初值）
  ② 我的验证证明的是"明文 == 运行期比对目标"，还是只有 `dec(enc(x))==x` / 本地契约命中？
  答不上来只许写"候选"；含跨形态写者面清单（ELF `.init_array`·JNI·PE TLS 回调·.NET `.cctor`·JS·VM·固件）、
  诱饵 tell（key==iv / 标准算法 / 48/48 全等 / 未解释的自定义表·hook·构造器 / 0-xref 关键函数）、
  证据分级 L0~L3、可撤销结论与反沉没成本）
- **技能**: `read_skill ctf-reverse-total` §十三（验证闭环第 0 关）/ `ctf-mobile-re` §7
- **关键词**: `oracle同一性` `交付前两问` `比对目标` `写者枚举` `诱饵密文` `诱饵数组` `自证` `oracle:contract`
  `oracle:binary` `oracle:platform` `证据分级` `定案` `沉没成本` `可撤销结论` `完美解` `key==iv` `48/48`
  `无静态xref` `运行期解析函数指针` `TLS回调` `cctor` `DllMain`

### 算法识别 / 常量反演
- **知识**: [native-key-inversion.md](frida/native-key-inversion.md)（从 native 常量反演 key，正逆互校）
- **速查**: PAYLOAD-CHEATSHEET §算法特征
- **关键词**: `TEA` `0x9E3779B9` `RC4` `S盒` `AES` `XOR流` `查表` `循环移位` `ROL/ROR` `正逆互校`

### 动态取证 / Frida
- **知识**: [in-process-decrypt.md](frida/in-process-decrypt.md)（进程内解密出 flag）、[advanced-native-and-jce.md](frida/advanced-native-and-jce.md)（native四定位/RegisterNatives/JCE自吐/反检测）
- **技能**: `read_skill ctf-frida-dynamic`
- **关键词**: `hook` `RegisterNatives` `Cipher.init` `Cipher.doFinal` `native方法扫描` `进程内解密` `spawn/attach`

### 环境 / 工具链
- **知识**: [environment-troubleshooting.md](frida/environment-troubleshooting.md)（frida版本/双adb/装APK/IDA-JEB窗口/JEB连不上 一分钟自检）
- **关键词**: `frida-ps` `queryIntentActivities` `version match` `adb` `package服务` `Broken pipe`

### 多阶段 / 界面驱动
- **知识**: [android-multistage.md](frida/android-multistage.md)（多关 APK 停在首页的推进）
- **关键词**: `多阶段` `手势` `停首页` `SharedPreferences` `SQLite` `状态注入跳关` `driveAppIteratively`

### 编码 / 参数坑
- **知识**: [param-encoding.md](frida/param-encoding.md)（key/IV 编码、IV 长度坑）
- **关键词**: `IV长度` `Incorrect IV length` `base64` `hex` `乱码` `填充`

### 固件 / IoT
- **知识**: [firmware/unpack-and-emulate.md](firmware/unpack-and-emulate.md)
- **关键词**: `binwalk` `squashfs` `QEMU` `固件` `仿真`

### 反调试 / 反检测
- **知识**: [advanced-native-and-jce.md](frida/advanced-native-and-jce.md) §反检测绕过
- **关键词**: `反调试` `ptrace` `frida检测` `strstr` `pthread_create` `svc` `SSL pinning`

### 脱壳
- **知识**: [advanced-native-and-jce.md](frida/advanced-native-and-jce.md) §脱壳
- **关键词**: `脱壳` `DEX魔数` `dex\n035` `内存dump` `frida-dexdump` `UPX` `OEP`

### 运行型 / 公式型 / 短密文（CTF² 实战方法论）

- **运行型（伴生输出反演）**: [reverse/method_runtime_challenges.md](reverse/method_runtime_challenges.md)
- **并行扫描/置换网络**: [reverse/method_parallel_scan_inversion.md](reverse/method_parallel_scan_inversion.md)（Blelloch up/down-sweep 精确逆序、MPI 单位标签求置换）
- **Excel 公式校验器**: [reverse/method_excel_formula_verifier.md](reverse/method_excel_formula_verifier.md)（OOXML 解压、公式→ReLU/矩阵乘、stride 反推、逐字符枚举）
- **PE加载器/内嵌PE/VM型**: [reverse/method_pe_loader_vm_obfuscation.md](reverse/method_pe_loader_vm_obfuscation.md)（三层伪装拆法：decoy识别→异或提取内嵌PE→VM里认出魔改标准算法；含 RVA 换算/RVA→offset 别手算）
- **国密算法（SM2/SM3/SM4）**: [reverse/method_gm_crypto.md](reverse/method_gm_crypto.md)（10 秒分型看常量：SM4 S盒 0xD6 / SM3 IV 0x7380166f / SM2 ECC；对称解密·哈希爆破·nonce 复用三类打法）
- **短密文秒解/协议封装**: [reverse/method_short_ciphertext_triage.md](reverse/method_short_ciphertext_triage.md)（单字节全扫、前缀匹配、剥控制字符头）
- **关键词**: `运行型` `flag.out` `Blelloch` `up-sweep` `MPI` `单位标签` `xlsx` `SUMPRODUCT` `stride` `enc.txt` `协议头` `控制字符` `国密` `SM4` `SM3` `SM2` `gmssl`

### 历年大赛逆向题（结构化条目库）
- **库**: [reverse/_INDEX.md](reverse/_INDEX.md) — 每题含 `attack_chain`（解法步骤）、`reasoning_chain`（思维链）、`failed_attempts`（避坑）
- **关键词**: 见各条目 tags

---

## 二、按输入类型分流（对齐 ctf-dispatch）

| 输入 | 路径 |
|---|---|
| `.apk/.dex/.jar` | ctf-reverse-android 技能 + JEB MCP |
| `.exe/.dll/.so/.elf` | ctf-reverse-binary 技能 + IDA MCP |
| `.pyc/.pyo/PyInstaller` | ctf-reverse-langs §1 |
| `.luac/.wasm/.go/.rust` | ctf-reverse-langs |
| 固件/bin | ctf-iot-firmware |
| 逻辑读懂但手算不完 | ctf-reverse-tooling（Z3/angr/Unicorn）|
| 静态读不动 / 需要运行时值 | **先读** [reverse/method_static_first_dynamic.md](reverse/method_static_first_dynamic.md)，再按入场条件决定是否启动 IDA 调试 |

---

## 三、检索协议（给 AI）

1. **遇到逆向问题**：先看本索引的「技术标签」，定位到对应专项页 → `wiki_read` 读整页。
2. **需要具体套路/脚本**：`wiki_search "<关键词>"`；命中条目带 `reasoning_chain` / `attack_chain` 的优先读。
3. **找相似题**：`wiki_search` 用 题目特征词（算法名/混淆方式/工具）；条目库每题有 `one_liner` 一句话概括。
4. **本索引与条目库随解题持续更新**：解完题把新套路沉淀进 `PAYLOAD-CHEATSHEET` 或 `reverse/` 条目。

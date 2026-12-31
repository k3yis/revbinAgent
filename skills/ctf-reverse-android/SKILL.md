---
name: ctf-reverse-android
description: Android/APK 逆向解题方法论：查壳脱壳、Java层/Native层分析、IL2CPP、反调试、Frida 动态取密钥。拿到 APK 题目或分析含 SO 的 APK 时使用。
license: MIT
metadata:
  user-invocable: "true"
---

# Android 逆向解题方法（APK）

## 流程总览

```
APK → 查壳 → (有壳:脱壳) → Java层分析(JEB MCP 优先；本机没装 JEB → jadx 反编译)
    → 找到关键类/方法 → (native? → 提取SO → IDA)
    → 静态定位算法 → Frida 动态验证 → 还原解密 → flag
```

## 0. Java 层静态分析：JEB（装了就用）→ jadx（没 JEB 的主路径）

> 两条路拿到的东西等价：**类清单 + 可疑类的反编译源码 + Manifest**。JEB 只是其中一把工具，
> 本机没装 JEB 时**不要卡在这里**，直接走 §0.2 的 jadx —— 它同样能覆盖 Java 层 90% 的题。

### 0.1 JEB MCP（仅当本机装了 JEB）

- 系统提示「工具状态」显示 **JEB MCP：已连接** → 直接用：`jeb_get_manifest` → `jeb_get_all_classes` / `jeb_get_exported_activities` → `jeb_get_class_decompiled` / `jeb_get_method_decompiled`
- 显示**未连接**时仍可先调一次 `jeb_*`：软件会自动拉起 JEB、加载 `scripts/MCP.py` 并打开目标 APK（装了 JEB 时首次约 1~2 分钟），就绪后自动重试原调用 —— 所以**装了 JEB** 的机器上不要因为"未连接"就绕开 JEB
- **判定"这台机器没有 JEB"**：`jeb_*` 返回以下任一错误即成立 —— `未配置 tools.jeb（JEB 启动器路径）` / `JEB scripts 目录未找到 MCP.py` / `未找到 JDK 17+` / `JEB MCP 未连接且自动拉起失败` / `等待 JEB MCP 就绪超时（120s）`
  → **立刻转 §0.2（jadx），不要重试第二次 `jeb_*`**（每次失败都要空等端口探测/拉起超时，纯浪费；1~2 分钟等待的前提是"本机真装了 JEB"；最后那条 120s 超时已经白等了两分钟，更别再等第二轮）
- 标准顺序（jadx 同用）：manifest（找 LAUNCHER activity）→ 全部类列表（找可疑类名：Encoder/Check/Util，以及**拼写诱饵类**如 `MainActlvity` 与真 `MainActivity` 仅差字母）→ 反编译可疑类方法 → 拿到密文/密钥/比较逻辑 → 用 run_python 写脚本逆推

### 0.2 无 JEB：jadx 命令行反编译（首选替代）

jadx 一次性给出 `get_all_classes` + `get_class_decompiled` 的等价物（.java 源码落到磁盘）：

```
bash({ "command": "\"<jadx路径>\" -d out_jadx --no-res --show-bad-code \"题目.apk\"" })
```

- **jadx 绝对路径**看系统提示「本机已配置工具」里的 `jadx`（设置页 → 工具路径 → jadx）；没配就试 PATH：`bash({ "command": "jadx --version" })`
- 参数按需取：`-d <输出目录>`（**总是显式给**，好定位产物）｜`--no-res`（跳过资源、快很多；要 AndroidManifest/strings.xml 就别加）｜`--show-bad-code`（反编译失败的方法也给近似代码，别让整个类消失）｜`--single-class <类名>` / `--classes-to-decompile`（大 APK 只反编译可疑类，提速）
- 产物读取：`read_file` 读 `out_jadx/sources/<包路径>/Xxx.java`；定位关键词用 `grep({ "pattern": "flag|check|verify|encrypt|decrypt|Base64|SecretKey", "path": "out_jadx/sources" })`
- Manifest：`out_jadx/resources/AndroidManifest.xml`（去掉 `--no-res` 才有）/ 或走 §0.3 apktool / §0.4 androguard
- **只 `jadx-gui` 打开看 = 没采集**：必须让源码落盘并 `read_file` 进上下文，否则后面的推断全是脑补
- **裸 `.class` 文件**：jadx 对单个 .class（不在 dex/jar 里）常无源码输出 → 试一次 `--single-class`，仍不行就走 §0.4 的常量池/字节码路径，别反复重跑 jadx

### 0.3 jadx 反编译不全/看不懂 → apktool 看 smali

- `bash({ "command": "\"<apktool路径>\" d -f -o out_apk \"题目.apk\"" })` → `out_apk/smali*/` 是 dalvik 字节码，`out_apk/AndroidManifest.xml` 是解码后的明文 XML
- 典型场景：jadx 整方法变 `// 代码混淆 / 反编译失败`、控制流被平坦化/虚拟化打散、要看真实字符串常量的落点 → 在 smali 里 `grep` 搜字符串命中 `const-string`，反查所在类/方法
- 改 smali 需 `apktool b` 重打包 + 签名，只有 §5 动态验证要装/跑改包时才用得上；纯静态解题读完就够

### 0.4 兜底：run_python + androguard（或 .class 常量池 / javap）

- jadx、apktool 都没装，或只想批量取包名/权限/类名/字符串：`run_python` 里 `from androguard.core.apk import APK`，`get_package()` / `get_permissions()` / `get_classes()`；也可用 `zipfile` 直接读 `classes*.dex`
- 裸 `.class` 且 jadx 不出源码：软件自动流程会生成「.class 常量池摘要」（类名 / 字符串常量 / 方法签名 / 字节码 hex）；自己动手可用 `javap -p -c -v X.class`（有 JDK 时）看常量池字符串 + 字节码，或 `run_python` 直接解析常量池，再按字节码逆推校验逻辑
- 到这里仍拿不到逻辑 → 转 §5 Frida 动态取证（Hook 输入/比较/加密 API 取运行时值），别在静态死磕

## 1. 查壳与脱壳

- 判断加固：DIE 查壳；特征字符串（360/腾讯乐固/爱加密/娜迦/百度/梆梆）在 Manifest 或 so 名中
- 脱壳手段（按成本从低到高）：
  1. **Frida dump DEX**：hook `DexClassLoader`/`ClassLoader.loadClass` 或搜内存 `dex\n035` 魔数 dump
  2. **BlackDex**（免 root 可用）、**FRIDA-DEXDump**
  3. 内存搜索法：`frida -H ... -n 目标 -l dump.js`，扫描 `0x64 0x65 0x78 0x0a 0x30 0x33 0x35`

## 2. Java 层分析要点

- 搜关键词：`flag`、`encrypt`、`decrypt`、`check`、`verify`、`password`、`Base64`、`SecretKey`
- 常见套路：
  - 输入 → `MessageDigest`（MD5/SHA）比对 → 无解需碰撞或截断比较
  - 输入 → `Cipher.doFinal`（AES/DES/RC4）→ 与常量密文比对 → **Hook `Cipher.init` 拿 key+iv，Hook `doFinal` 拿密文**
  - 输入 → native 方法（`public native String check(String)`）→ 转 SO 分析
  - 字符串混淆（`new String(byte[], charset)` / 异或）→ 逆推码表
- **MainActivity 定位**：找 `android.intent.category.LAUNCHER` 对应 activity，不是 Manifest 第一个 `android:name`

## 3. Native 层（SO）分析

- JNI 函数命名：`Java_包名_类名_方法名`；动态注册时找 `RegisterNatives`
- 常见保护：`JNI_OnLoad` 里反调试/字符串加密；OLLVM 控制流平坦化（用 deflat / 语义恢复）
- IDA 打开 SO 后先看 exports → JNI 函数 → 交叉引用到算法
- so 中识别算法同二进制逆向（见 ctf-crypto-identify skill）

## 4. Unity IL2CPP

- 特征：`libil2cpp.so` + `assets/bin/Data/Managed/Metadata/global-metadata.dat`
- 流程：**Il2CppDumper**（输入两个文件）→ 得 dummy.dll（所有 C# 类/方法名）+ script.py（IDA 符号）→ IDA 加载符号后按方法名定位
- 加密常在 C# 层调 native 或 `System.Security.Cryptography`

## 5. Frida 动态取证（本工具默认环境）

- 环境：Nox Android 9（ADB 62025），frida-server 27042
- **开工前必做环境自检**：`frida-ps -H 127.0.0.1:27042`
  - 能列出进程 → 环境 OK，继续
  - 报 `java.lang.NullPointerException: ... queryIntentActivities on null` 或
    `unable to communicate ... major versions match` → **PC 端 frida 客户端与设备端 frida-server 版本不一致**。
    **两端对齐到同一版本（推荐都 16.7.19）**，并把 server **覆盖到工具实际使用的路径
    `/data/local/tmp/frida-server`**（放别名无效）。重启 server 后自检通过为止。
    否则 spawn/attach 全部失败，动态阶段整段落空（"动态抓取失败"最常见原因；报错看着像脚本问题、实则版本不匹配）。
    （实测：client/server 一致时 16/16、17/17 都可用；不一致必崩。）
  - 若 `-f spawn` 报 `Failed to spawn`：改用 **attach**——`adb shell monkey -p 包名 -c android.intent.category.LAUNCHER 1` 拉起后 `-n 进程名`。
- 高价值 Hook 点（按命中率排序）：
  1. `javax.crypto.Cipher.init/doFinal` → 密钥、IV、密文一次拿全
  2. `java.lang.String.equals` → 比较点即 flag 校验点
  3. `android.util.Base64.decode/encode`
  4. `libc.so` 的 `strcmp/strstr/memcmp`（native 比较）
  5. 自定义 JNI 导出函数（onEnter 读 args，onLeave 读 retval）
- 注意：hook `equals` 时过滤空串避免日志爆炸

## 6. 输出契约

分析完成后按工具约定输出：
- `[FLAG]flag{...}[/FLAG]`（有把握时）
- `[VERIFY]{"algo":"rc4","key":"...","ciphertext":"hex或base64","encoding":"hex","expected":"..."}[/VERIFY]`（供工具自动复现）
- `[HYPOTHESES][{...},{...}][/HYPOTHESES]`（多个候选算法/密钥/字节序组合，供本地枚举）

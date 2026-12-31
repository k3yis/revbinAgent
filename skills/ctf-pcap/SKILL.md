---
name: ctf-pcap
description: 流量包（pcap/pcapng/USB 抓包）题入口：先 traffic_extract 看每流端口/包数/熵/hex 预览，并明确它的硬边界（只解析 Ethernet+IPv4+TCP，pcapng 只给包数，USB/UDP/ICMP 一律不出流）→ 按本文 40 行解析骨架自己剥头；含 USB HID 键盘击键解码（偏移自校准 + 键码表）、DNS/ICMP 隧道、明文凭据、TLS keylog、私有协议载荷解码链（recipe）、高频坑与 VERIFY 负对照。
license: MIT
metadata:
  user-invocable: "true"
---

# 流量包题（pcap / pcapng / USB）：先定边界，再解码

> 本文只管"抓到的网络包"这一类附件。Web 抓包联动 Burp（sign/token 类）→ `ctf-jsreverse`。
> 抠出来的数据还要继续解（base64/xor/压缩链）→ `ctf-reverse-tooling` 的 `recipe`。
> 要点提炼自 hack-skills（MIT, VillanCh），按本工具能力重写。

## 0. 判型：先看魔数，再看 traffic_extract 的硬边界

魔数（前 4 字节）：

| hex | 是什么 | 说明 |
|---|---|---|
| `d4c3b2a1` | pcap，小端 | 最常见 |
| `a1b2c3d4` | pcap，大端 | 少见，解析要换字节序 |
| `4d3cb2a1` | pcap，小端 + 纳秒时间戳 | 处理同小端 |
| `0a0d0d0a` | pcapng | **traffic_extract 只给包数**，见 §1.2 |
| `1f8b` | gzip（不是 pcap） | 先 gunzip 再回来看魔数 |

**`traffic_extract` 的真实边界**（读过 `electron/pcap.js`，不是猜的）：

| 你的包 | 它给什么 | 接下来 |
|---|---|---|
| pcap + Ethernet + IPv4 + TCP，未分片 | 每流 `src/dst`、`ports`、`packets`、`bytes`、`payloadBytes`、`entropy`、`http`、`previewHex`(≤2048B)、`previewTruncated` | 直接读 |
| pcapng | 只有 `packets`（数 Enhanced Packet Block），**`flows` 为空** | §1.2 自己解 EPB，或转 pcap |
| UDP / DNS / ICMP / 分片 IP | **不出流**（只解析 TCP，`frag` 非 0 直接跳过） | §1.3 骨架 |
| USB 抓包（linktype 249 USBPcap / 189·220 usbmon） | **不出流**（链路类型不是 Ethernet 就不认） | §2 |
| 非 Ethernet 链路（Linux SLL 113 / Raw IP 101 / loopback） | 不出流 | §1.3 骨架（按 linktype 选偏移）|

> 关键认知：`flows: []` **不等于包里没东西** —— 多数是踩了上表后四行的边界。
> 同理 `http: 0` 不等于"没 HTTP"：它只认严格起始行（`GET / … HTTP/1.1`）；非 80 端口、被切片的都不认。
> 别因为"工具说没流"就判死题，也别因为没 HTTP 就把它当二进制协议题硬啃。

## 1. 没有 tshark 时：pcap 的最小解析知识

本机默认**没有** tshark / tcpdump / scapy / dpkt / binwalk（`pcap.js` 头注释写明了这一点），
所以下面这段纯 `struct` 的解析器就是你的兜底，`run_python` 直接跑，别反复重试不存在的命令。

### 1.1 pcap 布局

- 全局头 24 字节：`magic(4) ver(4) thiszone(4) sigfigs(4) snaplen(4) network(4)`
  —— **偏移 20 的 `network` 就是 linktype**，它是选剥离偏移的唯一依据
- 之后每包：包头 16 字节 `ts_sec ts_usec incl_len orig_len` → 紧跟 `incl_len` 字节数据
  （`incl_len < orig_len` 说明被 snaplen 截断，包不完整）

### 1.2 pcapng 布局（traffic_extract 不给流时的正路）

块 = `[type u32][total_len u32][body][total_len u32]`，**每块按 4 字节对齐**，`total_len` 含头尾 8 字节：

| type | 名字 | body 里要什么 |
|---|---|---|
| `0x0A0D0D0A` | SHB | 无 |
| 1 | IDB | `body[0:2]` = linktype（**按接口顺序记下来**：多接口包会指向不同 IDB）|
| 6 | EPB | `iface(4) ts_hi(4) ts_lo(4) caplen(4) origlen(4)`，数据在 `body[20:20+caplen]` |

### 1.3 剥头到 payload 的骨架（直接 run_python）

```python
import struct

def packets(path):
    """yield (linktype, raw_packet)"""
    b = open(path, 'rb').read()
    if b[:4].hex() == '0a0d0d0a':                      # pcapng
        off, ifaces = 0, []
        while off + 12 <= len(b):
            typ, tlen = struct.unpack('<II', b[off:off+8])
            body = b[off+8:off+tlen-4]
            if typ == 1:                               # IDB
                ifaces.append(struct.unpack('<H', body[0:2])[0])
            elif typ == 6:                             # EPB
                iface, hi, lo, caplen, orig = struct.unpack('<IIIII', body[0:20])
                yield (ifaces[iface], body[20:20+caplen])
            off += tlen
        return
    e = '<' if b[:4].hex() in ('d4c3b2a1', '4d3cb2a1') else '>'
    linktype = struct.unpack(e + 'I', b[20:24])[0]      # 1=Eth 113=LinuxSLL 101=RawIP 249/189/220=USB
    off = 24
    while off + 16 <= len(b):
        _, _, incl, _ = struct.unpack(e + 'IIII', b[off:off+16]); off += 16
        yield (linktype, b[off:off+incl]); off += incl

def payload(linktype, pkt):
    """→ (proto, sport, dport, data)，剥不动就 None"""
    if linktype == 1:                                   # Ethernet
        if len(pkt) < 34 or pkt[12:14] != b'\x08\x00': return None
        ip = pkt[14:]
    elif linktype == 113: ip = pkt[16:]                 # Linux cooked SLL
    elif linktype == 101: ip = pkt                      # Raw IP
    else: return None                                   # USB → 见 §2
    ihl, proto = (ip[0] & 0xf) * 4, ip[9]
    if proto == 6:                                      # TCP
        t = ip[ihl:]; doff = (t[12] >> 4) * 4
        return ('tcp', int.from_bytes(t[0:2], 'big'), int.from_bytes(t[2:4], 'big'), t[doff:])
    if proto == 17:                                     # UDP（DNS/QUIC/自定义都在这）
        u = ip[ihl:]
        return ('udp', int.from_bytes(u[0:2], 'big'), int.from_bytes(u[2:4], 'big'), u[8:])
    return (proto, 0, 0, ip[ihl:])                      # 1=ICMP 等

# 用法：按端口/协议筛流，把载荷拼起来再交给 recipe
buf = b''.join(d for lt, p in packets('cap.pcap')
               for (pr, sp, dp, d) in [payload(lt, p) or ('', 0, 0, b'')] if pr == 'udp')
print(len(buf), buf[:64].hex())
```

## 2. USB HID 键盘（最高频的"一包一 flag"）

- 先确认是 USB：linktype ∈ `249`(USBPcap, Windows) / `189`、`220`(usbmon, Linux)；或魔数是 pcap 但 `traffic_extract` 不给流
- HID 报告是**中断传输的小包**（键盘 8 字节、等间隔；鼠标也是 8 字节但数值分布不同）
- **别背偏移**：USBPcap 头 27 字节、usbmon 头 48/64 字节，再叠 1 字节报告长度都很常见。用自校准找起点：

```python
# 在候选偏移上统计"像 HID 键盘"的包占比，最高的就是真偏移
def hid_ratio(pkts, off):
    keys = [p[off+2] for p in pkts if len(p) >= off + 8 and p[off] in (0, 2, 0x20, 0x22)]
    return sum(1 for k in keys if k == 0 or 0x04 <= k <= 0x38) / max(len(keys), 1)
# 候选偏移：0, 1, 27, 28, 48, 49, 64, 65 —— 取比值最高且最接近 1 的那个
```

- 8 字节报告：`byte0` = 修饰键（`0x02` 左 Shift、`0x20` 右 Shift），`byte2`（有时还有 `byte3`）= 键码
- 键码：`0x04..0x1d` = a..z，`0x1e..0x27` = 1..0，`0x28` = Enter，`0x2c` = 空格；
  `0x2d..0x37` 依次是 `-` `=` `[` `]` `\` `;` `'`（0x34）`,` `.` `/`，Shift 时取上档 `_ + { } | : "` 与 `<` `>` `?`
- **`byte2 == 0` 的包是"抬起/无键"** → 必须跳过，否则每个字符都被写两遍
- 同一个键码连续出现（长按）只算一次；开头一段常是乱码（抓到半截、鼠标混入）→ **只信能读出 `flag` 前缀之后的连续可打印段**
- 鼠标流量：`byte1` 按键、`byte2..3` = X 位移、`byte4..5` = Y 位移（小端有符号），累加坐标后才画得出形状
- 解码脚本自己写（20 行查表），跑完必须看一眼是不是自然语言 —— 不是就换偏移重试（§5 负对照）

## 3. 题型 → 做法 分流

| 抓包里看到 | 做法 |
|---|---|
| 明文 HTTP 请求/响应 | 抓 `GET`/`POST` 行与头部；`Authorization: Basic` 直接 base64 解；`Bearer` 是 JWT（前两段 base64，载荷常就是答案）；POST body 的表单字段逐个看 |
| 明文 FTP / SMTP / telnet / POP / IMAP | 找 `USER`/`PASS`、`AUTH`、`MAIL FROM`；MIME 附件是 base64，抠出来解 |
| DNS：超长域名 / 大量 TXT | 取子域名的标签拼起来 → base32（去点、补 `=`）→ 解码；`type == 16` 是 TXT，`resp.len` 大 = 走私 |
| ICMP payload 大小/结构异常 | 正常 ping 载荷是固定填充模式（`abcdefgh…`）；异常的就是走私数据，按序拼 payload 再解 |
| 私有二进制协议 | §4 |
| TLS | 见下 |
| 跨包分片 / 预览被截断 | `previewHex` 只有 2048B，`previewTruncated: true` 时**不能下结论** → 按 §1.3 自己重组（按 TCP 序号排序去重，别按"第 N 个包"）|

TLS 只有三条路：附件里给 `SSLKEYLOGFILE`（`*.log`）或 RSA 私钥（**只对 RSA 密钥交换有效，TLS1.3/ECDHE 用不了**）→ 需要 tshark 才能套用；都没有就只能看**明文元数据** ——
ClientHello 里的 SNI 域名、ServerHello 之后的 Certificate 消息（证书是明文，常嵌域名/邮箱/答案）、包长与时间差的侧信道。

## 4. 私有协议 / 加密载荷：定帧 → 抠载荷 → recipe 解码链

1. **定帧**：在 `previewHex` 里找重复结构（典型 `[2B len][2B op][payload]`）；长度字段若≒包长，就按它切。
   **多拿几份包对照（不同长度/不同操作）**：同一列在各包里都一样 = 常量头/魔数，随包长变 = 长度字段，逐包递增 = 序号/计数
2. **找分界**：同一流里 `entropy` 前后变化（低→高 = 开始加密，高→低 = 解出来了），或某个 op 的载荷恒高熵。
   **判分组密码**：载荷长度恒为 16（或 8）的整数倍且熵 ≈8 → AES/DES 类分组；**紧跟在明文头后面的那 16 字节先当 IV 试**（拿它解后面的段）。
   长度无规律但熵高 → 流密码/XOR（见第 6 条）
3. **抠载荷**：用 §1.3 的 `payload()` 只留 `dport == <目标>` 的流，剥掉帧头后拼起来
4. **解码链**：交给 `recipe`（`from_hex → from_base64 → xor → zlib_inflate`）；先 `auto: true` 探一遍，再写**显式链**复现
5. **要密钥时**：握手包/明文头里找；`xor` 的 key 常是 1 字节、重复串或某个固定字段
6. **已知明文攻击**：题面同时给了密文和一段"应该是什么"的明文 → `keystream = ct ^ pt`，按 keystream 的周期还原其余部分
7. 解出可复现的脚本 → 立刻产出 `[VERIFY]`（§6）

## 5. 高频坑

- **`flows: []` 不是"包里没数据"** —— pcapng / USB / UDP / 非 Ethernet 链路都不出流（§0 边界表），先看魔数和 linktype
- **`http: 0` 不是"没 HTTP"** —— 只认严格起始行；非 80 端口、被切片的、chunked 的都不认
- **2048B 预览截断**：长流/大文件必须自己重组，`previewTruncated` 为 true 时不许下结论
- **按包读 ≠ 按流读**：TCP 重传/乱序会让"第 N 个包"不等于"第 N 段"；重组要按 seq 排序并去重
- **linktype 决定一切**：按错 linktype 剥 14 字节，解析全错却**不报错** —— "看不出毛病但全是垃圾数据"的头号原因
- **USB 偏移错位**：解出乱码先怀疑偏移差 1 字节（报告长度字节），或 Shift 位没生效
- **`byte2 == 0` 事件不跳过** = 每个字符双写
- **IP 分片不重组**（`pcap.js` 直接跳过 `frag` 非 0 的包）→ 要自己按 `ip.id` 重组
- 本机没有 tshark/scapy → 别反复重试命令，直接用 §1 骨架（`run_python`）

## 6. VERIFY / 负对照

- 正例：答案必须**能从原始 pcap 用脚本复现**（重跑输出一致），且符合题面格式（前缀/长度/字符集）
- 三条负对照：
  1. **裸躺的可打印串不一定是答案**：在 hex 预览里直接看到 `flag` 样子的串时，要确认它在**正确的流/正确的时序**上、能被后续解码链一致解释；否则可能是诱饵或别人的残留
  2. **`recipe` 用 `auto: true` 猜出来的链不算证据**：必须能说清每一步（xor 的 key 是什么、为什么），并写成显式链重跑一遍
  3. **USB 解出乱码不许交**：先确认自校准偏移的命中率接近 1、Shift 生效、`byte2 == 0` 已跳过
- 失败信号：所有流熵都 ≈7.5+ 又没有 keylog/私钥 → 别硬解，回题面找密钥，或判它根本不是流量题（要的是元数据/侧信道）

## 7. 输出契约

- Flag：`[FLAG]flag{...}[/FLAG]`
- 验证：`[VERIFY]{"source":"capture.pcap","flow":"10.0.0.2:4444 -> 10.0.0.1:9000","decode":"usb hid -> base32 -> ascii","expected":"..."}[/VERIFY]`
- 证据：可疑流的端口/包数/熵、你写的解析脚本关键行、导出文件路径

## 8. 交叉引用

- 抠出来的数据要接着解码（base64/xor/zlib 链）→ `ctf-reverse-tooling` 的 `recipe`
- 流量里的 Web 签名参数（`sign=` / `X-Bogus`）→ `ctf-jsreverse`（Burp 联动）
- 导出物是二进制/图片/压缩包 → `ctf-reverse-binary`、`ctf-reverse-langs`（按 `file` 判型再解）
- 附件里还有一份加密文件 → 先解流量拿口令，再解那个文件
- 题面是 exe 但要看它发了什么包 → `ctf-reverse-binary` §6.1 动调取运行时值

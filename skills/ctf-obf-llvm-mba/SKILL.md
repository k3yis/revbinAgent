---
name: ctf-obf-llvm-mba
description: 编译器级混淆（OLLVM 系）与 MBA 表达式化简：识别控制流平坦化（bcf/flattening/sub/icall 的**症状**指纹）、MBA 混用特征（`^ & |` 与 `+ *` 小常量同现）、不透明谓词；给出"先删谓词 → 再化简 MBA → 最后才重建控制流"的硬顺序，msynth+oracle / D-810 / GOOMBA / miasm 的落地用法与安装硬约束（msynth 不在 PyPI、miasm 必须 pin commit、oracle 需自建），以及随机样本等价性对拍与负对照。反编译"看得懂但化简不了"、每块都跳回同一个 switch、表达式里位运算和算术混在一起时使用。
license: MIT
metadata:
  user-invocable: "true"
---

# 编译器级混淆（OLLVM 系）与 MBA 化简

> 骨架改写自 ctf-reverse skill pack（MIT，© Lukasz Jagiello）。已按本地规范重写：只留通用方法与工具约束，剔除赛题特解、赛题名与硬编码常量。

## 0. 判定速查（先认型，别上来就装工具）

| 反编译里看到的 | 结论 | 走哪节 |
|---|---|---|
| 同一组变量上 `^ & \|` 与 `+ - *`、小常量（尤其 `* 2`）混着用，如 `(x ^ y) + 2 * (x & y)` | **MBA** | §2 |
| 每个基本块末尾都跳回同一个 `while(1)` / `switch(d)`，`d` 只取几个常量 | **控制流平坦化（CFF）** | §3 |
| 恒真/恒假分支（如 `x*(x+1)%2==0`）、永远进不去的死块 | **不透明谓词** | §1（先删） |
| 简单运算变成等价复杂式；`call reg` + 数据段函数表 | **指令替换 / 间接调用（LLVM pass）** | §4 |
| 以上多层叠加 | 组合混淆 | 按 §1 → §2 → §3 的顺序剥 |

**硬顺序（唯一不浪费时间的顺序）**：

1. 先**动态拿真实路径**（`emu_trace` / x64dbg trace），别拿人肉猜测当控制流；
2. 要静态做：**先删不透明谓词与死块**（死代码会把 MBA 表达式的拓扑拖大）；
3. **再化简 MBA**；
4. 只有"还想继续静态读"时才做**控制流重建**（§3）。

反例（别做）：不删谓词直接上 Z3 —— 约束里塞满恒真式，求解器只在超时里打转。

## 1. 不透明谓词 / 死块

- **判据**：在**自己构造的输入**上恒走同一分支。做法：抽 200 组随机输入（含 0、1、全 1、边界值）打表，分支方向不变 → 视为不透明谓词。
- **复核**：只换伪分支上游的变量重跑，看跳转目标是否恒定 —— 恒定就不是逻辑分支。
- 工具：D-810（IDA 插件）的不透明谓词规则；GOOMBA（Ghidra）的已知混淆模式匹配。
- 手改：IDA 里把恒真条件改成 `jmp`（或把条件表达式回写成常量真）。

## 2. MBA 化简（msynth）

### 2.1 恒等式速查（节点数 < 5 时手推比装工具快）

```
(x ^ y) + 2*(x & y)   == x + y
(x & y) + (x | y)     == x + y
(x | y) - (x & ~y)    == y
(x | y) & ~(x & y)    == x ^ y
~(~x & ~y)            == x | y        （De Morgan）
```

- 判定看**算子集合**，不看某道题的常量：`^ & |` 与 `+ - *` 混在同一组变量上 = MBA 待化简。
- 手推先用**小位数（8 bit）枚举 256 组输入**确认恒等式成立，再按题目位宽（32/64）使用 —— 位宽不同，掩码不同，恒等式不总是同一形态。
- 手推出结论后仍要做 §2.3 的对拍，不要只凭"看着像"。

## 2.2 工具安装（三条硬约束，全部实测踩过）

```
uv pip install "msynth @ git+https://github.com/mrphrazer/msynth.git" z3-solver
uv pip install "miasm @ git+https://github.com/cea-sec/miasm.git@1dc5fa9"
python -c "from msynth import Simplifier, Synthesizer"      # 冒烟
```

1. **msynth 不在 PyPI**：只能从上面的 git URL 装。PyPI 上同名包未注册，以后放上去的也不是这个项目。
2. **miasm 必须 pin 到 commit `1dc5fa9`**：PyPI 上的 miasm 发行版 `import imp`，Python 3.12+ 直接崩。
3. **oracle 不是自带**：checkout 里只有 `database/3_variables_constants_7_nodes.txt.zip`（1,293,020 条组合）。要么自己生成（10 分钟起），要么用 README 里链接的预构建 `oracle.pickle`：

```
git clone https://github.com/mrphrazer/msynth.git
unzip -d msynth/database -q msynth/database/3_variables_constants_7_nodes.txt.zip
python msynth/scripts/gen_oracle.py msynth/database/3_variables_constants_7_nodes.txt oracle.pickle
```

### 2.3 两条路径 + 必须对拍

- **Simplifier（查 oracle，首选）**：
  ```python
  from pathlib import Path
  from msynth import Simplifier, parse_infix_expr
  simp = Simplifier(oracle_path=Path("oracle.pickle"))
  print(simp.simplify(parse_infix_expr("(x ^ y) + 2*(x & y)")))   # -> x + y
  ```
  ⚠️ `oracle_path=None` 时**不报错**，只是静默退化成"只剩 SiMBA 重写" —— 看起来跑通了，实际该化简的一个没动。调之前先确认 oracle 文件在。
- **Synthesizer（从零搜，慢且随机）**：`Synthesizer(use_smir=True).simplify(expr, num_samples=10, timeout=60)`。秒级到分钟级；**同一条表达式两次结果可能不同** → 没对拍过不给它"结论"资格。
- **等价性对拍（强制）**：miasm `Expr` 翻译到 z3，两边各在 N=2000 个随机输入上逐点求值比较：

```python
import random, z3
from miasm.ir.translators.z3_ir import TranslatorZ3

def check_equivalent(a, b, n=2000, bits=64, seed=0xC7F):
    rng = random.Random(seed)
    names = sorted({str(x) for x in a.get_r()} | {str(x) for x in b.get_r()})
    t = TranslatorZ3()
    za, zb = t.from_expr(a), t.from_expr(b)
    zv = {v: z3.BitVec(v, bits) for v in names}
    for _ in range(n):
        sub = [(zv[v], z3.BitVecVal(rng.getrandbits(bits), bits)) for v in names]
        va = z3.simplify(z3.substitute(za, *sub)).as_long() & ((1 << bits) - 1)
        vb = z3.simplify(z3.substitute(zb, *sub)).as_long() & ((1 << bits) - 1)
        if va != vb:
            return False
    return True
```

- **对拍要有效，必须满足三条**：
  1. 变量集合取**两边并集**（只按左边出现的符号采样，会漏掉右边多出来的变量）；
  2. 位数取**题目位宽**（64 位对拍通过不能推出 32 位等价，掩码不同）；
  3. 失败就当合成失败：加 timeout 重试，或回退手推。

### 2.4 插件与生态

- **D-810**（IDA 插件）：MBA 化简 + 死代码消除 + 不透明谓词 + 常量折叠 + 部分平坦化。
- **GOOMBA**（Ghidra 扩展）：在 Ghidra P-Code 上做 MBA / 已知混淆模式匹配。
- **miasm**（`ExpressionSimplifier` / `expr_simp`）：对化简结果继续规约；msynth 的输出本身就是 miasm `Expr`，可直接接。
- **SiMBA / GAMBA**：学术实现，只在需要引用思路时参考，不要为它们折腾环境。

## 3. 控制流平坦化（动态拿顺序优先，静态重建其次）

**识别特征**：一个巨大的 `while` + `switch(disp)`；`disp` 由若干常量赋值；每个 case 干完活就把 `disp` 改成下一个常量。

### 3.1 首选：动态拿真实顺序

- `emu_trace` + `ida_apply_trace`：跑一遍记录真实执行的块序列，按顺序重排（见 `ctf-obfuscation §5.1`）。
- 单输入只覆盖一条路径：换输入 / 改条件多跑几条；**不要拿一条路径当完整 CFG**。

### 3.2 静态重建（只有要"继续静态读"才做）

1. 找 dispatcher：`switch` 的变量，以及它被赋的**常量集合**（这就是状态表）。
2. 每个 case 尾部：看它把 `disp` 赋成哪个常量 → 建"状态 → 后继状态"表。
3. 按状态表把块串成线性 CFG；`switch` 本体整段不读。
4. 工具兜底：D-810 的 partial unflatten；社区 unflatten 脚本（跟 IDA 版本绑定，失效很常见，别在这里死磕）。

**不要**做的事：试图"读懂" dispatcher 的 switch 表达式本身 —— 那是编译器生成的，不是题目逻辑。

## 4. 混淆 pass 指纹（按症状分流，不按名字下结论）

| 症状 | 常见来源 | 对策 |
|---|---|---|
| 恒真分支 + 垃圾块 | bcf（bogus control flow） | §1 删谓词/死块 |
| 单一 dispatcher 循环 | flattening | §3 |
| 算术被换成等价复杂式 | instruction substitution / 手写 MBA | §2 |
| 全篇几乎只有 `mov`，没有算术/跳转指令（`mov [esp], addr; ret` 造跳转）| movfuscator | 不是 VM 也不是 MBA：按指令级仿真跑（demovfuscator，或用 Unicorn 逐条解释）；静态反编译只会看到一片数据搬运 |
| handler 多套变体 / VM 里嵌 VM / 字节码运行期逐条解密 | Tigress 一类学术 obfuscator（`-vm`/`-encode`）| 转 `ctf-vm` 判型走；每个生成物 handler 都不同，通用脚本无效 |

- **间接调用**（`call reg` + 数据段函数表）：动态 trace 最省；静态就先把表解出来再逐个还原目标。
- 判定的落点必须是**症状**（上面这些行），而不是"我猜这是 OLLVM" —— 猜对也安排不了下一步。

## 5. 高频坑

- `python -c "from msynth import Simplifier"` 不通就不要往下走 —— 先修环境（commit pin），不要在解题中途调试依赖。
- `Simplifier` 化出来"字符串变了"不等于语义变了；反过来，对拍过了也不等于你位宽选对了。
- 化简结果应该**更短更好读**。化完比原式还长，说明方向错（化成了另一条等价长式子）。
- `Synthesizer` 是随机的 → 同一题两次结果不同属正常，别因此怀疑题目。
- 反编译器的"化简"可能只是**显示层**（类型传播/别名分析），别把显示当成表达式真的被化简了。
- 平坦化区域里还叠着 SMC/自解密时，静态重建前先把 **dump 后的真实字节** 拿齐（见 `ctf-reverse-binary` SMC 一节）。

## 6. 兜底路径（工具一个都装不上）

- 手写解释器只跑"校验最后一段收敛逻辑"：按 `ctf-reverse-tooling §3` 的快照爆破（`context_save/restore` + 逐字节枚举）替代化简。
- 或直接把（**未化简的**）校验逻辑翻成 Z3 约束并设 `timeout` —— 慢，但比在装环境的坑里耗尽预算强。

## 7. VERIFY / 负对照

- **VERIFY**：化简后的表达式必须与原始表达式**等价**（§2.3 脚本 + 写清 n 与位宽）；若直接用于解题，把解出的输入喂回原程序（或原校验函数）跑通。
- **负对照（必做）**：故意把对拍的一方改一个常量，或换错位宽 → 对拍**必须失败**。不失败说明脚本天然放水。
- **输出契约**：`[VERIFY]` 给可复现 Python（对拍/化简脚本 + 依赖版本），不要只写"化简成功了"。

## 8. 输出契约

- 化简结果 + 对拍脚本 → `[VERIFY]`（`algo:"custom"`，`code` 放完整脚本）
- 多种等价形态 / 多个候选 → `[HYPOTHESES]`
- 判型结论（MBA / CFF / 谓词 / pass 症状）写进过程记录；命中本 skill 时正文先一句"判为 X，走 §N"


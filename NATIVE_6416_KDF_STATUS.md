# build 6416 native 交易签名 — KDF 状态汇总

（截至 goal round 43 / 2026-12-28；2026-12-29 更新）

> **2026-12-29 更新（已定论）**：preF 不是客户端从 D/S1/S2/K1/K2/session_key 本地生成的，而是服务器 s252 明文字段 `s252[788:916]`。`s252 = startup_decrypt(f.payload)`（T 流密码 RVA `0xfa1520`，默认 `STARTUP_KEY`）；F 只负责 `R128 = F_D(preF)`。详见 [PREF_DYNAMIC_FINDINGS.md](PREF_DYNAMIC_FINDINGS.md) 第 0 节。下面“未解决：R128 的派生”里关于“找本地 preF 生成公式”的表述已被此结论取代；D/S1/S2/K1/K2/session_key 等仍是相关量，但不是 preF 的来源。

## 已完全确认的签名（gdb 动态验证）

```
signature = HMAC-SHA256(key=800B record, msg=trade_key/source32)   # HMAC 0x140fa2040
secret32  = T(source32)                                            # T = FUN_140fa16f0
source32  = SHA256(R128 || D)                                      # 1c30(160B) -> 0x140fa1c30
D         = SHA256(login_le8 || pw_utf16le || "MQ"(utf16))         # 2330 hash update
K1        = SHA256(D || S1)[:16]   S1 = s251 server challenge [14:30]
K2        = SHA256(D || S2)[:16]   S2 = 在 client 252 auth request (268B startup) 里
```

- T: out[i] = (out[i-1] + tab[i&15]) ^ in[i]    (carry = prev OUTPUT)
- F(FUN_140fa1810): out[i] = (in[i-1] + tab[i&15]) ^ in[i]  (carry = prev INPUT) == invT
- HMAC 用 F(secret) 做 message；F(secret)=invT(secret)=source32
- 16-dword table: 41 b6 7f 58 38 0c f0 2d 7b 39 08 fe 21 bb 41 58
- 相关函数: 0x140fa16f0 T, 0x140fa1810 F, 0x140fa1d10 SHA block, 0x140fa1f20 final/out,
  0x140fa2040 HMAC, 0x140fa2330 hash update (qword+UTF16str+"MQ"), 0x140fa1c30 one-shot SHA256,
  caller 0x14446da2c (HMAC caller), 0x140fa1c7b = 1c30's IV init
- 1F20 outputs sequence (one login): 4B=D[:4], 16B=K1(first round), 4B=D[:4], 16B=K2, 32B=source32
- watch: ctx5 == 1c30 local ctx; at 1c7b: rbx=data, edi=0xa0, rsi=out (rcx was clobbered)
- R128 = 128 bytes; written in 8 x 16B blocks (writer pc 0x1434b0821, in mega fn
  0x142ed4000-0x143d8ea0e), then F applied to each block.
  R128 block0 value has pre-F = T(block).

## 未解决：R128 的派生

已排除的不可能的途径（详见 WINDOWS_6416_NOTES.md）：wire 明文（两方向、所有握手
帧）、hash 组合、T/invT 窗口、XOR、**迭代/BFS(sha256/F/T) 深度3**、string 种子、
明文窗口 sha256、HMAC 派生、T 派生等。

## 重要附加实验

- v2 登录: s.v2_template = native_profile_6416.json['v2_template']; s.login() 会走
  _login_v2（251/252 handshake）。host 194.164.179.214:443, login 10014273545。
  登录成功后 s.trade_key is None（6416 没有 TLV27 → 老 derive_trade_key 不适用）。
- s.trade_key=bytes(32) 发 108 → 服务器直接 closed connection（server 确实校验签）。
- 断点安全: 0x140fa2330 / 0x140fa1f20 / 0x140fa2040(0 hits)/ 0x140fa16f0(0 hits) OK。
  **0x140fa1810 (F) 断点会导致 terminal crash**（watch 它内部地址 OK）。
- 0x140fa1af0 是 MD5 类（IV 67452301..），非 KDF。

---

## 状态更新（2026-12-28, goal-bac5c882 round 26）

### 数据：2 组完整 set（已验）

旧账号 10014273545（round35 run）：
```
S1=b84cf3923d9997cc81ba40e28c6bff75
S2=770ec41bceaf4363a46e1252d9ebe25f
K1=ef0d3b398ca77f4e8297e5cd8a30d44c
K2=5888a76b62c618191cddf68d8a0cce59
R128=dde1d3fb... (WINDOWS_6416_NOTES)
D=85cdc01dcfd78424773a4d84298156e55802bee09650b330408e5b6bcd3e4b21
```
新账号 5060915544（round23/24）：
```
D=26899774cffe8eec934213b021206f323aaaba5a6d2c3d429c59512d5f271ba0
S1=33baa5e4dd9eb39b359d7c9b4edbe74f
K1=b8b660ebf35e30f4db3f312201ef373c   (在 c252 offset 24 也出现)
S2=630207cd6ef3917038c8e43ee9280565  (c252 offset 56..72, layout 同 old)
K2=866b5f271814b7c26bda0fcda2241707  (candidate, 由 S2 算)
R128=be089c39... (see notes round23)
```
- c252 auth request (268B) layout: [0:16] rand, [16:24] 8B, [24:40] K1,
  [40:56] 16B, [56:72] S2, [72:80] 8B, [80:96] zeros.
- K1 = sha256(D||S1)[:16] 是 challenge-response（在 c252 里提交）；c252 里没有 K2。
- S1 = s251 reply 的 [14:30]。

### R128 派生：已试且否定的（汇总）

- wire 明文（s251/s252/c251/c252 整段、所有窗口）搜不到 R128/source
- plaintext 的 16/32B 窗口 sha256 != R128 block；整字段 sha256 也不
- 简单组合：D/S1/S2/K1/K2 的单/双/全排列拼接 sha256、+ counter、BFS(sha/F/T) depth3
- 明文窗口 T/invT、XOR 对、源与 key 的 XOR
- block 间递推（sha/F/T(prev)）；preF 链
- HMAC 组合、keyed T/F（key 用上述）
- PBKDF2（iter 各种）、HKDF extract/expand
- 字符串种子（MetaQuotes-Demo 等）
- 磁盘/内存搜索：R128 不落盘；preF 值在内存无其它拷贝
- 期间用 gdb：HMAC(2040)/T(16f0) 在 login KDF 期间未被调用（只 F(1810)）
- gdb record/reverse 未成（KDF 常在 H1F20 #3 后停 …）
- (可能是 CRC/PRNG/其它标准原语；未查明)

### 环境/操作要点（VM Ubuntu QEMU）

- 登录成功后 UI 常「冻结」（截图不动）；需重启 terminal（wine）。
- 登录成功有延迟（~1min）；不要 5 秒就判失败。
- 重启后 dialog 的 Login 字段鼠标点不进：键盘导航（清空 Password → Shift+Tab →
  Ctrl+A → 输入 → Tab → 密码 → Enter）。
- gdb 挂着时登录常失败（#1-3 后停）；script9（2330 bp + watch）在成功时能拿 REALINPUT。
- MCP 是 workaround（token 42字符 + flag 0x142c8df38=0）——不算 native 自签。

---

## 状态更新（2026-12-29, goal-184e2521 rounds 1–38，Mac lldb 动态）

### 动态工具链（Mac：/Applications/MetaTrader 5.app = 同 build 6416）

- attach: `/usr/bin/lldb -b -p <pid> -s <script>`；script 开头
  `process handle SIGUSR1..SIGCHLD -s false -n false -p true`
- 必须 `target stop-hook add -o "thread info" -o "continue"`，否则 attach 后停在
  EXC_BREAKPOINT(SIGTRAP) 0x1461e7d1e（VM 的 trap）
- lldb 条件表达式是 C++ 语法：用 `&&`（`and` 报错 use of undeclared identifier）
- 同址多个断点只有**先命中者**的 command list 会执行（其余被吞）→ 要写成互斥条件断点：
  1F20 的 $rcx 低 12 位：#1 …0c8, #2 …390, #3 …4e0, #4 …550, #5 …910
  （`($rcx & 0xfff)` 分流，如 ==0x4e0 → #3）
- 输出用 pty：`script -q <out> lldb ...`（文件重定向 4KB 缓冲看不到小输出）
- 进程 TX（silently stopped）时 `kill -CONT <pid>` 可救活（→RX）
- 2026-12-29 02:10 用户重启后 terminal 88532 / window 4827（已登录 10014273545）

### 新发现（R128 preF）

- 8 个 preF block 的 writer 指令（各自不同的混淆 VM 地址）：
  b0 0x1434b0817 (movaps xmm0), b1 0x1434b07d5 (movaps xmm1, (%rsi,%r9)),
  b2 0x143554dfc, b3 0x1434d66a0, b4 0x143532fdc,
  b5 0x143836088, b6 0x1433bf031, b7 0x1433eb2b9
- dest (R128 buffer) = #3 的 rcx−0x450（同区时 #1 的 rcx−0x38）；b0 的 r9=0x792875e1 恰为偏移常数
- 写序：blocks1..7 先写，block0 最后（1434b0817 命中时 dump：block0=0，blocks1..7=preF）
- F 变换 in-place：0x140fa1aab / 0x140fa1abc（逐字节）；之后清零 0x141b21d14..
- preF 生成是 VM 算术：1c30 只 1 次（R128||D 160B）；1d10 在 4 次 1F20 时共 8 次（正常 hash 量）
  → 没有额外 SHA/HMAC（HMAC 2040=0 hits、T 16f0=0 hits）
- K2 清零依赖测试：#4 命中时 `memory write -s 8 $rdx 0 0` 清 $rdx(K2 out buffer) →
  流程没到 #5（r8=0x20 未出现）、陷入 watchpoint1 循环 → K2 是必需输入（间接）
- 读 K2 buffer 的 read-watchpoint：1 hit @0x141b212c3 → 通用 memcmp/strcmp（别当线索）
- 又否定：其他哈希(md5/sha1/sha512/sha3/blake2/shake)组合、带 domain 词的 sha256、
  6 种子16B块所有 subset XOR/加减、modified-IV SHA256 compression
- 1F20 r9 参数：#2=0x80, #4=0x70(可变), #5 随机（未解读）
- 陷阱：带 bp4 的 kdf29 lineage 会陷入 watchpoint1 无限循环（3.5MB/10915 次）

---

## 状态更新 2026-12-29（goal-184e2521 rounds 39–49）

### 修正：watchpoint 会导致流程 loop
- 设了 block1 watchpoint 后（kdf23 等），F 步之后 lldb 无限重触发此 watchpoint（循环），
  流程到不了 #5（r8=0x20）。kdf23 当年的“成功”其实也 loop 了。
- 去掉 watchpoint 的 kdf33（=kdf23 去 2 個 watchpoint set）走完 5 步（4x1F20 + 1434 dump + #5）。
- 设任何 watchpoint（staging 的 0x29af8e8 也一样）→ EXC_BREAKPOINT 雪暴 (0x141b21d6b, subcode=watch addr)。

### xmm1 来源追踪（140 个 load 断点）
- 全 VM 反汇编 /tmp/vm_full_disasm.txt (217MB)。真正写 xmm1 的指令 283 条；
  其中 140 条是 `mov* mem,%xmm1` load。
- 314 个断点（含非 load）→ EXC_BAD_ACCESS crash；140 load bp → 正常命中。
- 用 `lldb.process` 中 stop_reason==eStopReasonBreakpoint 的线程的 frame0 PC 得到 3 hit：
  0x14356df49 (movaps -0xfff5(%rdi,%r10),%xmm1)
  0x14342804f (movups -0x29(%r9,%rcx),%xmm1) ← block1 的 xmm1 来源
  0x1433fd4dc (movaps -0x710ffffe(%rcx,%rdx,2),%xmm1)
- 0x14342804f 命中时 r9=0x27af8e8, rcx=0x29 → 源 0x27af8e8
  = preF blocks1..7 的 staging array（+0x10=block2, ...）;
  此 session dump block1 (0x27af0a0) == [0x27af8e8] ✓
- staging 地址：同区不同 session 是 0x27af8e8 或 0x29af8e8（= #3 的 rcx+0x408 = dest+0x858）。
- watchpoint on staging 在 set 的瞬间报的 "Watchpoint 1 hit new value ..." 是 lldb 初始值报告
  （= 当时的值，非写命中）。#3 时 staging 已经填好（block1 值已在）。
- 生产者（谁写 staging）仍未找到 → 一切 watchpoint 都被 loop 破坏。

---

## 给审阅 agent 的提示词（可直接复制给人/agent）

```
请审阅这份文档和同目录的 WINDOWS_6416_NOTES.md，帮我看看有没有漏掉的可能方向。

已确认（都有动态调试证据）：
- D  = SHA256(login_le8 || pw_utf16le || "MQ"(utf-16))     (32B)
- K1 = SHA256(D || S1)[:16]，K2 = SHA256(D || S2)[:16]
- 接着产生 128 字节 preF（8 x 16B 块），逐块做 F 变换 -> R128
- source32 = SHA256(R128 || D)；secret32 = T(source32)；sig = HMAC-SHA256(key=record, msg=source32)
- T / F 是同一个 16 字节表的 bytewise 变换（细节见文档）

我卡住的点：preF 的 128 字节是怎么从已知输入（D, S1, S2, K1, K2 …）算出来的？
- 它没有调用 SHA256/HMAC（1c30 只 1 次 = R128||D 的 160B；1d10 总共 8 次 = 4 次 1F20 的正常量）
- 写 preF 的是 8 个各不相同的混淆代码地址（b0 0x1434b0817, b1 0x1434b07d5,
  b2 143554dfc, b3 1434d66a0, b4 143532fdc, b5 143836088, b6 1433bf031, b7 1433eb2b9）
- block1 的 xmm1 是从 staging array load 的（0x14342804f: movups -0x29(%r9,%rcx),%xmm1,
  源 0x27af8e8 = preF blocks1..7 连续 112B）；staging 在 #3 时已填好
- 已排除的候选：见文档「已试且否定」列表（sha256 组合、F/T、XOR 子集、其他哈希、
  modified-IV SHA256、PBKDF2/HKDF …）

请指出还可以是什么 / 我的推理有什么盲点。
```

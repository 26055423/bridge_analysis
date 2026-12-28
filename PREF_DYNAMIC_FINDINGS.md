# preF → R128 动态验证结果（build 6416）

日期：2026-12-29  
环境：隔离目录中的同 build 6416 `terminal64.exe`，Frida 挂钩 `0x140fa1810`（F）/`0x140fa1f20`（SHA-256 finalize）。  
未修改、未附加当前正在运行的 `C:\Program Files\MetaTrader 5` 实例；隔离探针已停止。  
这次用的是挂 `F` / `1F20` 的 **寄存器值**，不是只看断点地址。

## 0. 定论（2026-12-29 04:50 追加）：preF 是服务器 s252 明文字段

**preF 不是客户端从 D/S1/S2/K1/K2/session_key/f28/f35 计算出来的。** 它是服务器用默认 STARTUP_KEY 的 T 流密码加密的 **s252 认证响应**中的一个固定 128B 字段。客户端的动作是解密并读取它。

在终端 6416 上：

1. 交易函数调用 T 流密码（RVA `0xfa1520`，不是此前断点用的 `0xfa16f0`），输入 3561 字节、表指针 RVA `0x23d2060`（即 `STARTUP_KEY = 41b67f58380cf02d7b3908fe21bb4158`）；它就地解密 `s252`。
2. 解密后的 3561B 明文布局（两次独立登录一致）：
   - `s252[96:...]`：服务器名 UTF-16LE（MetaQuotes-Demo）
   - `s252[480:736]`：256B `session_key`
   - **`s252[788:916]`（0x314:0x394）：preF（128B）**
   - `s252[980:]` 起是 TLV：证书 TLV1 的 value 在 985，TLV28 在 2356，TLV35 在 3201（与 `s252_programs_capture1.json` 里的 TLS/程序字节完全一致）
3. F 的输入 `preF` 正好等于 `T_OUT[788:916]`；之后 `R128 = F_D(preF)`，`source32 = SHA256(R128||D)`。

**动态证据**：

- T_IN（解密前）与 T_OUT（解密后）都在 [frida_t_capture.log](analysis_capture/frida_t_capture.log)；
- 原始 3561B s252 密文/明文：[s252_ciphertext_3561.bin](analysis_capture/s252_ciphertext_3561.bin)、[s252_plaintext_3561.bin](analysis_capture/s252_plaintext_3561.bin)；
- 两次独立登录的 preF 都落在明文偏移 788，且 TLV 偏移不变；值随会话变化，记录在 [s252_pref_validation.json](analysis_capture/s252_pref_validation.json)；
- 用 `mt5native.py` 的 `startup_decrypt(t_in, STARTUP_KEY)` 计算出的结果与抓到的 T_OUT 逐字节相等；`startup_decrypt(t_in)[788:916]` 就是 F 的 preF。

**盲点**：

- 之前一直在本地输入（D/S1/S2/K1/K2/session_key/f28/f35）里找 preF 的生成公式；缺的输入是**服务器加密发来的 s252 报文**。preF 是其中的 header 字段，不是 s252 中 TLV28/35 程序的产物。
- 之前监控的 T 实现 `0xfa16f0` 不是这条路径；s252 解密用的是 `0xfa1520`。这也是“T 断点没命中”的原因。
- 因此以“本地 KDF/生成器”为目标的候选搜索不可能命中。`K1/K2/session_key` 等用于别处；preF 的原始来源是服务器。

**在 Python 库中的最小改动**：`mt5native.py` 的 `_login_v2()` 已经在 1624 行执行 `s252 = startup_decrypt(f.payload)`；只需再读取 `preF = s252[788:916]`（校验长度 128）。`s252` 总长度仍应为 3561。

以下第 1–6 节保留为 F_D/R128 与早期 watchpoint 的过程记录；其中“staging 生产者未知”和“需要找本地生成器”的下一步已被本节替代。

## 1. 已确认：F 是带 key 的 startup_decrypt，一次处理整个 128B

在 F 进入时抓到：

```
rcx  = preF buffer
edx  = 0x80 (128 bytes)
r8   = D (32 bytes)
r9d  = 0x20
```

key 的 32 字节：

```
85cdc01dcfd78424773a4d84298156e55802bee09650b330408e5b6bcd3e4b21
```

即 `D = SHA256(login_le8 || pw_utf16le || "MQ"(utf16))`。  
所以：

```
R128 = startup_decrypt(preF, key=D)     # 整个 128B 一次调用
preF = startup_encrypt(R128, key=D)
```

carry 跨整个 128 字节连续，**不是**按 16B 块分别重置。  
同时验证：

```
F_D(preF) == R128
SHA256(R128 || D) == source32 (1F20 #5 输出)
K1 = SHA256(D || S1)[:16]
K2 = SHA256(D || S2)[:16]
```

F 函数 `0x140fa1810` 的默认 16B 表分支要求 `r8==0 || r9d==0`；命中的 `0x140fa1aab / 0x140fa1abc` 位于 `r8 != 0 && r9d != 0` 的 keyed 分支（keylen 为 2 的幂时走该优化循环）。所以之前“preF→R128 用的是 STARTUP_KEY 的默认表”这个前提不成立。

### 直接后果

- 文档里三组 `PREFS` 数值上恰好是“对 R128 每 16B 块分别做默认表 T”的结果。若它们本来就是从 R128 反推的，则 `F(pre)==R` 是构造验证；即使它们是实测值，也不能再使用默认表/per-block 的 F 解释。
- **所有以 `T_default(R128)` 或 per-block `preF` 为目标的候选测试都应重做。**
- 以真正的 R128 为目标的候选测试仍然有效（R128 才是 `source32` 实际使用的值）。
- 现在的目标应是：**真正的 preF 生成器**。R128 只是 `F_D(preF)` 的结果。

## 2. 完整会话样本

完整数据（D/S1/S2/K1/K2/preF/R128/session_key/source32/f28/f35）在：

- [session_20261229_0353.json](analysis_capture/session_20261229_0353.json)

关键值：

```
D         = 85cdc01dcfd78424773a4d84298156e55802bee09650b330408e5b6bcd3e4b21
S1        = e96f8b0952a6e457501fe27bc27f6d7b
S2        = 6f7aa5994982a4629a2a8644e418bb5c
K1        = b1960febef35a3df60cacacf469bc5e3
K2        = f18634b5878f7d723cd9b469affd9da9
preF      = 473962fe41935716d0ed665f77919d0379363cba413814ec28c40e4a3d58b83722b177929abb6eb2dc6f0c5572cd8817f9b549ed4a5694b4a9bdb65bd97341ebf5d65d0936056c1c71a7aa193389e1a0a03c160d37760a67fb3fea0962e3af7e2022373b75fb62077e20a3c03f5cc22983853cb468759526875abcf1f4f6a3a3
R128      = c22d9b818c8b406d5de75cb5ff697a81224dc8a611a9ffa8047211332a231bee9e5e0606fbca5120f579b0c50c3eab7a964e3ac4c9cc9d705d8aae7af164ff898514cb73ee08e58ce20c5e37713d3e66589eecfb94f1235d5cb6705cb44381ae23cfd56f7fb71d810098cee7d69c708e02007fa822cdbde3e14f09d64ac4e267
source32  = 7a2fd4d491f1847a0e16a4f9ec8283fe7ae066e97279e820a33163e023b1a1ec
```

`session_key`（256B）、程序 TLV 等见 JSON；该 session_key 来自真实终端网络 F 调用（keyLen=256）的 key 指针。

## 3. 线程/时序修正

这次日志里有两个 1F20 组：

- 登录组：`r8=4`，ret `0x14427bb86`；`r8=16`，ret `0x14427bc64`。
- 交易组（preF 相关）：`r8=4`，ret `0x144465b91`；`r8=16`，ret `0x144465c65`；随后 F，ret `0x144465d36`；`#5` 经 `0x140fa1c30`。

登录组和交易组可能在同一个线程，也可能在不同 `ioport pool thread` 上。  
**preF 的 staging array 在交易线程的栈上**，关系是：

```
staging = 交易组 #3(ctx) + 0x408
        = F buffer + 0x858
```

它**不是**登录组 #1(ctx) + 0x820 的地址。之前用 `#1 ctx+0x820` 来设 watchpoint，会在登录线程的另一块栈上命中无关写/清理，或者在交易线程的错误地址上命中的只是 F/清理，抓不到拼接 preF 的生产者。

交易组 #3 时 staging 已经填好（与旧记录一致）；要抓生产者必须在交易组 #3 **之前**、交易线程上设 watchpoint。这里 #1 是登录组的 #1；交易组的第一个 1F20 就是 #3，所以不能依赖“同一线程的 #1”。

## 4. 本次 watchpoint 尝试的结果

在隔离探针上对 staging 设过硬件 watchpoint，命中的 PC 是：

- `0x7ff691767f0d`（登录线程上的 0x...1ff338 地址）
- `0x7ff6917718ed`（交易线程上按错误偏移设的 0x...3ff5d0 地址）

命中的值/时序都指向 #5 之后的清理/无关写，不是 preF 生产者。  
`0x140fa1aab` 处的 keyed 分支已经确认，但 staging 生产者的地址仍未定位。

## 5. 其他新数据和负结果

- `s252` 的 TLV28=840B、TLV35=360B。两次 Python v2 登录（同一账号/服务器）得到**完全相同**的程序字节和 f28/f35：
  - f28 = `0x80008c0cc2e01697`
  - f35 = `0x6bba6319299b9779`
  - 程序字节见 [s252_programs_capture1.json](analysis_capture/s252_programs_capture1.json) / [s252_programs_capture2.json](analysis_capture/s252_programs_capture2.json)。
- 在新完整会话上试过的简单关系（均无命中，目标为实际 preF 或实际 R128）：
  - session_key 切片/异或/startup cipher（keys=D/STARTUP/S1/S2/K1/K2/f28||f35）；
  - SHA256/SHA512/SHA1/MD5 的 session_key/切片/whole-hash 组合；
  - challenge solver 的 seed 基（D/S1/S2/K1/K2/f28/f35/session_key，add/xor 等）。
- 在旧三组数据上（只信 R128 目标；preF 目标是错的）试过且无命中：
  - RC4、AES-ECB/CBC、xxHash 32/64/XXH3、MSVC LCG、MT19937、xorshift、SplitMix、SHA counter-mode；
  - full H1/H2 后半、XOR 子集等。
  这些只是排除简单形态；preF 生成器仍未查明。旧三组 `PREFS` 的 preF 目标本身不可靠，新的搜索应以实际 preF / 实际 R128 为准。
- 运行期 F 调用点/调用栈代码是混淆的；静态反汇编在 0x144465d36 一带不是可读代码。动态 dump 见 `analysis_capture/dump_CODEDUMP_*.bin` 和 `frida_code_capture.log`。Frida 的 `returnAddress` 在此处受栈/混淆影响，不能当普通 call site 反推。
- 交易组 #3 之前 staging 已填好；K2 在 #4 才计算，因此 preF 不依赖 K2 的结论仍然成立（K2 清零导致流程停住只说明 K2 在后面还有用）。

## 6. 建议的下一步

1. **重做候选搜索**：目标用实际 preF（或 `T_D(R128)` whole-128），不要再用 `T_default(R128)` per-block。以新完整会话的 D/S1/S2/K1/K2/session_key/source32 和静态 f28/f35/程序字节为输入。R128 为目标的旧结果仍可保留。
2. **抓 staging 生产者**（最有希望）：
   - 在同一个终端进程内先得到一次交易组的 staging 地址（本次进程上是 `0x966f3ff1b8`，线程 25884），然后对同一工作线程设置硬件 watchpoint，并触发一次重新登录（同进程，菜单 File -> Login to Trade Account）。工作线程/栈被复用时，下一次 preF 生产者会写到同一地址。
   - 若不能保证同线程，用 Stalker 在 ioport pool threads 上跟踪交易组 #3 之前的调用，或对 ioport 池线程的栈地址做多候选 watchpoint。
3. **硬件 watchpoint 的正确用法**：Frida `Process.setExceptionHandler` + `thread.setHardwareWatchpoint(0, addr, 8, 'w')`；在异常处理里读 `nativeContext+0x68`（Dr6）区分本次 watchpoint 与虚拟机 single-step/breakpoint，命中后立即 `unsetHardwareWatchpoint`。旧 lldb 的 loop 不能直接推出“任何 watchpoint 都不可用”。
4. 如果 preF 产生自 VM/程序解释器：在交易线程 #3 之前用 Stalker 的 call events 找 `0x142ed4000-0x143d8ea0e` 区间或动态 `.cod0` 的调用目标，结合 `K1/K2/D/S1/S2/session_key/f28/f35` 做差分/taint；目前看它不像一个直接的标准 hash/AES/启动 cipher。

## 原始文件

- [frida_code_capture.log](analysis_capture/frida_code_capture.log)（完整 F/1F20 捕获 + 运行时代码 dump 事件）
- [frida_watch_attempt.log](analysis_capture/frida_watch_attempt.log)（硬件 watchpoint 命中记录）
- [analyze_captured.py](analysis_capture/analyze_captured.py)（本次离线关系检查脚本）

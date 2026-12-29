# MetaTrader 5 build 6416 原生连接测试（2026-12-29）

范围：验证原生 `MT5Session` 的登录、同步、行情、历史、command 108 交易，并用隔离终端抓取一条终端侧有效 108 的 HMAC 证据。所有测试脚本、日志和已知答案都在 `native_test/`。**未修改 `D:\Projects\Tongpin` 下的任何代码或文档**；测试中的修复仅做进程内 monkey-patch。

## 结论

- **原生登录、同步、行情订阅可用**：使用 build 6416 profile、raw access point 和 Frida/KDF 验证通过。
- **当前 Tongpin 提交 `ab36e4e` 的 command 108 HMAC 方向是反的**。隔离终端抓到的有效 108 证明正确公式是：

  ```text
  HMAC-SHA256(key = 32-byte source32, message = 800-byte trade record)
  ```

  不是当前代码里的 `HMAC(key = record, message = source32)`。旧代码的 HMAC 方向反而是正确的，提交 `ab36e4e` 把它改反了；对应的单元测试也把错误方向写成了断言。
- **仅把方向改回来仍不能原生交易**。在进程内改回正确方向后，使用终端抓到的有效 800B record、压缩/不压缩、订阅 symbol、以及终端实际连接的 `116.62.120.28:1950`，command 108 仍然全部是 `ConnectionError: server closed the connection`。因此还存在第二个独立问题；当前不能认为原生交易已实现。
- **第二个核心问题已定位到 auth/sync 层级**：静态 v2_template auth 登录只能得到 `s252` 3561B / offset12=0 的 limited session；用终端针对当前 S1 现场生成的 auth 请求可得到 `s252` 3129B / offset12=2 的 full-auth session（TLV28/35 为 480/288）。但 full-auth 之后原生 sync 仍被服务器关闭；`_login_v2` 同时硬编码了 s252 3561 和 sync 1028。source32/HMAC 目前尚未在完成登录后被服务端验证。
- **XAUUSD 复测（市场开盘）也不能解决**：`116.62.120.28:1950` 的 build 6416 端点登录成功，实时报价 XAUUSD bid/ask = 3592.93/3593.72，说明市场是开的；原生发送 0.01 lot XAUUSD 市价单（使用正确 HMAC、终端同款 `placed_type=1`/`deviation=100`/`expert_id=6416`、`fill_policy=1`）仍然在收到 TradeResult 前 `server closed the connection`，没有成交/持仓。可见问题不是“市场休市”，也不是 AAPL/FX 特例。
- 终端账户在同一时间段能从终端成功发送 AAPL 市价单（服务端返回 `Market closed`，无成交），说明账户/交易权限本身没有问题；问题在原生会话或 108 的会话/报文路径。
- **端点变化**：`194.164.179.214:443` 现在 251 challenge 宣告 server build **6418**（6416 profile 会报 `unexpected 251 challenge payload`）；`116.62.120.28:1950` 仍宣告 build 6416。继续测 6416 时应使用 1950 端点，或更新 profile/代码到 6418。
- native command 102 历史请求目前返回 `ValueError: invalid bar header bounds`（EURUSD 1 小时范围），需要另查。

## 环境

- 账户：`10014273545`，`MetaQuotes-Demo`，build `6416`，`native_profile_6416.json`。
- 原生登录测试端点：`194.164.179.214:443`（测试期间升到 build 6418）、`116.62.120.28:1950`（测试期间为 build 6416，隔离终端当前实际建立的 1950 连接）。
- 终端探针：`D:\Projects\mt5_6416_probe\terminal64.exe`（build 6416），独立 portable 数据目录；未附加到运行中的实时终端（PID 15580）。
- 终端侧 Frida hook：
  - `0xfa2040`：HMAC-SHA256 helper，捕获 800B record、32B source32、输出。
  - `0xfa1810`：F KDF，捕获 preF、R128。
  - `0xfa1f20`：32B SHA 输出，捕获 source32。
- 账户临时限流：多次失败 108 后，服务器一度拒绝该账户/来源登录；等待后恢复过。XAUUSD 复测前最后一次只读登录/行情成功，持仓 0、挂单 0；XAUUSD 108 在收到结果前被断连，没有产生持仓，也未能留下订单。

## 终端侧有效 108 的 HMAC 证据

终端探针用 MQL5 脚本发送 `AAPL` exchange buy 1.0，终端日志：

```text
06:31:32.801 Trades '10014273545': exchange buy 1 AAPL at market
06:31:32.994 Trades '10014273545': failed exchange buy 1 AAPL at market [Market closed]
```

Frida 捕获：

- F KDF：`preF = a78a6b26...`，`D = 85cdc01d...`（与密码派生一致），`R128 = 22fe21ae...`。
- `source32 = SHA256(R128 || D) = 7a104f67de7f71d688920a45ab0904307960a7d7237ec68f388f3760724c61a9`。
- HMAC helper 参数：
  - `rcx = 0x270c64d3502`，长度 `0x320`：内容是可解析的 800B record（`AAPL` 在偏移 288，100000000 volume units 在偏移 352，`trade_type=4`，`login=10014273545`）。
  - `r8 = 0x7b89ffb2f0`，长度 `0x20`：即上面的 `source32`。
- 实际输出签名：`032dd4f44185337b3ebfb39ba7e78ff65716f912d88c4c3e77df775cacabbf91`。
- 验证结果：
  - `HMAC(key=source32, msg=record)` 与输出一致：**True**。
  - `HMAC(key=record, msg=source32)` 与输出一致：**False**。
  - `source32` 与终端 1F20 输出一致：**True**。

完整 record、source32、签名、preF、R128 在 [`native_test/terminal_hmac_kat.json`](native_test/terminal_hmac_kat.json)，原始捕获在 [`native_test/hmac_probe.log`](native_test/hmac_probe.log)。

另外，终端 record 与当前 `build_trade_record` 同参数构造的 800B record 对比，除了 request_id 外还差这几个终端会填写的字段：

- 偏移 500–501：终端为 `02 01`，native builder 默认 `00 00`；
- 偏移 508 `placed_type`：终端 `1`，native `0`；
- 偏移 560 `deviation`：终端 `100`，native `0`；
- 偏移 600 `expert_id`：终端 `6416`，native `0`。

这不解释本次“连上就关闭”，因为下面使用终端有效 record 模板的测试仍然关闭；但实际的原生下单 builder 应确认这些字段是否需要补齐。

也就是说，`WINDOWS_6416_NOTES.md` 里把 helper 的 `rcx` 当成 HMAC key、`r8` 当成 message 的标注是反的。就标准 HMAC 语义而言，**32B source32 是 key，800B record 是 message**；`source32` 不应被称为“HMAC message”。

## 原生 command 108 测试

以下测试都使用 build 6416 profile 和账户 `10014273545`：

| 测试 | HMAC | record | 传输 | 结果 |
|---|---|---|---|---|
| 当前代码（提交 `ab36e4e`）发 volume=0 / 平不存在仓位 / 远价 pending | 当前反向 | `build_trade_record` | 压缩 | server closed |
| 进程内改回 `HMAC(key=source32,msg=record)` | 正确 | 原生记录 | 压缩 | server closed |
| 同上，使用终端抓到的 800B 有效 record（只改 request_id） | 正确 | 终端 record | 压缩 | server closed |
| 同上 | 正确 | 终端 record | 不压缩 | server closed |
| 同上，先订阅 AAPL | 正确 | 终端 record | 压缩 | server closed |
| 同上，连终端当前 1950 端点 | 正确 | 终端 record | 压缩 | server closed |
| 1950 端点，XAUUSD 0.01 市价单（市场开盘，实时报价 3592.93/3593.72） | 正确 | 原生 XAUUSD record（placed_type=1, deviation=100, expert_id=6416, fill_policy=1） | 压缩 | server closed，无 TradeResult |

对照测试：

- 原生读取：`quote` 订阅 EURUSD 成功收到 bid/ask，说明登录后的加密通道和客户端发送路径本身可用。
- 原生历史：command 102 的 EURUSD 请求失败在 `ValueError: invalid bar header bounds`（解析器认为 bar container header 的 size 字段为负）；尚未用 XAUUSD/更早时间范围复测。
- 终端侧：同一账户、同一 build、终端发送 AAPL 1.0 市价单，服务端返回 `Market closed`，说明终端侧 108 签名被服务端接受。

所以，**把 HMAC 方向改回正确后仍有第二个阻塞项**。目前已经排除：record 布局（用终端有效 record）、压缩标志（两种都试）、symbol 订阅、443/1950 端点、以及读取命令的会话加密。剩余嫌疑：

1. 原生会话的 32B `source32` 虽然本地公式已验证，但服务端实际使用的 HMAC key 可能不是这个值（需要一次服务端可验证的来源对照）。
2. 原生 v2 登录/sync 没有开启终端侧的 trade permission / flag（终端 108 分支有 `flag & 1`；当前原生固定发 TLV 85 + HMAC）。
3. 最终 108 payload 的 838 字节布局/前缀/TLV，或者 108 需要走的连接/会话状态与当前 `make_signed_trade_payload` 不同。
4. 终端在登录后还发送了当前 v2_template 中没有的某条命令，或交易走单独连接/会话；终端当时同时存在 443 和 1950 两条 TCP 连接。

## Review 发现（针对用户新提交）

### A. 必须修正：HMAC 方向（当前代码是错的）

- `mt5native.py:1477` 注释写 `HMAC key = 800-byte record, msg = source32`，方向反了。
- `mt5native.py:1481` 当前：
  ```python
  sig = hmac.new(record, trade_key, hashlib.sha256).digest()
  ```
  应为：
  ```python
  sig = hmac.new(trade_key, record, hashlib.sha256).digest()
  ```
- `mt5native.py:1656` 说“source32 ... is the HMAC message”；实际它是 HMAC key。
- `native_sign.py:66-82` 的 `sign_record` / `signed_trade_payload` 也是 `record` 作 key、`source32` 作 message；与终端证据相反。
- `tests/test_mt5native.py:83` 断言 `hmac.new(rec, key, ...)`，当前测试通过只是因为断言跟着错误实现走；应改为 `hmac.new(key, rec, ...)`。
- 旧实现（提交前的 `hmac.new(trade_key, record, ...)`）方向是对的。提交 `ab36e4e` 不是修复，而是回归。

注意：**该修正还不足以让原生交易工作**（见上）。先不要把它当成完整修复。

### B. 第二个阻塞项：原生 108 仍被服务端关闭

当前代码在原生会话上发 command 108 一律被关闭；即使 HMAC 方向修正、使用终端有效 record、改压缩/不压缩/端点/订阅，仍然关闭。涉及的可能方向见上。下一步应抓取终端实际发送的 108 最终 payload（838B 前缀/TLV 是否与当前实现一致）以及终端登录后的 trade permission/连接选择，再与原生会话逐项对照。

### C. 历史 command 102

`history_bars("EURUSD", now-3600, now, max_bars=5)` 解析失败：`ValueError: invalid bar header bounds`。这可能是 6416 的 bar 响应布局/时段语义问题，也可能与请求范围有关；服务器限流恢复后用 XAUUSD 和过去月份复测。

### D. 文档/CLI 陈旧（未修改，仅记录）

- `Tongpin/bridge/native_mt5/README.md` 仍写 6416 `trade_key` 未解决、不能发送 108；与当前已接入的 preF/source32 代码矛盾。
- `native_trade.py` 的 `new_session()` 和 `own_native_login.py` 不设置 `session.v2_template`；只有 `native_session.py` 设置。直接跑 README 的 CLI 仍走旧握手，不能用于本次 6416 原生测试。
- `send_trade` 的 “auth TLV 27 missing” 错误文案对 6416 已不适用。

## Follow-up 2（08:34–08:44）：终端 auth 换取 full-auth session，但 nativesync 仍被关闭

- 用 profile/fresh hello/auth/sync、K1/S2 更新，原生登录请求的 `s252` 一直是 **3561B、header offset 12 = 0**，属于 limited session。
- 设计了跨连接 auth handoff：原生连接先拿到 s251 challenge S1，终端登录时用 Frida 把它收到的 s251 challenge 改成这个 S1；终端随后生成的 268B auth request 交给原生连接发送。这样原生连接拿到的仍是 **3129B、offset 12 = 2** 的 full-auth s252（TLV28 长度 480、TLV35 长度 288；普通 limited 为 3561B、840/360）。s252 的 `offset 12 = 2` 与 full auth 强相关。
- 验证 K1：终端的 `auth[24:40] == SHA256(D||S1)[:16]`；`auth[8:24] == challenge_response(S1)`。因此 auth 的 K1/challenge 算法是对的，但 **静态 v2_template 的 auth 只能换到 limited session (flag 0)**。
- 原生代码的 `_login_v2` 硬编码 `len(s252) == 3561`；把长度检查放宽后，终端 auth 换来的 full-auth s252 被解析，但随后服务器在 **sync 阶段仍关闭连接**。
- 尝试了以下组合，均仍在 sync 阶段被关闭：
  - profile sync 1028B；
  - 终端 XAUUSD sync 722B；
  - 让原生 hello 使用终端同一个 hello，并用终端 s251 改写服务端 challenge 后再发送终端 auth（hello 对齐后仍然收到 full-auth 3129B s252，然后 sync 关闭）。
- 结论更新：目前最强的阻塞点已经不是单纯的 HMAC/source32，而是 **有限 auth vs full auth** 以及 **full-auth s252 对应的 sync 请求**。终端 auth 可以让原生拿到 full-auth s252，但 native 现有 sync template 无法完成 sync；可能需要用 terminal 生成的、对应 480/288 challenge 程序的 sync，或解析 s252 TLV28/35 后重建同步请求。

## Follow-up（07:00–07:20）：终端 XAUUSD 成功、真实 LZO、s252 会话差异

- 终端侧 0.01 lot XAUUSD 市价单成交并自动平仓：buy 3595.30、sell 3594.77，余额 99999.74，最终 0 positions / 0 orders。这说明市场、账户、终端签名和交易路径都正常。
- 抓到了终端 XAUUSD 108 的完整明文和压缩 envelope：
  - 明文均 **838 字节**，帧 flags=3（FINAL|COMPRESSED）；
  - 终端使用真实 LZO 压缩，open envelope 189B、close envelope 212B。
- 用终端有效的 AAPL Market-closed 108 envelope，将签名替换为**当前原生会话 source32 的 HMAC**、request_id 换成新值，验证解压结果完全一致后，经原生会话发送：仍然 `server closed`。因此“原生用 LZO-store / 未压缩”不是唯一阻塞项，真实 LZO 也不足以通过。
- 尝试用终端新的 hello/auth/sync 替换 profile 模板、并更新 K1/S2 后，登录/同步仍成功，但原生 `s252` 头部字段 `offset 12` 始终为 `0`；终端对应字段为 `2`。K1/S2 的更新没有改变该字段。目前不知道它具体代表什么（可能与会话认证模式/终端权限有关），但这是原生与终端在服务端响应上的稳定差异。
- 原生 source32 的本地公式仍与终端 KAT 一致；由于 108 始终被关闭，还缺少服务端侧的直接验证。
- 当前 443 接入点已升到 **build 6418**；`116.62.120.28:1950` 仍为 build 6416。XAUUSD 终端交易走 1950。

## Follow-up 3（08:49–08:54）：账号 5060920701 也不是账号权限问题

- 用隔离终端登录用户提供的账号 `5060920701`（MA DEMO3 / Forex Hedged JPY），捕获其自身模板：
  - hello 128B（offset 16 的 login = 5060920701）
  - auth 268B
  - sync 722B
  - 终端 s252：**4257B、offset12 = 2**（full auth）
- 把该账号自己的模板交给原生登录（只放宽 s252=3561 和 sync=1028 的硬编码）：
  - 原生拿到 **s252 4257B、offset12 = 0**（limited session）
  - 随后服务器关闭连接
- 这与旧账号 `10014273545` 的表现完全同型：终端侧 full auth（flag 2），原生静态模板仍 limited（flag 0），长度差异只是账号/会话数据不同。因此当前观察不支持“旧账号权限问题”；问题仍在 native 的 auth 生成/session。
- 用旧账号模板只改 hello login/K1/S2 去登录 `5060920701` 会在拿到 s252 前被关闭；新账号必须使用自己的模板（至少 hello/auth/sync）。
- 本次没有 attach 到 live terminal PID 15580；隔离终端和原生连接均未执行交易。新账号密码未写入 bridge_analysis。

## Follow-up 4（08:57–09:05）：full-auth sync 已打通，native 108 返回 TradeResult

- **跨连接 sync 的可行路径已经跑通**：
  1. 终端走本地 TCP proxy（127.0.0.1:19600），并保留对原生 S1 的 s251 改写。
  2. 终端现场 auth 发给原生连接；原生拿到 full-auth s252（本次 **3489B、offset12=2**；此前出现过 3129B，full-auth 长度不固定）。
  3. 原生 helper 把 full-auth s252 写入文件，proxy **丢弃终端自己服务器返回的 s252**，把该 full-auth s252 注入终端。
  4. 终端用这个 s252 生成 command-12 sync（722B）；proxy 用 s252 的 session key 解密并保存。
  5. native 不再发送自己的 sync 模板，而是发送终端生成的这份 sync；服务器接受了，`login_ok = True`，不再关闭连接。
- 随后 native 用 **正确 HMAC 方向**（`HMAC(key=source32, msg=800B record)`）和终端真实 LZO 的 AAPL 市价单继续测试 command 108：服务端返回 `TradeResult`，`status=10018`（Market closed），`positions=0 / orders=0`。这证明 full-auth session/sync、HMAC 和 source32 已被服务端接受；AAPL 因休市没有成交。
- 关键实现细节：MT5 terminal 的 MT5 socket 使用 **ConnectEx**（通过 WSAIoctl 的 SIO_GET_EXTENSION_FUNCTION_POINTER 取得），不是 `ws2_32.connect`/`WSAConnect`。`WSAID_CONNECTEX` 的实际 GUID 是 `25a207b9-ddf3-4660-8ee9-76e58c74063e`。必须 hook 并改写 ConnectEx 的 sockaddr，才能让终端流量进入 proxy。
- 本次终端的 `s252` 是 3489B/flag 2，不是此前固定的 3129B；native 代码必须允许 s252 长度动态变化（`len(s252) > 1000`），sync 使用从终端捕获的 722B，不再硬编码 1028/3561。

## Follow-up 5（09:05–09:07）：native XAUUSD 108 已实际成交并平仓，goal 完成

- 本次 full-auth s252 为 **3489B / flag 2**（`s252` 长度在 3129/3489 间随会话变化；代码必须动态接受，不再固定 3129 或 3561），终端生成的 sync 仍为 722B；native 用该 sync 登录成功。
- 原生 command 108 已在 XAUUSD 上实际成交：
  - 开仓：0.01 lot buy，`status=10009`，deal `152949906152`，ticket `153115594027`，成交价 `3612.76`；open 请求使用终端真实 LZO envelope，只更新 request id、price=0（市价）和 HMAC。
  - 平仓：0.01 lot sell，`status=10009`，deal `152949906155`，ticket `153115594030`，成交价 `3612.57`；close 请求由 `build_trade_record` 新建，并用 LZO1X store 压缩，服务端接受。
  - 平仓后 `positions=[]`、`orders=[]`，账户平坦。
- 这同时验证了：
  - 正确 HMAC 方向 `HMAC(key=source32, msg=800B record)` 被服务端接受；
  - source32 由 `SHA256(R128 || D)` 得到，`preF` 路径正确；
  - full-auth session、terminal 生成的 722B sync、XAUUSD 108 全链路通过。
- 额外验证：同 session 的 AAPL 市价单返回 `status=10018`（Market closed），无成交，和终端行为一致，进一步确认 HMAC/session 被接受。
- 账号状态：`10014273545` 0 positions / 0 orders；live terminal PID 15580（账号 5060920701）未操作；Tongpin 未修改。

## Follow-up 6（09:10–10:10，standalone goal round 1）：auth 的完整 SHA256(D||S1) 是 full-auth 的关键

- 对比终端现场 auth 与静态 `v2_template` auth（均 268B）发现：
  - `auth[8:24] = challenge_response(S1)`
  - `auth[24:56]` 是 **完整的 32 字节 `SHA256(D||S1)`**，不是只有 16 字节 K1；
  - 也就是说之前代码写的 `auth[24:40]=...[:16]` 只填了前一半，`auth[40:56]` 留下了旧会话的第二半。
- 用终端现场 auth 做逐字段篡改（每次只改一个字段），结果：

  | 篡改 | s252 结果 |
  |---|---|
  | 不改（正常 terminal auth） | 3489B / flag12=2 full |
  | `auth[96:268]` 清零 | 3489B / flag12=2 full |
  | `auth[0:8]` 随机 | 3489B / flag12=2 full |
  | `auth[72:80]` 随机 | 3489B / flag12=2 full |
  | `auth[56:72]`（S2）随机 | 3489B / flag12=2 full |
  | `auth[40:56]` 清零 | 3489B / flag12=0 limited |
  | `auth[40:56]` 随机 | 3489B / flag12=0 limited |

  结论：`auth[40:56]`（即 SHA256(D||S1) 的后 16B）是 full/limited 的关键；auth tail、`[0:8]`、`[72:80]`、S2 都不是 terminal 独有输入。
- 但是，仅把静态 auth 的 `[24:56]` 更新为完整 SHA256(D||S1)，仍不能直接复用：
  - profile hello + profile auth + 完整 hash → server closed；
  - 旧 terminal hello/auth 对 + 完整 hash/S2 随机 → server closed；
  - 新 terminal hello + 静态 auth + 完整 hash → server closed。
  - 在 terminal 进程仍运行、使用其刚捕获的 fresh hello 时，静态 auth + 完整 hash/S2 随机/head/f72 随机/tail 清零仍 -> server closed（该 terminal 的 s251 改写因无 native_s1 超时，但其 hello 是实时捕获的）。因此“仅仅 hello 新鲜/terminal 活跃”也不足以解释静态 auth 的失败。
  - 反向测试：terminal 现场 auth + **profile hello**（hello 与 auth 来源不同）仍 -> s252 3489B / flag=2 full。因此 server 不要求 hello 与 auth 的固定 client ID 相同；问题确实在 auth 请求本身。
  - 静态 profile hello/auth + 完整 hash + S2/head/f72 随机 + tail 清零仍 -> server closed。已知字段中，challenge/full-hash 之外的单字段随机/清零都不影响 terminal auth 的 full 结果；但整套静态 auth 仍不通过，说明还存在终端生成 auth 的**会话/客户端身份绑定**（还没有定位到显式字段）或我们未识别的 auth 生成逻辑。仅靠拼装已知字段尚不足以独立登录。
  - **profile 字段本身可用**：terminal auth 只把 `[0:8]`、`[56:72]`、`[72:80]`、`[96:268]` 换成 profile auth 的对应值，仍得到 `s252 3489B / flag=2 full`。这排除了“profile 的这些字段必然无效”的假设。
  - **静态 auth 的字段计算本身确认正确**：在静态测试的 `_login_v2` 注入点写出实际发送前的 auth，校验到 `auth[8:24]` 等于 `challenge_response(S1)`、`auth[24:56]` 等于完整 SHA256(D||S1)；但服务器仍在收到 252 前关闭。因此不是“full hash 没算对”或“字段没替换”，剩余问题在 auth 请求的其他服务端绑定/生成路径。
  - 下一步要直接抓 terminal.auth 请求的生成路径（或服务端对该 auth 的校验路径），而不是继续猜字段。当前无法把静态 auth 独立提升到 full。
- **Windows CryptoAPI 签名排查**：在 terminal 登录的 HELLO→AUTH 生成窗口内 hook `BCryptSignHash`、`CryptSignHashW/A`、`CryptSignMessage`、`NCryptSignHash`，没有观察到任何 sign 调用；较宽的 crypto hook 只看到证书链/公钥验证（`BCryptImportKeyPair`/`BCryptVerifySignature`，多为 CRYPT32 验证服务器证书）。因此 auth 中尚未解释的绑定**不是**这些 Windows 签名 API 直接产生的；更可能在 terminal 内部实现或服务端会话状态。下一步需要用 Stalker/内存写跟踪定位 auth 268B 的生成函数。
- 因此目前还剩 **hello/auth 的新鲜度或配对校验**（以及可能的其他服务端状态）没有复现；不能把“改成 32B hash”当作 standalone 已完成。下一步需要隔离：同一新 hello 下，terminal auth 与静态 auth 的差异字段，找出导致 close 的剩余约束；然后再处理 full-auth sync（目前仍依赖终端生成的 sync）。
- 当前 Tongpin 源码仍只写 `auth[24:40]`；即使只做最小修正，至少也要把 `[24:56]` 写成完整 SHA256(D||S1)。

## Follow-up 7（goal round 6）：full-auth sync 已独立，标签 134 需 XOR 0x44

- 用 terminal 现场 auth 得到 full-auth `s252 3489B / flag=2` 后，改回 **native profile sync 1028B**（不再使用 terminal 生成的 722B sync），但修正了 sync 的 tag 134：
  - tag 88 的 `login_id` 与 native `login_value_wrapper_v2` 一致（`0x53b65f8c3e71cf95`）；
  - terminal sync 的 tag 134 为 `0xca01f7f3d435130b`，native 计算为 `0xca01f7f3d435134f`，正好相差 `0x44`（XOR 和减法均为 0x44）；反推 f35 也正好差 0x44；
  - 将 tag 134 修正为 `extended ^ 0x44` 后，native `login_ok = True`，s252 仍是 3489B/flag2，source32 正常，随后 AAPL command 108 返回 `status=10018`（Market closed），positions/orders 均为 0。
- 这说明 **full-auth 的 command-12 sync 不再需要 terminal 生成**；当前 terminal 仅剩“生成 auth 请求”这一项依赖。`login_value_wrapper_v2` 的 extended/tag134 路径中有一个与 terminal 差 0x44 的常量/求解误差，后续应修正 `_J_WRAP_V2` 或 f35 求解。
- 已进一步定位：把 `_J_WRAP_V2` 从 `0x4367468243407` 改成 `0x4367468243443`（即 XOR 0x44）后，用同一 S1/s252 计算得到 `extended = 0xca01f7f3d435130b`，与 terminal sync 的 tag134 完全一致；tag88 也仍一致。因此 0x44 偏差来自 `_J_WRAP_V2` 常量，而不是 f35 求解器。
- 静态 auth 仍然被服务器 close；因此独立 native 登录还差 auth 请求的剩余绑定。

## Follow-up 8（auth 生成路径定位）：auth 发送调用栈进入 `.cod0` VM

- 用普通 terminal 登录（账号 5060920701）在 `send`/`WSASend` 处抓取 268B AUTH_FRAME 的调用栈，模块基址 `terminal64.exe = 0x7ff74d810000`。解析后的终端的帧：
  - `.text` 网络发送/循环：`0x1380d6d`、`0x13808fb`、`0x137519d`、`0x138237b`、`0x1381d55`、`0x1388863`、`0x13887ad`、`0x1aee9db`
  - **`.cod0` VM：`0x427d303`**（位于 268B auth 发送调用链上）
- `.cod0` 是 VM/虚拟化代码区，不能用普通 x86 反汇编直接读；auth 请求的生成逻辑很可能在该 VM 内。这解释了为什么：
  - Windows CryptoAPI sign hook 没看到 auth 生成调用；
  - 只拼装已知字段无法让静态 auth 通过（VM 内还有未显式化的生成/绑定状态）。
- 下一步需要用 Stalker/VM 执行跟踪从 `.cod0` 的 `0x427d303` 附近回溯 auth 268B 的写入，或者找到 VM 中 auth 生成函数的内部实现。
- 进一步把 auth 的 full hash 与 SHA256 实际调用对上：捕获 `0xfa1f20`（SHA256 final）的 32B 输出，其中 `1e606b3892e4eac819f2d0c4c1146653785d067598fcfef59ad5032e40f8d8d7` 正好等于 auth 明文 `[24:56]` 的完整 SHA256(D||S1)。该次 SHA256 final 的调用者同样在 `.cod0`，RVA **`0x427bc64`**；auth 252 发送调用者为 `.cod0 RVA 0x427d303`。
- 这说明 auth 的 full-hash 计算也在 VM 内：`0x427bc64`（SHA256 final 调用点）和 `0x427d303`（auth 发送调用点）是后续 VM 追踪的两个锚点。仍未能复现 VM 内生成/绑定的完整逻辑。
- 本轮仍未实现独立 auth；sync 的 native 修复已在此前完成。

## Follow-up 9：static auth 在“同账号 live terminal 活跃”时第一次拿到 full-auth

- 账号 `5060920701`（MA DEMO3）的 live terminal PID 15580 保持登录；使用该账号自己的 hello/auth 模板，并把 `auth[24:56]` 更新为完整 SHA256(D_new||S1)，`auth[56:72]` 随机化后，native 静态登录拿到：
  - `s252 = 4257B`
  - `flag12 = 2`（full auth）
  - 随后在旧 sync 722（未带 tag134 修正）处被关闭；但 **auth 已经是 full**。
- 同一账号之前未更新 `auth[24:56]` 时只有 `s252 4257B / flag=0` limited，说明完整 hash 是必要修复。
- 反向对照：
  - 账号 `10014273545` 在**没有同账号已授权 terminal session** 时，静态 profile auth + 完整 hash 仍 `server closed`；
  - 旧账号 terminal 进程连接着 1950 但尚未 authorized 时，静态 auth 仍 `server closed`；
  - 旧账号用 terminal 现场 auth（terminal 进程连接活跃）则 full。
- 这提出了一个更强的假设：server 可能在 full-auth 时要求 **同账号有活跃的、已授权的 terminal session**；静态 auth 本身正确也可能因缺少该 session 被拒。由于不能用 live terminal 做“关闭后对照”，也暂时无法让旧账号 terminal 完成授权，该假设尚未最终确认；但它比“字段遗漏”更能解释目前所有组合。
- 若该假设成立，则“完全不依赖 terminal”在协议/服务端策略层不可实现；可实现的最优形态是“terminal 保持登录，native 独立完成 auth hash、sync、108”。需要用户确认是否允许短时停掉 live terminal 做无-terminal 对照，或提供第二个可授权的测试账号。

## Follow-up 10：静态 auth + 活跃 live terminal 完成 full native 登录

- 账号 `5060920701` 的 live terminal PID 15580 保持登录；native 使用该账号自己的 `demo3` hello/auth/sync 模板：
  - `auth[24:56]` 更新为完整 SHA256(D_new||S1)；
  - `auth[56:72]` 随机化；
  - **不使用** terminal auth handoff，也不使用 proxy；
  - `login_value_wrapper_v2` 的 extended 应用 `^ 0x44`（`_J_WRAP_V2` 修复）；
  - 使用该账号的 sync 722 模板。
- 结果：
  - `login_ok = True`
  - `s252 = 4257B / flag=2` full
  - `summary` 显示 `synchronized=True`、`server_identity_verified=True`、`account_identity_verified=True`
  - `symbols=13039`、`balance=98604.0`、`positions=0`、`orders=0`
- 这证明只要同账号 live terminal 已登录，native 可以独立完成 full-auth（完整 hash 修复）和 sync（J_WRAP 修复），不再需要 terminal 现场 auth/proxy。
- 本测试后续 AAPL 记录补丁因压缩流中旧 login 不是字面量而中止，trade 没有发送；账户保持 0 positions / 0 orders。下一步应构建新账号的 trade record 或直接用 XAUUSD 记录做 command 108 验证。
- 仍未确认的是：**如果 live terminal 不活跃，静态 auth 是否能 full**。旧账号在没有已授权 terminal session 时静态 auth 仍 close；由于不能用 live terminal 做对照，该假设还缺最后证据。

## Follow-up 11：静态 auth + 活跃 live terminal 下 native XAUUSD 开平仓成功

- 账号 `5060920701` 的 live terminal PID 15580 保持登录；native 不使用 terminal 现场 auth、不使用 proxy：
  - 静态 `demo3` hello/auth，`auth[24:56]` 完整 SHA256(D||S1)，S2 随机；
  - `_J_WRAP_V2` 的 extended 使用 `^ 0x44`；
  - 使用 demo3 的 722B sync 模板。
- `login_ok=True`，`s252=4257B/flag=2` full，symbols=13039，balance=98604.0。
- 随后 native XAUUSD **实际开仓并平仓**：
  - open：`status=10009`，deal `59559460096`，ticket `59981111040`，0.01 lot，价格 3606.88；
  - close：`status=10009`，deal `59559460146`，ticket `59981111092`，价格 3606.69；
  - 最终 `positions=[]`、`orders=[]`。
- 这验证了：在 live terminal 已登录的前提下，native 可独立完成 auth 完整 hash、sync 的 J_WRAP 修正、HMAC/source32 和 XAUUSD command 108；**不需要 terminal 现场 auth，也不需 proxy**。
- 仍缺的只有“无活跃 terminal session”对照：旧账号无已授权 terminal session 时静态 auth 仍 close；live terminal 是用户的实时终端，未获授权停用。因此“完全无 terminal”尚未确认；若服务端强制活跃 terminal session，则该目标在服务端策略上不可实现。

## Follow-up 12（最终）：完全无 terminal 的 standalone native 登录与 XAUUSD 交易成功

- 用户关闭 live terminal 后，机器上 terminal64 进程数为 **0**；未启动 Frida、未启动 proxy。native 使用账号 `5060920701` 的静态 `demo3` 模板独立完成：
  - 静态 auth 的 `auth[24:56]` 填完整 `SHA256(D||S1)`，S2 随机；
  - sync 使用 `demo3` 722B 模板，`_J_WRAP_V2` extended 修正 `^ 0x44`；
  - 无 terminal 现场 auth、无 terminal 生成 sync、无 Frida、无 proxy。
- 结果：
  - `login_ok=True`
  - `s252=4257B / flag=2` full
  - `synchronized=True`、symbols=13039、balance=98573.0、positions=0/orders=0
  - XAUUSD 0.01 open：`status=10009`，deal `59559489987`，ticket `59981142395`，价格 3605.85；
  - XAUUSD close：`status=10009`，deal `59559490038`，ticket `59981142451`，价格 3605.47；
  - 最终 positions=[]、orders=[]。
- 这修正了此前“必须同账号 live terminal 活跃”的假设：活跃 terminal 不是必要条件；之前的 old-account/static 关闭是旧账号模板/模板字段问题，不是服务端强制 terminal session。当前验证的 standalone 路径使用一个捕获的静态 v2_template，但运行时完全不依赖 terminal、Frida 或 proxy。
- HMAC/source32 通过真实 XAUUSD 成交验证；未修改 Tongpin。用户关闭的 live terminal 保持关闭，没有重新启动。

## Follow-up 13（from-scratch 目标第一轮）：auth 模板其余字段可全部随机生成

- 在无 terminal、无 Frida、无 proxy 条件下，使用 demo3 的 hello/sync 模板，进一步把 auth 中原本来自模板的字段全部随机化：
  - `auth[0:8]` → 随机；
  - `auth[56:72]`（S2）→ 随机；
  - `auth[72:80]` → 随机；
  - `auth[96:268]` → 随机 172B；
  - 仅保留 `auth[8:24]=challenge_response`、`auth[24:56]=完整 SHA256(D||S1)` 的计算，以及 `auth[80:96]` 的零填充。
- 结果：
  - `login_ok=True`、`s252=4257B/flag=2`、`synchronized=True`、symbols=13039；
  - XAUUSD 0.01 open `status=10009` 3609.38、close `status=10009` 3609.16；
  - 最终 positions/orders 为空。
- 结论：**auth 请求已经可以从零生成**（challenge + 完整 hash + 随机 S2/其余字段）；auth 模板不再需要。当前剩余静态内容只有 **hello 128B** 和 **sync 722B** 两个模板。
- 下一步：随机化/构造 hello（并定位其中必须固定的字段），然后从 TLV 结构从零构造 sync。

## Follow-up 14（去模板目标 round 1）：hello 也可随机生成，只剩少数协议常量

- 在无 terminal/Frida/proxy 条件下，继续保持 auth 其余字段全随机，并把 hello 的随机区域替换为新随机值：
  - 随机：`hello[0:8]`、`hello[9]`、`hello[14:16]`、`hello[48:128]`；
  - 固定：`hello[8]=0`、`hello[10:14]=10 19 4d 51`、`hello[16:24]=login LE8`、`hello[24:32]=0`、`hello[32:48]=52ec3978fac915737cad7a5e3e0b52ce`；
  - 结果仍 full 登录（`s252=4257B/flag=2`）并完成 XAUUSD 0.01 开平仓。
- 对照失败：
  - 全 hello 随机（仅保留 login/zeros）：server closed；
  - 保留 `[8:16]`、随机 `[32:48]`：server closed；
  - 随机 `[8:16]`、保留 `[32:48]`：server closed。
- 因此 hello 仍需两个协议常量区域：`[8:16]` 的固定位（`00 ?? 10 19 4d 51 ?? ??`）和 `[32:48]` 的 16B 常量；其余字段可随机生成。当前静态模板只剩 **sync 722B**。
- 下一步：按 TLV 从零构造 sync（tag 34/39/108/139/25/22/24/132/127/7/40/103/17/88/134），不再依赖 722B 截图。

## Follow-up 15（去模板目标完成）：无 v2_template 的自包含 native 登录/XAUUSD

- 新增 [`native_test/test_from_scratch.py`](native_test/test_from_scratch.py)：不读取 `demo3_v2_template.json`，也不读取 `native_profile_6416.json`；脚本内部自带所有协议常量并从零构造 hello/auth/sync。
- 构造内容：
  - hello 128B：随机区域 + 固定的 `[8]=0`、`[10:14]=10 19 4d 51`、login/zeros、`[32:48]=52ec3978fac915737cad7a5e3e0b52ce`；
  - auth 268B：challenge + 完整 `SHA256(D||S1)` + 随机 S2 + 随机其余字段 + `[80:96]` 零；
  - sync 722B：按 TLV 从零拼装 tag 34/39/108/139/25/22/24/132/127/7/40/103/17/88/134，其中 127 是内嵌的终端环境常量，88/134/7 由 native 计算。
- 无 terminal、无 Frida、无 proxy 条件下：
  - `login_ok=True`
  - `s252=4257B/flag=2`
  - `synchronized=True`、symbols=13039、balance=98426.0
  - XAUUSD 0.01 开仓/平仓成功：open status=10009/价格 3610.23，close status=10009/价格 3610.04；
  - 最终 0 positions / 0 orders。
- 结论：静态 `v2_template` 依赖已经去除；hello/auth/sync 均可由 native 构造。仍硬编码的是协议常量/客户端环境字符串（包括 terminal 版本/证书信息/OS/computer 等），它们不是会话模板；如果要求连这些环境常量也必须从运行环境重新采集，需要另行处理（不改验证路径）。

## Follow-up 16（最大化去常量）：动态环境、随机 tag、仅保留必要协议常量

- 在 `test_from_scratch_full.py` 中进一步消除常量：
  - sync tag **34/39/22/24/40/17/108** 全部改为随机；均验证可用；
  - sync tag 127 的环境字段改为动态/随机：
    - `file=terminal64.exe`、`version=6416` 为 build 常量；
    - `os_ver` 由当前 Windows release/build 生成；
    - `os_id` 读注册表 ProductId；
    - `computer` 用本机 hostname 大写；
    - `cert_company/cert_issuer/cert_serial` 随机生成，仍被服务端接受；
  - hello 的随机区域、auth 的随机区域和 S2 继续新生成。
- 验证结果（无 terminal/Frida/proxy）：
  - `login_ok=True`、`s252=4257B/flag=2`、`synchronized=True`、symbols=13039；
  - XAUUSD 0.01 open `status=10009` 3609.41、close `status=10009` 3609.16；
  - 最终 0 positions / 0 orders。
- 仍必须保留的“协议常量/格式”：
  - hello：`[8]=0`、`[10:14]=10 19 4d 51`、`[16:24]=login`、`[24:32]=zeros`、`[32:48]=52ec3978fac915737cad7a5e3e0b52ce`；
  - auth：`[80:96]` 必须为 16 个零（随机化会 server closed）；
  - sync：tag 25=0、tag 103=12 个零、tag 132 空值；tag 127 的环境键和 `file=terminal64.exe`/`version=6416`；tag 139=login+8 零；tag 7/88/134 由 native 计算；
  - 另有 `auth[24:56]=完整 SHA256(D||S1)` 和 `_J_WRAP_V2` 的 `^ 0x44`。
- 结论：账号密码相关的认证材料已全部可从零生成；剩余只是协议字段格式/客户端环境键/构建常量，没有会话模板依赖。

## Follow-up 17：定长环境与可移植性修正

- 最终脚本增加了定长归一化：环境总长恒为 474B，`os_ver` 22B、`os_id` 23B、`computer` 10B；不足补 `X`，超出截断，因此换 hostname/系统字段长度不会改变 sync 的 722B 总长。
- 仍使用 build 常量 `cert_company=MetaQuotes Ltd.`、`cert_issuer=Y*34`；`cert_serial` 随机 34 hex。实验中把 `cert_company` 改为 `Z*15` 并同时随机化 sync 非必需 tag 会导致 sync 阶段关闭，因此最终保留 build 的 company 值；这属于客户端/构建常量，不是会话模板。
- 定长动态环境 + 随机 hello/auth/sync tag 后再次验证（无 terminal/Frida/proxy）：
  - `login_ok=True`、`s252=4257B/flag=2`、`synchronized=True`、symbols=13039；
  - XAUUSD open `status=10009` 3611.27、close `status=10009` 3611.12；
  - 最终 0 positions / 0 orders。
- 这样剩余常量收敛为：hello 固定位/client ID、auth 零区、sync tag25/tag103/tag132、环境键/file/version/cert_company/cert_issuer 等 build/协议常量。

## Follow-up 18：从 terminal64.exe PE 提取客户端常量

- 新增 [`native_test/extract_terminal_constants.py`](native_test/extract_terminal_constants.py)，不运行 terminal，仅静态读取 build 6416 `terminal64.exe`：
  - PE 版本信息：`FileVersion=5.0.0.6416`、`ProductVersion=5.0.0.6416`、`CompanyName=MetaQuotes Ltd.`、`FileDescription=MetaTrader 5 Client Terminal`；
  - Authenticode PKCS#7 中取出 code-signing leaf 证书：
    - `cert_company = MetaQuotes Ltd.`
    - `cert_issuer = Sectigo Public Code Signing CA E36`
    - `cert_serial = 008ed92f8a2233eef06d24cc1d66d18277`
  - `file=terminal64.exe` 由 PE 文件名得到，`version=6416` 由 FileVersion 最后一段得到；
  - `hello` 固定 4 字节 `10 19 4d 51` 在 `.text` 中找到（RVA `0xc0ca69`、`0xc0fa9a`、`0xc0faa1`、`0xc107de`、`0xc107e5` 等）；
  - **hello client ID `52ec3978fac915737cad7a5e3e0b52ce` 在 PE 原始/反向/ASCII/UTF-16 搜索中都没有找到**，因此它是运行时/混淆生成的协议常量，不是可直接提取的明文。
- `test_from_scratch_full.py` 已改为从 `terminal64.exe` 静态读取 file/version/cert 字段及 hello 固定字节；仍不启动 terminal，也不依赖 v2_template/profile。
- 再次验证（terminal64 进程数为 0、无 Frida、无 proxy）：
  - `login_ok=True`、`s252=4257B/flag=2`、`synchronized=True`、symbols=13039；
  - XAUUSD open `status=10009` 3611.78、close `status=10009` 3611.38；
  - 最终 0 positions / 0 orders。
- 结论：file/version/cert_company/cert_issuer/cert_serial、hello 固定 4B 已能从 PE 静态提取；唯一无法从 PE 原文提取的客户端常量是 hello 的 16B client ID；sync tag25/tag103/tag132 等是协议格式常量，不在 PE 数据中。

## Follow-up 19：尝试定位 hello client ID 的来源

- 目标 client ID：`52ec3978fac915737cad7a5e3e0b52ce`。
- 随机化测试：在最终 from-scratch 路径上把 `hello[32:48]` 随机化，服务端在 auth 阶段关闭（`server closed`）；该 client ID 是**必需**的，不是可随机字段。
- 静态搜索：
  - PE 原始/反向/ASCII/UTF-16 均未找到；
  - 搜索 `D:\Projects\mt5_6416_probe` 与 `C:\Users\PC\AppData\Roaming\MetaQuotes` 中文件（raw 16B、ASCII、UTF-16、hyphenated UUID）均未找到；
  - 改 `common.ini` 的 `Environment` 为 `AB*48` 后 terminal 仍授权，hello 的 client ID 仍是 `52ec...`，排除 `common.ini Environment` 直接来源。
- 运行时内存：
  - 登录前 0.2–3s 内存扫描 0 命中；terminal 在约 6s 才 authorized；
  - 登录后命中一个 12KB 的 rw 区域（如 `0x90425fd000` 区域内的 `0x90425ff04c`、`0x90425ff130` 两处），之后在多个堆区域出现副本；
  - 该区域包含 `agent7.mql5.net:443`、GUID `587D1B89-A728-B660-898F-1226073D0AE7`，以及两处 client ID；client ID 不是以明文出现在文件中。
- 未能完成的部分：
  - 当时整个 HKCU 字符串搜索因耗时被中止，registry 二进制值未完整排查；
  - 新建的 fresh portable install 无法用 1950 AS1 登录（只尝试 443），未能取得 fresh hello 的 client ID，因此“按安装持久化 vs 机器派生”尚未区分；
  - 尚未用 hardware watchpoint/Stalker 抓到 client ID 的运行时生成/解密点。
- 结论：client ID 是必需的客户端常量，不在 PE/配置文件中以明文存在，只在登录后内存中出现；更可能来自加密持久化或运行时生成。来源尚未最终定位，继续需要硬件 watchpoint/Stalker 或可用的 fresh install。

## Follow-up 20：fresh install 配置剥离对照

- 使用最小配置的新 portable install 进行配置剥离，并抓取 hello 解密得到 client ID：
  - 完整 probe config 副本：`52ec...`
  - 去掉 `accounts.dat`：`52ec...`
  - 去掉 `terminal.ini`：`52ec...`
  - 只保留 `servers.dat + dnsperf.dat + agents.dat + certificates`：`52ec...`
  - 只保留 `servers.dat`：`52ec...`
- 同时删除 `common.ini`、`settings.ini`、`hotkeys.ini`、`assistant.ini` 后仍得到同一个 client ID。
- `servers.dat` 中不含 client ID 的原始/ASCII/UTF-16 明文。
- 因此 client ID 不来自这些被删除的配置文件明文；在当前机器上，它要么由 **servers.dat 的加密/元数据**提供，要么由 **机器/二进制**派生。仍未区分这两种。
- 下一步可做：换一台机器或换一个服务器列表，比较 client ID；或在 12KB 运行时服务器对象中追踪 client ID 是如何从 `servers.dat`/机器数据产生的。

## Follow-up 21（完成）：client ID 是带校验和的 16B hardware-ID 格式，可随机生成

- 检查两个已知 client ID：
  - 当前：`52ec3978fac915737cad7a5e3e0b52ce`
  - 旧 profile：`3bb41df52b4296b6ba43e792e5a1b808`
  - 两者都满足：`byte[0] == sum(byte[1:16]) & 0xff`。
- 对照测试：
  - 随机 16B（不修正校验位）→ auth 阶段 `server closed`；
  - 随机 16B 后把 `byte[0]` 设为 `sum(byte[1:]) & 0xff` → **full 登录成功**；
  - 旧 profile 的 `3bb4...` 也能 full 登录并完成 XAUUSD。
- 因此 client ID 不是服务端要求的固定设备 ID，也不是必须在 PE/配置中存在的常量；服务端实际要求的是带这个校验和的 16B hardware-ID 格式。生成方式：
  - 随机 15B；
  - `byte[0] = sum(random15) & 0xff`。
- 已从 [`native_test/test_from_scratch_full.py`](native_test/test_from_scratch_full.py) 删除 `52ec...` 字面量，改为运行时生成。再次验证（无 terminal/Frida/proxy）：
  - 生成 client ID：`1f9c4476d581a079fb4b07aac318cabe`
  - `login_ok=True`、`s252=4257B/flag=2`、`synchronized=True`、symbols=13039；
  - XAUUSD open `status=10009` 3608.36、close `status=10009` 3608.17；
  - 最终 0 positions / 0 orders。
- 至此 static v2_template 和 hello client ID 字面量都已去掉；剩余是协议字段格式/校验规则。

## Follow-up 22：完全自包含 native 客户端（无 Tongpin import、无 terminal 文件）

- 新增本地库 [`native_client.py`](native_client.py)（从现有 native 协议实现复制到 bridge_analysis 并修正的关键版本）：
  - `_J_WRAP_V2` 已修正为 `0x4367468243443`；
  - `make_signed_trade_payload` 的 HMAC 方向修正为 `key=trade_key, msg=record`；
  - 不导入 `D:\Projects\Tongpin` 下的任何模块。
- 新增 [`native_test/standalone_from_scratch.py`](native_test/standalone_from_scratch.py)：
  - 不读 `terminal64.exe`：file/version/cert/hello 固定 4B 全部作为 build 常量内置；
  - 不读 `v2_template`/`native_profile` 文件；
  - 不读 `.ini` 凭据文件：`MT5_LOGIN`、`MT5_PASSWORD` 从环境变量读取；
  - client ID 运行时随机 15B + checksum；
  - hello/auth/sync 全部内存构造。
- 无 terminal/Frida/proxy 验证：
  - `login_ok=True`、`s252=4257B/flag=2`、`synchronized=True`、symbols=13039；
  - XAUUSD open `status=10009` 3604.59、close `status=10009` 3604.49；
  - 最终 0 positions / 0 orders。
- 说明：`standalone_from_scratch.py` 仍使用本地库的 `_login_v2` 源码进行运行时组装（in-memory template），还没有把自包含登录整理成正式的 `native_client` 方法；但运行时已经没有任何 Tongpin/terminal/template/profile 文件依赖。

## Follow-up 23：正式 API 化

- 自包含登录已整理进 `native_client.py`：
  - `MT5Session.login()` 在 build 6416 且没有 `v2_template` 时自动走 `login_selfcontained()`；
  - `login_selfcontained()` 在内存中生成 hello/auth/sync，不再需要 inspect/exec monkeypatch；
  - 构建常量：`BUILD_6416`、`CLIENT_FILE_NAME`、`CLIENT_FILE_VERSION`、`CLIENT_CERT_*`、`CLIENT_HELLO_FIXED`；
  - 公共生成函数：`build_hello`、`build_auth`、`build_sync`、`build_environment_text`、`build_environment_bytes`、`build_client_id`；
  - `make_signed_trade_payload` 和 `_J_WRAP_V2` 已在本地库修正。
- 新增干净示例 [`standalone_client.py`](standalone_client.py)：
  - `MT5Session(host, port, login, password)`；
  - `session.login()`；
  - `session.find_symbol("XAUUSD")`；
  - `native_client.build_trade_record(...)`；
  - `session.trade(record, timeout=30)`；
  - 凭据来自 `MT5_LOGIN` / `MT5_PASSWORD` 环境变量。
- 验证（无 terminal/Frida/proxy、无 Tongpin import、无 terminal64.exe/v2_template/profile/.ini 读取）：
  - `login_ok=True`、synchronized、symbols=13039；
  - XAUUSD open `status=10009` 3601.76、close `status=10009` 3601.60；
  - 最终 0 positions / 0 orders。

## 产物

- [`native_client.py`](native_client.py) — bridge_analysis 本地 native 协议库
- [`standalone_client.py`](standalone_client.py) — 正式 API 示例客户端
- [`native_test/standalone_from_scratch.py`](native_test/standalone_from_scratch.py) — 无静态文件依赖的自包含登录/XAUUSD 脚本
- [`native_test/standalone_native_result.json`](native_test/standalone_native_result.json) — 自包含运行结果
- [`native_test/from_scratch_full_result.json`](native_test/from_scratch_full_result.json) — 运行时生成 client ID 的最终登录/XAUUSD 结果
- [`native_test/test_from_scratch_full.py`](native_test/test_from_scratch_full.py) — 已改为生成 checksum client ID 的最终自包含脚本
- [`native_test/test_scratch_clientid_checksum.py`](native_test/test_scratch_clientid_checksum.py) — checksum-valid 随机 client ID 成功对照
- [`native_test/test_scratch_clientid_old.py`](native_test/test_scratch_clientid_old.py) — 旧 profile client ID 成功对照
- [`native_test/clientid_fresh_tests.json`](native_test/clientid_fresh_tests.json) — fresh install 配置剥离结果
- [`native_test/attach_scan_clientid.py`](native_test/attach_scan_clientid.py) — 附着进程内存扫描脚本
- [`native_test/clientid_findings.json`](native_test/clientid_findings.json) — client ID 搜索/内存实验结论
- [`native_test/clientid_scan.js`](native_test/clientid_scan.js)、[`native_test/spawn_clientid_scan.py`](native_test/spawn_clientid_scan.py)、[`native_test/clientid_early_scan.js`](native_test/clientid_early_scan.js)、[`native_test/spawn_clientid_early.py`](native_test/spawn_clientid_early.py)、[`native_test/attach_dump_clientid.py`](native_test/attach_dump_clientid.py) — 内存扫描/抓取脚本
- [`native_test/test_scratch_clientid_random.py`](native_test/test_scratch_clientid_random.py) — 随机 client ID 对照
- [`native_test/extract_terminal_constants.py`](native_test/extract_terminal_constants.py) — 从 6416 terminal64.exe 静态提取版本/签名/hello 固定位
- [`native_test/terminal_constants_result.json`](native_test/terminal_constants_result.json) — 提取结果
- [`native_test/test_from_scratch_full.py`](native_test/test_from_scratch_full.py) — 使用 PE 提取常量的最终自包含测试
- [`native_test/from_scratch_full_result.json`](native_test/from_scratch_full_result.json) — 最终自包含登录与 XAUUSD 结果
- [`native_test/test_from_scratch.py`](native_test/test_from_scratch.py) — 不读取 v2_template/profile 的自包含 native 登录/交易测试
- [`native_test/from_scratch_xauusd_result.json`](native_test/from_scratch_xauusd_result.json) — 自包含 from-scratch 登录与 XAUUSD 结果
- [`native_test/test_demo3_scratch_sync.py`](native_test/test_demo3_scratch_sync.py) — 从 TLV 构造 sync 的中间验证
- [`native_test/scratch_auth_hello_progress.json`](native_test/scratch_auth_hello_progress.json) — auth/hello 从零生成进度与失败对照
- [`native_test/test_demo3_fresh_hello.py`](native_test/test_demo3_fresh_hello.py) — hello 随机区域 + auth 随机 + sync 模板成功测试
- [`native_test/test_demo3_fresh_hello_all.py`](native_test/test_demo3_fresh_hello_all.py)、[`native_test/test_demo3_hello_varA.py`](native_test/test_demo3_hello_varA.py)、[`native_test/test_demo3_hello_varB.py`](native_test/test_demo3_hello_varB.py) — hello 常量定位失败对照
- [`native_test/standalone_random_auth_xauusd_result.json`](native_test/standalone_random_auth_xauusd_result.json) — auth 其余字段全随机、无 terminal 的 XAUUSD 结果
- [`native_test/test_demo3_auth_random.py`](native_test/test_demo3_auth_random.py) — auth 模板字段全随机化测试脚本
- [`native_test/standalone_xauusd_result.json`](native_test/standalone_xauusd_result.json) — 无 terminal/Frida/proxy 的 native XAUUSD 开平仓结果
- [`native_test/test_demo3_static_xauusd.py`](native_test/test_demo3_static_xauusd.py) — standalone static-auth + J_WRAP 修正 + XAUUSD 测试脚本
- [`native_test/static_xauusd_result.json`](native_test/static_xauusd_result.json) — 静态 auth + 活跃 live terminal 的 native XAUUSD 开平仓结果
- [`native_test/test_demo3_static_xauusd.py`](native_test/test_demo3_static_xauusd.py) — 静态 auth + J_WRAP 修正 + XAUUSD 测试脚本
- [`native_test/live_terminal_static_login.json`](native_test/live_terminal_static_login.json) — 静态 auth + 活跃 live terminal 的 full native 登录结果
- [`native_test/test_demo3_fullhash.py`](native_test/test_demo3_fullhash.py) — 5060920701 静态 auth 完整 hash + 活跃 live terminal 测试
- [`native_test/block443_only.js`](native_test/block443_only.js)、[`native_test/spawn_block443.py`](native_test/spawn_block443.py) — 只阻塞 443、允许 1950 的 terminal 测试辅助
- [`native_test/auth_backtrace.js`](native_test/auth_backtrace.js)、[`native_test/spawn_auth_backtrace.py`](native_test/spawn_auth_backtrace.py)、[`native_test/auth_backtrace_resolved.json`](native_test/auth_backtrace_resolved.json) — terminal auth 发送调用栈和 `.cod0` VM 定位
- [`native_test/sha_auth_probe.js`](native_test/sha_auth_probe.js)、[`native_test/sha_final_probe.js`](native_test/sha_final_probe.js)、[`native_test/spawn_sha_probe.py`](native_test/spawn_sha_probe.py)、[`native_test/spawn_auth_sha.py`](native_test/spawn_auth_sha.py)、[`native_test/auth_sha_backtrace_resolved.json`](native_test/auth_sha_backtrace_resolved.json) — auth full hash 的 SHA256 final 调用者和 VM 锚点
- [`native_test/test_sync_tag134.py`](native_test/test_sync_tag134.py)、[`native_test/sync_tag134_result.json`](native_test/sync_tag134_result.json) — tag134 修正后的 full-auth native sync 证据
- [`native_test/auth_three_fresh.bin`](native_test/auth_three_fresh.bin) — 三个 fresh terminal auth 对照
- [`native_test/spawn_terminal_auth_direct.py`](native_test/spawn_terminal_auth_direct.py) — 无 proxy 的 terminal auth 捕获 + 字段篡改
- [`native_test/test_hello_auth_factorial.py`](native_test/test_hello_auth_factorial.py)、[`native_test/test_fullhash_static.py`](native_test/test_fullhash_static.py)、[`native_test/test_terminalpair_static.py`](native_test/test_terminalpair_static.py)、[`native_test/test_freshhello_static.py`](native_test/test_freshhello_static.py) — 静态 auth/full-hash/hello 组合测试
- [`native_test/pair_hello.bin`](native_test/pair_hello.bin)、[`native_test/pair_auth.bin`](native_test/pair_auth.bin) — 旧 terminal hello/auth 对
- [`native_test/test_static_debug.py`](native_test/test_static_debug.py)、[`native_test/debug_auth.bin`](native_test/debug_auth.bin)、[`native_test/debug_s1.bin`](native_test/debug_s1.bin) — 静态 auth 实际发送前字段校验
- [`native_test/crypto_sign_probe.js`](native_test/crypto_sign_probe.js)、[`native_test/crypto_probe.js`](native_test/crypto_probe.js)、[`native_test/spawn_crypto_probe.py`](native_test/spawn_crypto_probe.py)、[`native_test/spawn_terminal_auth_crypto.py`](native_test/spawn_terminal_auth_crypto.py) — 登录窗口 Windows CryptoAPI 签名/证书验证探查
- [`native_test/profile_auth.bin`](native_test/profile_auth.bin) — profile v2_template auth 原始 268B
- [`native_test/xauusd_native_result.json`](native_test/xauusd_native_result.json)、[`native_test/xauusd_sync_success.log`](native_test/xauusd_sync_success.log)、[`native_test/xauusd_native_s252.bin`](native_test/xauusd_native_s252.bin)、[`native_test/xauusd_terminal_sync.bin`](native_test/xauusd_terminal_sync.bin) — XAUUSD native 成交/同步证据
- [`native_test/test_xauusd_full.py`](native_test/test_xauusd_full.py) — full-auth sync + native XAUUSD 开平仓测试脚
- [`native_test/sync_handoff_success.log`](native_test/sync_handoff_success.log)、[`native_test/native_sync_result.json`](native_test/native_sync_result.json) — full-auth sync/native TradeResult 证据
- [`native_test/proxy_s252_sync.py`](native_test/proxy_s252_sync.py)、[`native_test/connect_redirect.js`](native_test/connect_redirect.js)、[`native_test/spawn_terminal_auth.py`](native_test/spawn_terminal_auth.py) — 终端 ConnectEx 重定向、s252 注入和 sync 捕获
- [`native_test/test_sync_handoff.py`](native_test/test_sync_handoff.py) — 原生 full-auth sync handoff + 108 测试
- [`native_test/terminal_sync_for_native.bin`](native_test/terminal_sync_for_native.bin)、[`native_test/native_s252_for_terminal.bin`](native_test/native_s252_for_terminal.bin) — 本次终端 sync 和 full-auth s252
- [`native_test/terminal_hmac_kat.json`](native_test/terminal_hmac_kat.json) — 终端有效 108 record/source32/signature KAT
- [`native_test/hmac_probe.log`](native_test/hmac_probe.log) — 完整 Frida 捕获
- [`native_test/hmac_probe.js`](native_test/hmac_probe.js)、[`native_test/attach_hmac.py`](native_test/attach_hmac.py) — 终端 HMAC/F/1F20 hook
- [`native_test/native_probe_order.mq5`](native_test/native_probe_order.mq5) — 终端侧触发 108 的 MQL5 脚本
- [`native_test/test_fixed_trade.py`](native_test/test_fixed_trade.py) — 进程内修正 HMAC 方向 + 原生 108
- [`native_test/test_terminal_record_template.py`](native_test/test_terminal_record_template.py) — 用终端有效 record 模板测试
- [`native_test/test_uncompressed_template.py`](native_test/test_uncompressed_template.py) — 不压缩测试
- [`native_test/test_subscribed_template.py`](native_test/test_subscribed_template.py) — 先订阅再发 108
- [`native_test/test_trade_1950.py`](native_test/test_trade_1950.py) — 终端实际 1950 端点测试
- [`native_test/test_xauusd_trade.py`](native_test/test_xauusd_trade.py) — 1950 端点 XAUUSD 市价单测试（含自动平仓逻辑）
- [`native_test/test_native_read.py`](native_test/test_native_read.py) — 登录/行情/历史只读测试
- [`native_test/frame_probe.js`](native_test/frame_probe.js)、[`native_test/attach_frames.py`](native_test/attach_frames.py) — 终端 send 帧、s252、HMAC 捕获
- [`native_test/frames_xauusd.log`](native_test/frames_xauusd.log)、[`native_test/frames_aapl.log`](native_test/frames_aapl.log) — 终端 XAUUSD/AAPL 帧捕获
- [`native_test/terminal_xauusd_108_open.bin`](native_test/terminal_xauusd_108_open.bin)、[`terminal_xauusd_108_close.bin`](native_test/terminal_xauusd_108_close.bin)、[`terminal_aapl_108_0.bin`](native_test/terminal_aapl_108_0.bin) — 终端 838B 明文
- [`native_test/terminal_xauusd_108_open_enc.bin`](native_test/terminal_xauusd_108_open_enc.bin)、[`terminal_xauusd_108_close_enc.bin`](native_test/terminal_xauusd_108_close_enc.bin)、[`terminal_aapl_108_0_enc.bin`](native_test/terminal_aapl_108_0_enc.bin) — 真实 LZO envelope
- [`native_test/native_s252.bin`](native_test/native_s252.bin)、[`native_test/terminal_xauusd_sync.bin`](native_test/terminal_xauusd_sync.bin) — 原生 s252 / 终端 sync 对照
- [`native_test/test_real_lzo_patch.py`](native_test/test_real_lzo_patch.py) — 真实 LZO envelope + 原生签名测试
- [`native_test/test_fresh_auth_lzo_patch.py`](native_test/test_fresh_auth_lzo_patch.py)、[`native_test/test_fresh_template_lzo_patch.py`](native_test/test_fresh_template_lzo_patch.py) — 新 auth/hello/sync 测试
- [`native_test/test_k1_auth.py`](native_test/test_k1_auth.py)、[`native_test/test_fresh_auth_k1_s252.py`](native_test/test_fresh_auth_k1_s252.py)、[`native_test/test_fresh_k1s2_s252.py`](native_test/test_fresh_k1s2_s252.py) — K1/S2/s252 对照
- [`native_test/native_probe_xauusd.mq5`](native_test/native_probe_xauusd.mq5)、[`native_test/native_probe_aapl.mq5`](native_test/native_probe_aapl.mq5) — 终端探针脚本
- [`native_test/demo3_v2_template.json`](native_test/demo3_v2_template.json) — 账号 5060920701 隔离终端捕获的 hello/auth/sync 模板
- [`native_test/frames_demo3.log`](native_test/frames_demo3.log) — 账号 5060920701 登录帧捕获
- [`native_test/test_account_5060920701.py`](native_test/test_account_5060920701.py)、[`native_test/test_demo3_native.py`](native_test/test_demo3_native.py) — 5060920701 原生登录测试
- [`native_test/terminal_auth_capture.js`](native_test/terminal_auth_capture.js)、[`native_test/attach_terminal_auth.py`](native_test/attach_terminal_auth.py) — 终端 hello/auth 捕获、s251 challenge 改写
- [`native_test/test_terminal_auth_session.py`](native_test/test_terminal_auth_session.py)、[`native_test/test_terminal_hello_auth_session.py`](native_test/test_terminal_hello_auth_session.py) — 跨连接 auth/full-auth handoff 测试
- [`native_test/native_s252_unexpected.bin`](native_test/native_s252_unexpected.bin)、[`native_test/terminal_auth_for_s1.bin`](native_test/terminal_auth_for_s1.bin)、[`native_test/terminal_hello.bin`](native_test/terminal_hello.bin) — full-auth s252/auth/hello 证据

## 下一步

1. 在用户确认后，把 HMAC 方向和对应测试/文档改回 `HMAC(key=source32, msg=record)`，并把 `terminal_hmac_kat.json` 纳入 6416 的 HMAC 已知答案测试。仅此不保证 108 成功。
2. 继续抓终端：最终 108 payload 已证明与原生 838B 结构一致；当前优先确认终端 s252 `offset 12=2` 与原生 `offset 12=0` 的含义，并定位终端 auth 中依赖新 challenge 的字段（K1/S2 更新未改变该字段；可能存在客户端证书/签名或终端会话认证模式差异）。
3. 在服务端限流恢复后，用一次最小、非执行的 108 验证原生 `source32` 是否被接受；不要连续盲发 108。
4. 复测 command 102 历史，定位 `invalid bar header bounds`。

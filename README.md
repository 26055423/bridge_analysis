# bridge_analysis — R128 preF 派生 审阅包

给审阅 agent 的材料包。先读 `REVIEW_PROMPT.md`。

## 最新结论（2026-12-29）

preF 不是客户端本地生成的；它是服务器 s252 明文字段 `s252[788:916]`。`s252 = startup_decrypt(f.payload)`（默认 `STARTUP_KEY`，T 流密码 RVA `0xfa1520`）；F 只做 `R128 = F_D(preF)`。详见 [PREF_DYNAMIC_FINDINGS.md](PREF_DYNAMIC_FINDINGS.md) 第 0 节。

2026-12-29 原生连接测试暴露了一个新的关键结论：终端 6416 的有效 command 108 是 `HMAC-SHA256(key=32B source32, msg=800B record)`，而当前 Tongpin 提交 `ab36e4e` 把它改成了反向；隔离终端 KAT 和进程内修正测试见 [NATIVE_CONNECT_FINDINGS.md](NATIVE_CONNECT_FINDINGS.md)。即使修正方向，原生 108 曾长期在收到 TradeResult 前被服务端关闭。full-auth 路径现已完整打通：终端通过本地 proxy 把现场 auth 给 native 换到 full-auth s252（3129/3489B、flag 2），再把该 s252 注入终端，捕获终端生成的 722B sync 交给 native；服务器接受该 sync，native 登录成功。随后正确 HMAC/source32 的 AAPL 108 返回 status=10018（Market closed），并且 **native XAUUSD 0.01 市价开仓/平仓均成功**（open 10009 @3612.76，close 10009 @3612.57，最终 positions/orders 为空），证明 full-auth sync、HMAC 和 source32 均已被服务端接受。账号 5060920701 也已测：终端 full auth 但静态 native auth 仍 limited，非账号权限问题。独立 native 方向继续确认：auth[24:56] 是完整 32B SHA256(D||S1)，写一半 K1 会导致 limited；`[40:56]` 是 second half；但静态 hello/auth 在无同账号已授权 terminal session 时仍被服务端 close。full-auth sync 已可 native 完成：`_J_WRAP_V2` 需 XOR 0x44，修正后 native 用 profile sync 即可完成 full-auth。最终 standalone 已成功：用户关闭 live terminal 后（terminal64 进程数为 0，无 Frida、无 proxy），native 用静态 `demo3` auth（auth[24:56]=完整 SHA256(D||S1)，S2 随机）+ sync 722（`_J_WRAP_V2` extended ^ 0x44）完成 full 登录，`s252=4257B/flag=2`、synchronized、13039 symbols，并完成 XAUUSD 0.01 开仓/平仓（status=10009，最终 0 positions/orders）。最终已最大化去常量：`test_from_scratch_full.py` 不读取 v2_template/profile，不依赖 terminal/Frida/proxy；hello/auth 随机字段和 S2 新生成，sync 的 tag 34/39/22/24/40/17/108 随机，环境 os_ver/os_id/computer 按当前 Windows 动态生成并做定长归一化（环境恒 474B）；file/version/cert_company/cert_issuer/cert_serial 和 hello 固定 4B 通过 `extract_terminal_constants.py` 从 6416 `terminal64.exe` 的 PE 版本信息/ Authenticode 签名/`.text` 静态提取，仍完成 full 登录和 XAUUSD 开平仓。hello client ID 16B 不在 PE 明文、配置/数据文件中，且随机化会 auth 关闭；登录前内存无命中、登录后出现在 12KB rw 区域（含 access point/GUID），修改 `common.ini Environment` 不改变它。fresh install 配置剥离后，只有 `servers.dat` 也能得到同一 client ID，且 servers.dat 不含明文；来源缩小到 servers.dat 加密数据或机器/二进制派生，尚未最终定位。

## 文件

- `PREF_DYNAMIC_FINDINGS.md` — 2026-12-29 动态定位报告（第 0 节为最新定论）
- `NATIVE_CONNECT_FINDINGS.md` — 2026-12-29 原生 6416 连接测试、终端 HMAC KAT 与 review
- `native_test/` — 原生连接测试脚本、Frida 捕获、终端 HMAC KAT
- `analysis_capture/` — Frida 捕获、s252 密文/明文、两次会话校验数据与脚本
- `REVIEW_PROMPT.md` — 审阅提示词（先读这个）
- `NATIVE_6416_KDF_STATUS.md` — KDF 状态汇总（最新几节最重要；2026-12-29 结论见 `PREF_DYNAMIC_FINDINGS.md`）
- `WINDOWS_6416_NOTES.md` — 详细实验笔记（round-by-round）
- `DISASM_140FA_HELPERS.txt` — 0x140fa0000–0x140fb0000 反汇编（T/F/1F20/HMAC 等 helper）
- `DISASM_EXTRA.txt` — 0x141b20000–0x141b30000、0x14446d000–0x14446e000、0x1461e7d00–0x1461e7e00 反汇编

## 大文件（不在 git 里，NAS）

- `terminal64_full_disasm.txt` — 全量反汇编 (llvm-objdump -d 的 .text / .cod0 / .cod2)
  1,803,589,297 字节，29,348,814 行
  sha256 = 6d337d79eff0a96ccaf7adc8ba773d560b6d51e301c404b52cfa687ec4c99a94
- `terminal64.exe` — build 6416，164,025,168 字节
  sha256 = 6ae26a7a767f77bec877144d89d377bb717708aa973d2bd0ce4a42ed099cf5c8

（这两个超过 GitHub 单文件 100MB 限制，所以只放 NAS。）

## 脱敏

原笔记里的明文 password 与 MCP token 已替换成 `<REDACTED-password>` / `<REDACTED-token>`。

`pw.txt`、`terminal64.exe`、`terminal64_full_disasm.txt` 已放入 `.gitignore`，不会进入 Git。

## 快速查地址

```
grep -n '1434b0817:' terminal64_full_disasm.txt
```

# bridge_analysis — R128 preF 派生 审阅包

给审阅 agent 的材料包。先读 `REVIEW_PROMPT.md`。

## 最新结论（2026-12-29）

preF 不是客户端本地生成的；它是服务器 s252 明文字段 `s252[788:916]`。`s252 = startup_decrypt(f.payload)`（默认 `STARTUP_KEY`，T 流密码 RVA `0xfa1520`）；F 只做 `R128 = F_D(preF)`。详见 [PREF_DYNAMIC_FINDINGS.md](PREF_DYNAMIC_FINDINGS.md) 第 0 节。

2026-12-29 原生连接测试暴露了一个新的关键结论：终端 6416 的有效 command 108 是 `HMAC-SHA256(key=32B source32, msg=800B record)`，而当前 Tongpin 提交 `ab36e4e` 把它改成了反向；隔离终端 KAT 和进程内修正测试见 [NATIVE_CONNECT_FINDINGS.md](NATIVE_CONNECT_FINDINGS.md)。即使修正方向，原生 108 仍被服务端关闭：终端侧 0.01 XAUUSD 已成功成交并平仓，但原生 XAUUSD、终端真实 LZO envelope、fresh auth/hello/sync 和 K1/S2 更新测试都被关闭。进一步用跨连接 auth handoff 得到结论：静态 v2_template auth 只得到 s252 3561B/offset12=0 的 limited session；终端现场 auth 得到 3129B/offset12=2 的 full-auth session（挑战程序 480/288），但 full-auth 后 native sync 仍被关闭。第二个阻塞项已收敛到 full-auth sync 构造。另测用户提供的 5060920701（MA DEMO3 / JPY）：终端模板自身 s252 4257B/flag 2 为 full auth，但原生静态登录 s252 4257B/flag 0 且继续被关闭，表现与旧账号相同，暂不支持账号权限问题。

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

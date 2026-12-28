# bridge_analysis — R128 preF 派生 审阅包

给审阅 agent 的材料包。先读 `REVIEW_PROMPT.md`。

## 文件

- `REVIEW_PROMPT.md` — 审阅提示词（先读这个）
- `NATIVE_6416_KDF_STATUS.md` — KDF 状态汇总（最新几节最重要）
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

## 快速查地址

```
grep -n '1434b0817:' terminal64_full_disasm.txt
```

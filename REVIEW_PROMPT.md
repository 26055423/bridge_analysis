# 审阅提示词 — R128 的 preF 是如何生成的（纯技术问题）

> 请阅读同目录的 `NATIVE_6416_KDF_STATUS.md`（最新几节）与 `WINDOWS_6416_NOTES.md`
> （重点看 goal-184e2521 的 rounds 39–49），审阅下面这个尚未解决的算法问题，看看有没有我漏掉的方向。
>
> 全部结论都有动态调试证据；文档里也列了已排除的候选和每个地址/数值的来源。

## 已确认的链条

```
D         = SHA256(login_le8 || pw_utf16le || "MQ"(utf-16))          # 32B
K1        = SHA256(D || S1)[:16]      S1 = 服务器 s251 challenge
K2        = SHA256(D || S2)[:16]      S2 = 客户端 252 auth request 字段
preF      = 128 字节（8 x 16B 块）    ← 未知：怎么来的
R128      = 对每个 16B 块做 F 变换（in-place）
source32  = SHA256(R128 || D)
secret32  = T(source32)
sig       = HMAC-SHA256(key=800B record, msg=source32)
```

- T / F 是同一个 16 字节表的 bytewise 变换（细节见文档）。
- 1F20 的调用序列：#1 4B → D[:4]，#2 16B → K1，#3 4B → D[:4]，#4 16B → K2，#5 32B → source32。

## 卡住的点（只有这一处）

**preF 的 128 字节是怎么从已知输入（D, S1, S2, K1, K2 …）算出来的？**

已知的事实：
- 没调用 SHA256/HMAC：1c30（one-shot SHA256）只被调 1 次（R128||D 的 160B）；
  1d10（SHA block）总共 8 次 = 4 次 1F20 的正常量 → preF 是 VM 里的纯算术。
- 写 preF 的是 8 个各不相同的混淆代码地址：
  b0 0x1434b0817 (xmm0), b1 0x1434b07d5 (xmm1), b2 0x143554dfc, b3 0x1434d66a0,
  b4 0x143532fdc, b5 0x143836088, b6 0x1433bf031, b7 0x1433eb2b9
- block1 的 xmm1 是从 staging array load 的：0x14342804f `movups -0x29(%r9,%rcx),%xmm1`，
  源 0x27af8e8（= #3 的 rcx+0x408 = dest+0x858），内容 = preF blocks1..7 连续 112B；
  staging 在 #3 时已填好。
- 设 watchpoint 会让流程 loop（EXC_BREAKPOINT 雪暴），所以没抓到 staging 的 writer。
- 已排除的候选：见文档「已试且否定」列表（sha256 组合 / F·T 迭代 / XOR 子集 /
  其他哈希 / modified-IV SHA256 / PBKDF2·HKDF / wire 明文 …）。

## 可看的文件

- `NATIVE_6416_KDF_STATUS.md`、`WINDOWS_6416_NOTES.md`：分析记录
- `DISASM_140FA_HELPERS.txt`：0x140fa0000–0x140fb0000 反汇编（T / F / 1F20 / HMAC 等 helper）
- `DISASM_EXTRA.txt`：0x141b20000–0x141b30000、0x14446d000–0x14446e000、0x1461e7d00–0x1461e7e00 反汇编
  （watchpoint 命中地址们 / HMAC caller / VM trap）
- `terminal64_full_disasm.txt`：**全量反汇编**（llvm-objdump -d 的全部代码段 .text / .cod0 / .cod2），
  1,803,589,297 字节，29,348,814 行，
  sha256 = 6d337d79eff0a96ccaf7adc8ba773d560b6d51e301c404b52cfa687ec4c99a94
  （可以用 `grep -n '1434b0817:' terminal64_full_disasm.txt` 之类直接查地址）
- 另两份小的是它的切片（可不用）：`DISASM_140FA_HELPERS.txt`（0x140fa0000–0x140fb0000）、
  `DISASM_EXTRA.txt`（0x141b20000–0x141b30000 / 0x14446d000–0x14446e000 / 0x1461e7d00–0x1461e7e00）

请指出还可以是什么 / 我的推理有什么盲点。

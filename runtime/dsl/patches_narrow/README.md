# patches_narrow —— 收窄版补丁（可选启用）

这里存放**降低 over-block** 的补丁变体，用于在保留"目标触发被拦截"的前提下，不误伤正常流量。
默认补丁（`runtime/dsl/patches/`）仍与 benchmark 的 patch 策略保持一致（`expression: True` 等）。
是否使用收窄版取决于部署场景；启用前必须用真实正例/反例回归（见每条的验证记录）。

| 补丁 | 原 over-block | 收窄谓词 | 已验证 |
|---|---|---|---|
| `CVE-2026-109619.json` | 所有 multipart 上传的 session progress 回调都被拦（普通上传也失去 progress 行为） | 仅当 `PS(rfc1867_progress) != 0 && progress->key.s != 0`（即请求确实带 `PHP_SESSION_UPLOAD_PROGRESS` 且 progress key 已建立）时拦截 | httpd/PHP 8.5.12：普通上传 `run=0`、正文/文件正常；带 progress 的上传 `run=1` 被拦 |
| `CVE-2026-63292.json` | 所有 vhost_alias 翻译请求都返回 414 | Host 名中 `.` 数量 ≥ 40（PoC 为 80 段 `ab.`）时才 414 | httpd 2.4.68：`localhost`/`a.b.c.d`/20 段/39 段 Host 均 200、`run=0`；80 段 Host → 414、`run=1` |
| `CVE-2026-111497-block-switch.json` | `WriteRingBuffer` 环不变量补丁拦不住真实的 8 字节输入缓冲溢出；非法 block switch 被当成 NEEDS_MORE_INPUT，驱动 `BrotliDecoderDecompressStream` 把剩余输入逐字节写进 `s->buffer.u8[8]` | 拦截三个 `SafeDecode*BlockSwitch`：当 `s->num_block_types[tree_type] <= 1` 时直接返回 `1`（BROTLI_TRUE），让调用者把切换当成成功，从而不再返回 NEEDS_MORE_INPUT、不再进入追加分支 | brotli 1.2.0 baseline：真实 trigger 下 three mounts 安装成功，`safe-literal-switch` 命中 543,006 次、`run=1`；进程改为**自旋挂死**，`buffer_length` 保持 0（不再增长）；正常流输出哈希与未打补丁完全一致 |

## 未收窄的 B 类案例及原因

- **CVE-2026-56154 / CVE-2026-93546 / CVE-2026-42533**：benchmark 的 benign seed 与 PoC 是**同一个请求**
  （56154 都是带 UA 的 `/condition`；93546 都是 `/dav/file.txt` 的 PROPPATCH；42533 都是 `/map/ordinary`），
  任何"只拦攻击"的条件都会同时拦掉 benign，收窄无意义——应先修 spec（给这些案例换一个不触发 sink 的 benign seed）。
- **CVE-2026-42945 / CVE-2026-9256**：入口谓词就是 `invoke_regex == 1`（hook 被调用），要收窄必须先拿到真实触发条件；
  两者行为完全相同，建议只保留一个。
- **CVE-2026-27654**：现有谓词已经是"短 Destination 才拦"，没有明显 over-block；按 `method==COPY` 收窄会有
  under-block 风险（MOVE 共用同一个 sink）。
- **CVE-2026-111497-block-switch**：这是"用挂死换内存安全"的补偿措施（真实修复是升级 brotli，见
  `google/brotli@0ed4268a`）。不要装到已修复的 brotli 上（修复版的 `Safe*` 返回错误码，`1` 会被当成
  `BROTLI_DECODER_SUCCESS`，抵消官方修复）。

## 启用方式

```sh
python -m runtime.dsl.run --dsl runtime/dsl/patches_narrow/CVE-2026-109619.json --pid <pid> --duration 30
```

## 验证记录

- 109619：`run=0`（plain） / `run=1`（progress），响应均为 `{"message":"hi","files":["f"],...}`；
- 63292：Host 段数 1/4/20/39 → 200 `run=0`，80 段 → 414 `run=1`。

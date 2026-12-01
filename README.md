# VulGate-v1

VulGate-v1 的主链是：

```text
JSON DSL 补丁
  ↓ parser.py
PatchSpec / MountSpec（behavior 为 C 函数）
  ↓ vm.py
Shadow VM 字节码
  ↓ resolve.py + x86.py + dwarf_local.py + dwarf_types.py
绝对地址 / callsite / caller local / 结构体成员偏移
  ↓ vm_run.py
Frida bridge（vulgate_frida.so）
  ↓ Interceptor.attach / Interceptor.replace
运行中的用户态进程
```

目标是：

> 输入一个 DSL 补丁，编译成 VM 字节码，自动解析符号和位置，安装到真实进程，并由 VM 返回 PASS/BLOCK。

独立 `libffi + funchook` 原型在当前仓库的 `ffi-backend` 分支，尚未合入 `main`。

---

## 1. DSL → VM 主链实现

### 1.1 解析

`runtime/dsl/parser.py`

把 JSON 补丁解析成：

```text
PatchSpec
  actions: dict[str, ActionSpec]   # 由 behavior 的 return 常量推导
  maps:    dict[str, MapSpec]
  mounts:  list[MountSpec]
```

每个 mount 包含：

```text
id / location / args / return_type
type: intercept | read            # 原 read_point
behavior（C 函数 AST）
global_names / local_names / field_names
```

### 1.2 编译

`runtime/dsl/vm.py`

每个 mount 编译成一个 VM 程序。

值表达式编译到寄存器/helper：

```text
argN                 → GET_ARG
global("sym")        → 安装期解析成绝对地址常量
field("S","m")       → 安装期解析成成员字节偏移常量
vg_read_u8/u16/u32/u64/pointer
                     → SAFE_READ_* helper
算术 / 位运算         → ALU 指令
map_set/map_get      → MAP_SET / MAP_GET
map_present(...)     → MAP_PRESENT
map_take(...)        → MAP_GET + consume
local("x")           → 从 caller frame 读取
```

条件编译成跳转：

```text
if / == / != / < / <= / > / >= / && / || / !
  ↓
条件分支 + block/pass 标签

return <常量>   → r0 = BLOCK, exit（常量即动作返回值）
自然结束        → r0 = PASS, exit
```

VM 的返回值：

```text
SHADOW_PASS     0
SHADOW_BLOCK    1
SHADOW_UNKNOWN  2
SHADOW_VM_ERROR 3
```

### 1.3 位置解析

`runtime/dsl/resolve.py`

负责：

1. 从 `/proc/<pid>/maps` 找到 module 路径与 load base；
2. 用 `nm` 解析符号；
3. 把 module-relative offset 转成绝对地址；
4. 解析 `global("...")`；
5. 对 `callsite` / `line` 位置调用 `x86.py`；
6. 对 `local()` 调用 `dwarf_local.py`；
7. 对 `field("Struct","member")` 调用 `dwarf_types.py`，从目标 ELF 的 DWARF 取成员偏移。

`runtime/dsl/x86.py` 当前只支持 x86-64：

```text
nm -S + objdump call 扫描 + addr2line
DWARF decoded line
```

支持的位置写法：

```text
location: symbol="fn", args=[pointer], return=int64

location: offset=0x1234

location: callsite(
    module="libpd_brotli.so",
    caller="BrotliDecoderDecompressStream",
    callee="WriteRingBuffer",
    line=2426
)

location: line(file="decode.c", line=2426)

location: address(module="libpd_brotli.so", offset=0x1234)
```

`runtime/dsl/dwarf_local.py` 读取：

```text
DW_TAG_variable
DW_TAG_formal_parameter
DW_AT_location
  DW_OP_fbreg / DW_OP_reg / DW_OP_breg / DW_OP_const / deref
```

`DW_OP_fbreg` 按子程序的 `DW_AT_frame_base` 换算：若 frame base 是
`DW_OP_call_frame_cfa`，用序言推 CFA（`push rbp; mov rsp,rbp` → `rbp+16`，
否则 `rsp + pushes + sub`）。当前支持 exprloc；loclist 还没有实现。

### 1.4 安装

`runtime/dsl/vm_run.py`

先构建 Frida bridge：

```sh
python -m runtime.frida.build
```

产物：

```text
build/frida-vm/vulgate_frida.so
```

安装流程：

1. 编译 bridge（包含 `runtime/vm.c`）；
2. 对每个 mount：
   - `vg_program_create(bytecode)`；
   - observer：`Interceptor.attach`；
   - guard：`Interceptor.replace`；
   - 用 `NativeFunction` 调用 `vg_run_with_maps`；
   - BLOCK：返回 action；
   - PASS：调用原函数；
3. 输出 target / hits / run。

安装器使用 `NativeFunction` 和显式 `int64`，不依赖 `SystemFunction` 的 `{value, errno}` 包装。

### 1.5 VM 与 map

`runtime/vm.c`

Shadow VM 是 eBPF 子集解释器：

```text
shadow_ctx {
  args[6];
  regs[16];
  maps / map_count;
}

run_ebpf_vm(ctx, program, stats)
```

helper：

```text
GET_ARG
SAFE_READ_U8/U16/U32/U64
GET_REG
SCRATCH_LOAD / SCRATCH_STORE
MAP_SET
MAP_GET
MAP_PRESENT
MAP_DELETE
```

map 是程序级对象：

```text
vg_map_pool_create
vg_run_with_maps
```

observer 和 guard 共享同一个 map pool。

---

## 2. 用法

### 2.1 构建 bridge

```sh
python -m runtime.frida.build
```

### 2.2 检查 DSL

```sh
python -m runtime.dsl.run \
    --dsl runtime/dsl/patches/CVE-2026-42945.json \
    --check
```

### 2.3 安装到运行中进程

```sh
python -m runtime.dsl.run \
    --dsl runtime/dsl/patches/CVE-2026-42945.json \
    --pid 1234 \
    --duration 30
```

### 2.4 spawn 并安装

```sh
python -m runtime.dsl.run \
    --dsl runtime/dsl/patches/CVE-2026-15176.json \
    --spawn ./nginx \
    --duration 30
```

### 2.5 显式指定 bridge

```sh
python -m runtime.dsl.run \
    --dsl patch.json \
    --pid 1234 \
    --bridge-dir build/frida-vm
```

注意：

- 让 `--duration` 自然到期，不要用 `pkill` 强行结束；
- 强行中断 Frida detach 可能破坏目标进程；
- 当前没有常驻 daemon / uninstall 子命令。

---

## 3. DSL 功能与格式

### 3.1 补丁结构

一个补丁是一个 JSON 文件，`mounts` 为挂载点数组：

```json
{
  "mounts": [
    {
      "id": "CVE-2026-15176/ngx_http_map_uri_to_path",
      "location": {
        "symbol": "ngx_http_map_uri_to_path",
        "args": ["pointer", "pointer", "pointer", "uint64"],
        "return": "pointer"
      },
      "type": "intercept",
      "behavior": "int64_t guard(void * a0, void * a1, void * a2, uint64_t a3) {\n    if (a0 == 0) {\n        return 500;\n    }\n}"
    }
  ]
}
```

| 字段 | 说明 |
|---|---|
| `id` | 挂载点标识，同时是动作名；省略时用 behavior 的函数名 |
| `location` | `symbol` / `{module, symbol, args, return}` / `callsite` / `line` / `offset` |
| `type` | `intercept`（替换入口、可拦截）或 `read`（观测点、只写 map） |
| `behavior` | C 函数；`return <常量>` 即拦截动作，自然结束即 PASS |

**动作就是 behavior 的返回值**：所有 `return` 必须是同一个常量（例如 `-9`、
`400`、`500`），BLOCK 时原函数不执行、调用者收到该常量。`return_type` 支持
`void / int / uint / int64 / uint64 / pointer / string`；VM 只读，不支持 action writes。

### 3.2 location

```json
"location": "ngx_http_rewrite_handler"

"location": {"module": "libpd_brotli.so", "symbol": "WriteRingBuffer",
              "args": ["pointer", "pointer", "pointer", "pointer", "int"],
              "return": "int"}

"location": {"module": "libpd_brotli.so",
              "caller": "BrotliDecoderDecompressStream", "callee": "WriteRingBuffer"}

"location": {"file": "decode.c", "line": 2426}

"location": {"module": "libfoo.so", "offset": 2874}
```

不写 `offset` 时由 `resolve.py` 从符号/调用点/源码行解析模块内偏移，再加 module base。

### 3.3 behavior 语句与表达式

behavior 是 C 函数体的子集：局部变量声明/赋值、`if/else`、固定上界 `for`、`return`，
以及：

```c
arg0, arg1, ...                     // 目标函数实参
vg_read_u8/u16/u32/u64/pointer(x)   // 安全读，失败返回 -1
vg_read_s8/s16/s32/s64(x)           // 按宽度读，不做符号扩展
global("symbol")                    // 安装期解析绝对地址
field("Struct", "member")           // 安装期解析成员偏移（支持 "a.b" 嵌套）
local("name")                       // caller 局部变量（DWARF）
map_set / map_get / map_take / map_present
m[key] = v;  x = m[key];            // map 的索引写法
```

表达式支持算术、位运算、比较、逻辑和类型转换。**没有 `->` / `.`**：成员访问写成
`base + field("Struct","member")`；指针跨层要拆成多步 `vg_read_pointer` + `field()`。

### 3.4 有界 for 循环

```c
for (uint64_t i = 0; i < 64; i++) {
    if (i < alias && vg_read_u8(base + i) == 63) {
        found = 1;
    }
}
```

约束：上界是编译期常量、从 0 开始、`i++`、1..256 次、不支持嵌套循环；循环体可读写
局部变量与 map。VM 生成有界后向跳转，不展开。

### 3.5 `field()`：用字段名代替硬编码偏移

```c
uint64_t size = vg_read_u32(s + field("BrotliDecoderStateStruct", "ringbuffer_size"));
```

安装期由 `dwarf_types.py` 在目标 ELF 的 DWARF 中把 `(结构名, 成员路径)` 解析成字节
偏移，写进 case IR 并编译成立即数。支持结构 tag 名与 typedef 名、点号嵌套：

```text
field("BrotliDecoderStateStruct", "ringbuffer")     → 136
field("BrotliDecoderStateStruct", "br.next_in")     → 24
field("ngx_http_request_t", "uri.len")              → 856
```

结构不存在、成员不存在、位域、以及"指针/数组成员后面还要继续取成员"都会显式报错，
不会静默读错字段。代价是目标必须带 DWARF。

### 3.6 read point / map（可选）

`read` 型挂载点用 `Interceptor.attach` 安装，只写 map；`intercept` 型可读同一 map：

```json
{
  "maps": [{"name": "state", "capacity": 16}],
  "mounts": [
    {
      "id": "observe",
      "location": {"caller": "fn", "callee": "fn_inner"},
      "type": "read",
      "behavior": "int observe(uint64_t a0) {\n    state[a0] = arg1;\n}"
    }
  ]
}
```

- observer 与 guard 共享 `vg_map_pool_create` 创建的 map；
- 字符串 key 编译期映射成 u64，动态 key 直接用 `argN`；
- `map_take` 读取后删除，`map_present` 只判存在；
- map 是程序级全局，没有 thread-scoped 分片。

**当前 20 个交付补丁都只用 intercept，不用 read point 和 map**：判定所需的字段全部
来自被挂函数自身状态，单入口替换即可覆盖它的全部调用点。

### 3.7 代表性补丁：CVE-2026-111497

旧版用"callsite observer + map + 常量容量 8"建模，在真实库上环条件永远不成立；现在
改为按 `WriteRingBuffer`/`UnwrittenBytes` 的真实字段与语义自洽判定：

```json
{
  "mounts": [
    {
      "id": "refill_capacity",
      "location": {"module": "libpd_brotli.so", "symbol": "WriteRingBuffer",
                    "args": ["pointer", "pointer", "pointer", "pointer", "int"],
                    "return": "int"},
      "type": "intercept",
      "behavior": "int64_t refill_capacity(void * s, void * available_out, void * next_out, void * total_out, int force) {\n    if (s == 0) {\n        return -9;\n    }\n    uint64_t rb = vg_read_pointer(s + field(\"BrotliDecoderStateStruct\", \"ringbuffer\"));\n    uint64_t size = vg_read_u32(s + field(\"BrotliDecoderStateStruct\", \"ringbuffer_size\"));\n    uint64_t mask = vg_read_u32(s + field(\"BrotliDecoderStateStruct\", \"ringbuffer_mask\"));\n    uint64_t pos = vg_read_u32(s + field(\"BrotliDecoderStateStruct\", \"pos\"));\n    uint64_t rounds = vg_read_u64(s + field(\"BrotliDecoderStateStruct\", \"rb_roundtrips\"));\n    uint64_t ppos = vg_read_u64(s + field(\"BrotliDecoderStateStruct\", \"partial_pos_out\"));\n    if (rb == 0 || size == 0) {\n        return -9;\n    }\n    if (mask + 1 != size) {\n        return -9;\n    }\n    uint64_t base = pos;\n    if (pos > size) {\n        base = size;\n    }\n    uint64_t produced = base + rounds * size;\n    if (produced < ppos) {\n        return -9;\n    }\n    uint64_t unwritten = produced - ppos;\n    uint64_t avail = 0;\n    if (available_out != 0) {\n        avail = vg_read_u64(available_out);\n    }\n    uint64_t n = unwritten;\n    if (avail < n) {\n        n = avail;\n    }\n    if ((ppos & mask) + n > size) {\n        return -9;\n    }\n}"
    }
  ]
}
```

真实 `libpd_brotli.so` 上验证：

```text
正常流（两种调度）    基线 == 打补丁，67 次命中判定全为 PASS
构造越界态（ppos 超前）基线 SIGSEGV，打补丁返回 -9 且进程存活
合法态、非原 callsite  正常放行（不再 fail-closed 误拦）
```

## 4. 选用的 20 个漏洞补丁

当前 `runtime/dsl/patches/` 中选了以下 20 个 CVE：

| # | 漏洞 | 应用 | 挂载函数 | 当前验证状态 |
|---:|---|---|---|---|
| 1 | CVE-2026-15176 | nginx | `ngx_http_map_uri_to_path` | 已验证：`/files/file.txt` 200 → 500 |
| 2 | CVE-2026-27654 | nginx | `ngx_http_dav_copy_move_handler` | 已验证：DAV COPY 204 → 400（真实基线 SIGSEGV） |
| 3 | CVE-2026-42055 | nginx | `ngx_http_proxy_v2_create_request` / `ngx_http_grpc_create_request` | 已验证：`/h2proxy`、`/grpc` 502 → 500 |
| 4 | CVE-2026-42533 | nginx | `ngx_http_map_variable` | 已命中且 BLOCK 执行；HTTP 仍为 200（该返回 -1 未改变状态） |
| 5 | CVE-2026-42945 | nginx | `ngx_http_rewrite_handler` | 已验证：BLOCK 500；PASS 变体 302 |
| 6 | CVE-2026-47360 | httpd | `proxy_handler` | 已验证触发：internal redirect run=1（HTTP 404 由 ErrorDocument 决定） |
| 7 | CVE-2026-56153 | httpd | `xlate_out_filter` | 已验证：charset 请求 200 → 500 |
| 8 | CVE-2026-56154 | httpd | `lookup_variable` | 已验证：`Location: ...?x=` |
| 9 | CVE-2026-56449 | httpd | `pcomment` | 已验证：条件注释被删除 |
| 10 | CVE-2026-57941 | httpd | `h2_c1_setup` | 已验证：HTTP/2 连接失败 |
| 11 | CVE-2026-60005 | nginx | `ngx_http_regex_exec` | 已触发 run=1（SSI set subrequest）；HTTP 层仍 200 |
| 12 | CVE-2026-63292 | httpd | `mva_translate` | 已验证：vhost 请求 200 → 414 |
| 13 | CVE-2026-63686 | httpd | `xml2enc_ffunc` | 已验证：xml 请求 200 → 500 |
| 14 | CVE-2026-9256 | nginx | `ngx_http_rewrite_handler` | 已验证：500 |
| 15 | CVE-2026-93479 | nginx | `ngx_http_script_check_length` | **未通过**：真实 nginx 下请求挂住 |
| 16 | CVE-2026-93546 | httpd | `dav_method_proppatch` | 已验证：PROPPATCH 207 → 503 |
| 17 | CVE-2026-97205 | nginx | `ngx_http_copy_filter` | 已验证触发：SSI + proxy_store + aio_write，run=1；HTTP 000（action -1 断流） |
| 18 | CVE-2026-109618 | PHP | `rfc1867_post_handler` | 已验证：multipart 解析被阻断 |
| 19 | CVE-2026-109619 | PHP | `php_session_rfc1867_callback` | 已验证：fresh session 下 files 正常、progress=false |
| 20 | CVE-2026-111497 | brotli | `WriteRingBuffer`（无 callsite observer） | 已验证：环不变量越界 → -9，正常流无差异 |

说明：

- 20 个 patch 都已经完成过安装；
- 上表“已验证”只表示在当前真实应用路径上观察到了预期效果；
- `93479` 仍未通过；
- `109619` 在 fresh session 下已验证通过；
- `93479` 的 coarse 替代版本在 `runtime/dsl/patches_alt/CVE-2026-93479-rewrite.json`：
  hook `ngx_http_rewrite_handler`，返回 500，不需要 action writes；已验证真实 nginx 500，但粒度比官方 check_length 条件粗；
- 验证 109619 时必须使用新的 `PHPSESSID`（或开启 `session.upload_progress.cleanup`），否则会读到同一 session 上一次请求遗留的 progress，误判为未生效；
- `60005` 已用 SSI set subrequest 触发 run=1，但 action -1 没有在 HTTP 层体现；
- `97205` 已用 SSI + proxy_store + aio_write 触发 run=1，HTTP 000 是 action -1 断流；
- `42533` 的 guard 已执行 BLOCK，但该函数的返回 -1 没有改变 HTTP 200 结果，不能算 HTTP 层已验证阻断。

### 4.1 写依赖补丁的 return-only 降级

VM 只读，不支持 action writes，因此 3 个写依赖补丁改成 return-only：

```text
CVE-2026-93479:
  ngx_http_script_check_length + length != 0
  return -1
  另有 runtime/dsl/patches_fine/CVE-2026-93479.json（end - pos < len）

CVE-2026-42945 / CVE-2026-9256:
  ngx_http_rewrite_handler
  return 500
```

这是有意的语义降级，不等于原始字段写补丁。

---

## 5. DSL → VM → Frida 性能

测试环境：

```text
nginx: 1.31.6, master_process off
injector: Frida 17.26.2 / Python 3.12
请求: GET /rewrite/ordinary
补丁: CVE-2026-42945
负载: 32 线程，5 s 采样
```

方法：

- baseline / VM 各跑 5 次；
- 取中位数，并给 min–max；
- 每次前 warm-up；
- VM 安装后等待 2 s；
- patch 自然结束，不强制 pkill。

结果：

| 模式 | RPS 中位数 | RPS min–max | p95 中位数 | p99 中位数 | HTTP |
|---|---:|---:|---:|---:|---|
| baseline | 974.34 | 900.77–1045.92 | 70.82 ms | 98.76 ms | 302 |
| DSL→VM→Frida | 864.97 | 853.58–975.07 | 78.43 ms | 103.13 ms | 500 |

结论：

```text
RPS:  -11.2%
p95:  70.82 ms → 78.43 ms
p99:  98.76 ms → 103.13 ms
```

注意：

- baseline 自身波动约 ±7%；
- 该补丁把 302 改成 500，业务路径不同，RPS 差异不完全等于纯 hook 开销；
- 但 VM 相对 baseline 的方向在 5 次运行中稳定；
- 当前未做 CPU 绑核。

更完整结果见 [`PERFORMANCE.md`](PERFORMANCE.md)。

### 5.1 补丁安装耗时

同一 nginx 进程、已有 `build/frida-vm/vulgate_frida.so`、`CVE-2026-42945`：

```text
resolve + compile（5 次）:
  median 27.75 ms
  min    26.05 ms
  max    48.70 ms

CLI 端到端安装（5 次）:
  0.50–0.52 s
  median 0.51 s
```

说明：

- `resolve + compile` 是纯 Python 的 DSL 解析、符号/地址解析和字节码编译；
- CLI 端到端还包括 Python 启动、Frida attach、bridge 加载和 detach；
- 测试使用 `--duration 0.1`，不是长驻安装。

安装耗时命令：

```sh
/usr/bin/time -f '%e' \
  python -m runtime.dsl.run \
  --pid <pid> \
  --dsl runtime/dsl/patches/CVE-2026-42945.json \
  --duration 0.1
```

---

## 6. 当前限制

- VM 只读，不支持 action writes；
- 无 `->` / `.`；成员访问用 `field("Struct","member")`，指针跨层需多步 `vg_read_*`；
- `field()` 不支持位域、匿名成员、数组下标；要求目标带 DWARF（strip 后解析失败）；
- `for` 只支持固定常量上界、从 0 开始、`i++`、≤256 次，不支持嵌套循环/while；
- callsite 目前只解析直接 `call`，PLT/内联调用有限；
- 位置解析只适配 x86-64 Linux；
- `local()` 只支持 DWARF exprloc，loclist 未实现；`DW_OP_fbreg` 需要可解析的
  `DW_AT_frame_base`（CFA 情形按序言推 `rbp+16` / `rsp+bias`）；
- 决策返回值 0/1/2/3 中，当前安装器只把 1 当拦截，UNKNOWN/VM_ERROR 按放行处理；
- map 是程序级全局，没有 thread-scoped 分片；
- Frida 回调仍主要适合单线程路径；
- 没有常驻 daemon / uninstall 子命令；
- 安装失败没有完整事务回滚；
- 真实应用行为覆盖仍不完整：
  - nginx：部分 patch；
  - httpd：部分 patch；
  - PHP：109618 通过，109619 在 fresh session 下通过；
  - brotli：111497 通过；
- 93479 当前仍未通过；
- 60005 已触发 run=1，但 HTTP 层没有体现 action 效果；
- 97205 已触发 run=1，HTTP 000 是 action -1 断流；
- 42533 的 BLOCK 已执行，但 HTTP 层没有观察到阻断效果。

---

## 7. 仓库结构

```text
runtime/dsl/
  parser.py          JSON DSL 解析（behavior 为 C 函数）
  vm.py              DSL → VM 字节码
  resolve.py         符号/地址/global/field/local 解析
  x86.py             x86-64 callsite/line 解析
  dwarf_local.py     caller local 解析（含 frame base/CFA）
  dwarf_types.py     结构体成员名 → 偏移（嵌套、typedef）
  vm_run.py          Frida 安装器
  patches/           20 个 CVE JSON 补丁
  patches_alt/       93479 粗粒度替代版
  patches_fine/      93479 细粒度版

runtime/vm.c         Shadow VM
runtime/frida/       Frida bridge/build/symbols
tests/               DSL/VM 测试
tools/               性能与同步工具
```

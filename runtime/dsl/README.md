# Patch DSL → VulGate Shadow VM

`runtime/dsl/` 把 JSON 形式的补丁 DSL 编译成 `runtime/vm.c` 可执行的 eBPF 子集
字节码，经 Frida bridge 安装进用户态进程；执行引擎固定为 VulGate Shadow VM。

## 文件

| 文件 | 作用 |
|---|---|
| `parser.py` | JSON 补丁 → `PatchSpec`（含 C 函数形式的 behavior） |
| `vm.py` | behavior 表达式 → VM 字节码 |
| `resolve.py` | 安装期补 `offset`、解析 `global("...")`、`field(...)`、`local(...)` |
| `x86.py` | x86-64 callsite / source line 解析 |
| `dwarf_local.py` | caller 局部变量（DWARF `DW_AT_location`，含 `DW_AT_frame_base`/CFA） |
| `dwarf_types.py` | 结构体成员名 → 字节偏移（支持嵌套、typedef 名） |
| `vm_run.py` | Frida 安装器：`vg_program_create` / `vg_run_with_maps` / `Interceptor` |
| `run.py` | 统一 CLI |
| `patches/*.json` | 20 个 CVE 补丁 |
| `patches_alt/`、`patches_fine/` | 93479 的替代/细粒度版本 |
| `vm_*_validate.py`、`vm_bench.py` | 合成 fixture 上的 VM 验证与基准 |

## 一、补丁格式

一个补丁是一个 JSON 对象，`mounts` 是挂载点数组。每个挂载点：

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
| `id` | 挂载点标识；省略时用 behavior 的函数名。同时是动作名（回执/命中统计用） |
| `location` | 挂载位置：符号字符串，或 `{module, symbol, args, return}`，或 `callsite`/`line`/`address` 形式 |
| `type` | `intercept`（替换入口，可拦截）或 `read`（观测点，只记 map） |
| `behavior` | 一个 C 函数：返回常量即拦截动作；自然结束即 PASS |

**动作就是 behavior 的返回值**：函数里所有 `return <常量>;` 必须一致，该常量就是
BLOCK 时调用者收到的返回值（例如 `-9`、`400`、`500`）。`return_type` 支持
`void / int / uint / int64 / uint64 / pointer / string`；VM 只读，不支持 action writes。

`location` 的四种写法：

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

不写 `offset` 时由安装期从符号/调用点/源码行解析出模块内偏移，再加 module base。

## 二、behavior 语句与表达式

behavior 是普通 C 函数体的子集：局部变量声明/赋值、`if/else`、固定上界 `for`、
`return`，以及下列可调用对象：

```c
arg0, arg1, ...                          // 目标函数实参
vg_read_u8/u16/u32/u64/pointer(x)        // 安全读内存（失败返回 -1）
vg_read_s8/s16/s32/s64(x)                // 同上，按宽度读取（不符号扩展）
global("symbol")                         // 安装期解析成绝对地址
field("Struct", "member")                // 安装期解析成成员字节偏移
local("name")                            // caller 局部变量（DWARF）
map_set("m", key, value)                 // map 写入
map_get("m", key)                        // map 读取
map_take("m", key)                       // 读取后删除
map_present("m", key)                    // 是否存在
m[key] = value;                          // map_set 的索引写法
x = m[key];                              // map_get 的索引写法
```

表达式支持算术 `+ - * / %`、位运算 `& | ^ << >>`、比较 `== != < <= > >=`、
逻辑 `&& || !`、强制类型转换（只用于改变类型标注）。**没有 `->` / `.`**：
成员访问用 `base + field("Struct","member")`；`field()` 的路径支持点号嵌套
（如 `field("BrotliDecoderStateStruct", "br.next_in")`）。

### 有界 for 循环

```c
for (uint64_t i = 0; i < 64; i++) {
    if (i < alias && vg_read_u8(base + i) == 63) {
        found = 1;
    }
}
```

约束：上界是编译期常量、从 0 开始、`i++`、迭代次数 1..256、**不支持嵌套循环**；
循环体里可以读写局部变量和 map。VM 用有界后向跳转实现，不展开。

### `field()`：字段名而不是数字

```c
uint64_t size = vg_read_u32(s + field("BrotliDecoderStateStruct", "ringbuffer_size"));
```

安装期由 `runtime/dsl/dwarf_types.py` 在目标 ELF 的 DWARF 里查
`(结构名, 成员路径)` → 字节偏移，写进 case IR 的 `member_plans`/`field_offsets`，
编译进字节码就是一个立即数。好处是换构建/版本时偏移自动重算，结构改名或成员消失
会**安装失败**，而不是静默读错字段。

支持的写法：

```text
field("BrotliDecoderStateStruct", "ringbuffer")        // 结构 tag 名
field("ngx_http_request_t", "uri.len")                 // typedef 名 + 嵌套成员
field("BrotliDecoderStateStruct", "br.next_in")        // 两层
```

错误情形（显式报错，不静默）：

```text
结构名不存在 / 成员不存在 / 成员是位域 / 成员是指针或数组但路径还想继续
（后两种要拆成多步 vg_read_pointer + field）
```

## 三、read point 与 map（可选）

`read` 型挂载点用 `Interceptor.attach` 安装，只写 map，不改变原函数；`intercept`
型挂载点用 `Interceptor.replace` 安装，可读同一个 map：

```json
{
  "maps": [{"name": "current_input", "capacity": 64}],
  "mounts": [
    {
      "id": "before_refill",
      "location": {"module": "libpd_brotli.so",
                    "caller": "BrotliDecoderDecompressStream",
                    "callee": "WriteRingBuffer"},
      "type": "read",
      "behavior": "int before_refill(uint64_t a0) {\n    current_input[a0] = local(\"available_in\");\n}"
    },
    {
      "id": "refill_capacity",
      "location": {"module": "libpd_brotli.so", "symbol": "WriteRingBuffer",
                    "args": ["pointer", "pointer", "pointer", "pointer", "int"],
                    "return": "int"},
      "type": "intercept",
      "behavior": "int refill_capacity(void * a0, void * a1, void * a2, void * a3, int a4) {\n    if (map_present(\"current_input\", (uint64_t)(uintptr_t)a0) == 0) {\n        return -9;\n    }\n}"
    }
  ]
}
```

- map 由 `vg_map_pool_create` 创建，observer 与 guard 共享；
- 字符串 key 在编译期映射成 per-map 的 `u64` id，动态 key 直接用 `argN`；
- map 是程序级全局，没有 thread-scoped 分片。

当前 20 个交付补丁**都只用 intercept、不用 read point 和 map**：判定所需的字段
全部从被挂函数自身状态读取，单入口替换即可覆盖所有调用点（参见 111497）。

## 四、安装期解析

`runtime/dsl/resolve.py`：

1. 从 `/proc/<pid>/maps` 找 module 路径与 load base；
2. `nm` 解析 symbol → module 内偏移；
3. `callsite`/`line` 交给 `x86.py`（`objdump` 扫描 `call`、`addr2line`、
   `--dwarf=decodedline`）；
4. `global("...")` → 绝对地址；
5. `field(...)` → `dwarf_types.py` 查成员偏移（支持嵌套、typedef 名）；
6. `local(...)` → `dwarf_local.py` 读 `DW_AT_location`，`DW_OP_fbreg` 按
   子程序的 `DW_AT_frame_base` 换算（CFA 情形用序言推出的 `rbp+16`/`rsp+bias`）。

## 五、决策语义

```text
r0 = 0  PASS      调用原函数
r0 = 1  BLOCK     返回 behavior 的常量，原函数不执行
r0 = 2  UNKNOWN   未定义（当前 JS 侧按放行处理）
r0 = 3  VM_ERROR  执行错误（当前 JS 侧按放行处理）
```

程序在挂载点入口同步执行：`vg_read_*` 读的就是那一刻的内存；`read` 点先按 recipe
记录 caller 局部变量，再执行 VM。

## 六、CLI

```sh
# 解析并打印挂载点（不安装、不解析地址）
python -m runtime.dsl.run --dsl runtime/dsl/patches/CVE-2026-42945.json --check

# 安装到运行中进程
python -m runtime.dsl.run --dsl runtime/dsl/patches/CVE-2026-42945.json --pid 1234 --duration 30

# spawn 并安装
python -m runtime.dsl.run --dsl runtime/dsl/patches/CVE-2026-15176.json --spawn ./nginx --duration 30

# 显式指定 bridge
python -m runtime.dsl.run --dsl runtime/dsl/patches/CVE-2026-15176.json --pid 1234 \
    --bridge-dir build/frida-vm
```

bridge 由 `python -m runtime.frida.build` 构建到 `build/frida-vm/vulgate_frida.so`。
`--duration` 让它自然到期再 detach，不要强行 kill。

## 七、验证（服务器 qizhi-51）

```sh
python -m runtime.dsl.vm_validate
python -m runtime.dsl.vm_map_validate
python -m runtime.dsl.vm_callsite_validate
python -m runtime.dsl.vm_brotli_validate
python -m runtime.dsl.vm_php_validate
python -m runtime.dsl.vm_93479_validate
python -m pytest tests/test_dsl*.py
```

历史结果（合成 fixture，脚本输出为准）：

- `vm_validate`：逐补丁 fixture，命中即 BLOCK；
- `vm_map_validate`：动态 key + consume，第一次 BLOCK、第二次 PASS；
- `vm_callsite_validate`：callsite + `local("available_in")`；
- `vm_brotli_validate`：111497 旧版 observer/local/map 语义；
- `vm_php_validate`：PHP 109618 全局 selector 真实读取；
- `vm_93479_validate`：官方 `check_length + length != 0` 与细粒度 `end - pos < len`。

真实 nginx 1.31.6：27654 DAV COPY 由 204 变 400；93479/42945 由 200/302 变 500。

## 八、限制

- VM 只读，不支持 action writes；
- 无 `->` / `.`；成员访问用 `field()`，指针跨层需多步 `vg_read_*`；
- `field()` 不支持位域、匿名成员、数组下标；要求目标带 DWARF；
- `local()` 只支持 DWARF exprloc，loclist 未实现；无 DWARF 的函数无法取局部变量；
- 循环：固定常量上界、从 0、`i++`、≤256 次，不支持嵌套/while；
- 位置解析只适配 x86-64 Linux；callsite 只解析直接 `call`；
- map 是程序级全局，没有 thread-scoped 分片；字符串 key 仅编译期；
- Frida 回调主要适合单线程路径；
- UNKNOWN / VM_ERROR 目前按放行处理（fail-open），需要时可改成拦截；
- 安装失败没有完整事务回滚；没有常驻 daemon / uninstall 子命令。

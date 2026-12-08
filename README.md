# VulGate-v1

VulGate-v1 是一个面向运行中用户态进程的热补丁原型与验证框架，主链为：

```text
JSON DSL 补丁
  ↓ runtime/dsl/parser.py
PatchSpec / MountSpec（behavior 为受限 C 函数子集）
  ↓ runtime/dsl/vm.py
eBPF 字节码（基于 third_party/libebpf 执行与校验）
  ↓ runtime/dsl/resolve.py + x86.py + dwarf_local.py + dwarf_types.py
符号地址 / callsite / caller local / DWARF 结构体成员偏移
  ↓ runtime/dsl/vm_run.py + build/frida-vm/vulgate_frida.so
Frida Interceptor.attach / Interceptor.replace → 运行中的目标进程
  ↓ tools/patch_fuzz/（双进程 P0 vs P1 自动功能 Fuzz）
正常功能损伤率 & 漏洞残留/绕过检查
```

核心目标：

> 输入一份声明式 JSON DSL 热补丁，编译为 `libebpf` Shadow VM 字节码，在安装期自动解析符号与 DWARF 字段偏移并热挂载到运行中进程；随后围绕已知 PoC 与已安装补丁执行双进程自动 Fuzz，快速检验补丁是否伤及正常功能以及漏洞是否仍可被变体绕过。

> 注：独立 `libffi + funchook` 后端原型位于 `ffi-backend` 分支；形式化符号验证原型位于 `symbolic-verification` 分支。

---

## 1. 快速开始

### 1.1 环境准备

Linux x86-64 环境需具备 `cc`/`gcc`、Python 3.10+ 及依赖：

```sh
pip install -r requirements-dsl.txt -r requirements-frida.txt -r requirements-dev.txt
```

### 1.2 编译 `libebpf` + Frida Bridge

```sh
python -m runtime.frida.build --output build/frida-vm
# 或 make build-vm
```

产物位于 `build/frida-vm/vulgate_frida.so`（内嵌 `runtime/vm.c` 与 `third_party/libebpf`）。

### 1.3 校验与安装 DSL 补丁

```sh
# 仅静态检查 DSL 语法与编译
python -m runtime.dsl.run \
    --dsl runtime/dsl/patches/CVE-2026-15176.json \
    --check

# 热安装到运行中的进程
python -m runtime.dsl.run \
    --dsl runtime/dsl/patches/CVE-2026-15176.json \
    --pid <PID> \
    --bridge-dir build/frida-vm \
    --duration 30

# 或 spawn 启动并安装
python -m runtime.dsl.run \
    --dsl runtime/dsl/patches/CVE-2026-15176.json \
    --spawn ./nginx \
    --bridge-dir build/frida-vm \
    --duration 30
```

注意：让 `--duration` 自然结束或用 `SIGINT` 优雅退出，避免用 `SIGKILL` 强行中断 Frida detach。

### 1.4 运行单元测试

```sh
python -m pytest tests/test_dsl.py tests/test_dsl_vm.py tests/test_dsl_resolve.py tests/test_dsl_x86.py tests/test_patch_fuzz.py -v
```

---

## 2. 补丁安装后双进程自动 Fuzz（`tools/patch_fuzz/`）

传统补丁验收只回放单个原始 PoC 和几条固定正常请求，容易漏掉**过宽误伤（over-blocking）**、**变体绕过（incomplete patch）**以及**提前返回导致的挂死/状态破坏**。

`tools/patch_fuzz/` 实现了一个面向研究验证的轻量级**双进程（$P_0$ 未打补丁基线 vs $P_1$ 热补丁进程）自动功能 Fuzz 模块**，**不依赖官方修复版**，适合真实 0-day 热修复场景。

### 2.1 工作流程

1. **语料自动生成（`tools/patch_fuzz/mutator.py` + 可选 `llm_synth.py`）**
   - 解析已安装补丁 JSON 的 DSL AST（提取挂载符号、返回值、原子比较谓词与常量）；
   - 解析目标 `nginx.conf` 的所有有效 `location`（自动跳过不可达的占位后端），结合种子请求自动生成 **Benign Fuzz 集**；
   - 保留原始 PoC 的触发路由骨架与多步序列，自动生成 **PoC 变体集**（路径长度梯度、URL 编码与规范化、Method 切换、**通用自定义 Header 值变异**、**Body/JSON/Chunked 变异**、DSL 常量贴边变异）；
   - 可选 `--llm`（或 `--llm-seeds <cache.json>`）：启动前一次性调用 OpenAI 兼容接口，基于 `PoC + 补丁 DSL + nginx.conf` 生成针对性绕过与贴边正常种子。
2. **Raw TCP HTTP 通道与两轮挂点反馈（`transport.py` + `runner.py`）**
   - 底层使用原始 TCP Socket（`send_raw_http`），支持 Body、`Transfer-Encoding: chunked`、`raw_bytes_b64` 畸形报文与半包提前断连；
   - $P_0$（未打补丁基线）支持指定独立的 **ASan/UBSan 编译版 Nginx**（`--baseline-binary` 或环境变量 `NGINX_1296_ASAN` / `NGINX_1316_ASAN`），崩溃后自动重启，并通过 `ASAN_OPTIONS=log_path=...` 捕获静默内存越界；
   - $P_1$（真实非 ASan 热补丁进程）支持托管模式与 Live 模式，Round 1 过滤未命中挂点（`hits_delta == 0`）的无效变异，Round 2 围绕高价值父种子做聚焦二次变异。
3. **核心判定指标**
   - **`benign_damaged / benign_total (%)`（全局正常功能损伤率）** 与 **`hook_benign_dmg`（过钩正常损伤率，仅统计 `hits_delta > 0` 真正经过补丁函数的正常请求）**：若某条 Benign 变异意外触发 $P_0$ 崩溃/ASan，自动剔除出正常基数以防假误伤；
   - **`vuln_still_present`（漏洞是否仍存在）**：在 PoC 及变体中，只要任一请求导致 $P_1$ 崩溃（`patched_crash`）、超时挂死（`patched_hang`）、拦截后健康探针失败（`post_block_unhealthy`）、逻辑断言违例（`assertion_violated`），或 $P_0$ 触发 ASan/崩溃/异常而 $P_1$ 未拦截（`asan_confirmed_bypass` / `unblocked_crash_variant` / `unblocked_ub_variant`），即判定为 `YES` 并输出具体反例。

### 2.2 命令行用法

#### 模式 A：跑 `tests/benchmark/manifest.json` 中的 Nginx CVE

```sh
# 批量跑 manifest.json 中的全部 4 个 Nginx CVE（可选传 *_ASAN 启用 ASan-P0 漏洞放大）
NGINX_1296=/path/to/nginx-1.29.6/objs/nginx \
NGINX_1316=/path/to/nginx-1.31.6/objs/nginx \
NGINX_1296_ASAN=/path/to/nginx-1.29.6-asan/objs/nginx \
NGINX_1316_ASAN=/path/to/nginx-1.31.6-asan/objs/nginx \
python -m tools.patch_fuzz \
    --out /tmp/fuzz-bench \
    --patch-tree . \
    --bridge build/frida-vm \
    --max-benign 24 \
    --max-poc 24 \
    --timeout 1.5

# 单跑某一个 CVE，或使用 --patch / --llm / --llm-seeds / --baseline-binary
python -m tools.patch_fuzz \
    --out /tmp/fuzz-one \
    --case CVE-2026-15176 \
    --patch runtime/dsl/patches/CVE-2026-15176.json \
    --baseline-binary /path/to/nginx-1.31.6-asan/objs/nginx \
    --bridge build/frida-vm
```

#### 模式 B：对接已安装热补丁的运行中进程（Live 模式，支持 `--poc-json` 导入任意 PoC）

```sh
# 1) 启动热补丁安装器并开启本地只读状态端口
python demo/CVE-2026-15176/install_patch.py \
    --repo . \
    --patch runtime/dsl/patches/CVE-2026-15176.json \
    --pid <NGINX_PID> \
    --bridge build/frida-vm \
    --status-port 19090 \
    --duration 120 &

# 2) 直接对运行中的热补丁进程做双进程自动 Fuzz（也可用 --poc-json 传入含自定义 Header/Body/多步序列的任意 PoC）
python -m tools.patch_fuzz \
    --live-port <NGINX_PORT> \
    --live-pid <NGINX_PID> \
    --live-root <NGINX_ROOT> \
    --status-port 19090 \
    --binary /path/to/nginx-1.31.6/objs/nginx \
    --conf <NGINX_ROOT>/nginx.conf \
    --patch runtime/dsl/patches/CVE-2026-15176.json \
    --case-id CVE-2026-15176 \
    --poc-path /a-very-long-prefix/file.txt \
    --benign-path /plain \
    --benign-path '/value?name=ordinary' \
    --benign-path /files/file.txt \
    --out /tmp/fuzz-live
```

运行完成后在终端输出摘要表，并在 `--out/fuzz-report.json` 保存详细反例、过钩覆盖与反馈统计。

### 2.3 4 个真实 Nginx CVE 实测结果（ASan-$P_0$ vs 热补丁 $P_1$）

在 x86-64 Linux（$P_0$ 为 ASan+UBSan 版 `nginx-1.29.6` / `nginx-1.31.6`，$P_1$ 为普通带 DWARF 版 + `libebpf` 热补丁）上的实测结果：

| 案例 | 全局正常被伤 | 过钩正常被伤 | 漏洞是否仍存在 | 实测结论 |
|---|---|---|---|---|
| `CVE-2026-15176` | `0/24 (0.0%)` | `0/12 (0.0%)` | `NO` | 24 条 PoC 变体在 ASan-$P_0$ 触发 20 次崩溃/19 次 ASan 报告，$P_1$ 全部拦截且 12 条过钩正常请求无伤 |
| `CVE-2026-27654` | `0/24 (0.0%)` | `0/12 (0.0%)` | `YES (unblocked_crash_variant)` | ASan-$P_0$ 将静默 UB 放大为 13 次真实崩溃；检出 `Destination: http://127.0.0.1/dav` 及反馈派生的共 5 个绕过变体（补丁写死 `start = 0` 未剥离 scheme/host） |
| `CVE-2026-42945` | `24/24 (100.0%)` | `24/24 (100.0%)` | `NO` | 漏洞不再崩溃，但检出 `if (true) return 500` 造成 100% 正常功能受损 |
| `CVE-2026-93479` | `12/24 (50.0%)` | `12/13 (92.3%)` | `YES (patched_hang)` | 检出只返 `-1` 不写 `e->ip` 导致脚本请求死循环挂死，92.3% 过钩正常请求受损 |

---

## 3. 实时热补丁 Demo（`demo/CVE-2026-15176/`）

[`demo/CVE-2026-15176/`](demo/CVE-2026-15176/README.md) 演示真实内存安全漏洞 `CVE-2026-15176`（nginx `alias + rewrite` 路径长度不匹配导致 `SIGSEGV`）的端到端热修复、实时自动 Fuzz 与性能开销分解：

- **Phase A**：漏洞版 `nginx 1.31.6` 收到 `GET /a-very-long-prefix/file.txt` 真实崩溃（`SIGSEGV`）；
- **Phase B**：在运行中的 `nginx 1.31.6` 进程上在线安装 `CVE-2026-15176.json`，原 PoC 被安全拦截返回 `200` 且进程存活；
- **Phase B2（自动 Fuzz）**：直接对 Phase B 中已打补丁的运行中 Nginx 进程执行双进程自动功能 Fuzz，输出正常功能损伤率与漏洞残留结论（可通过 `SKIP_FUZZ=1` 跳过，`FUZZ_MAX_BENIGN` / `FUZZ_MAX_POC` 调样本数）；
- **Phase C**：官方修复版 `nginx 1.31.7` 行为对照；
- **Phase D**：多目标交错压测，将总开销拆解为 Frida 拦截、守卫逻辑与 VM 执行三部分（详见 [`demo/CVE-2026-15176/PERF-RESULTS.md`](demo/CVE-2026-15176/PERF-RESULTS.md)）。

运行方式：

```sh
cd demo/CVE-2026-15176
REPO=/path/to/VulGate-v1 \
PYTHON=/path/to/python \
BRIDGE=/path/to/build/frida-vm \
NGINX_VULN=/path/to/nginx-1.31.6/objs/nginx \
NGINX_REF=/path/to/nginx-1.31.7/objs/nginx \
bash run.sh
```

---

## 4. DSL 补丁格式与 `libebpf` Shadow VM

### 4.1 补丁结构

每个补丁是一个 JSON 文件，`mounts` 为挂载点数组：

```json
{
  "mounts": [
    {
      "id": "CVE-2026-15176/ngx_http_map_uri_to_path",
      "location": "ngx_http_map_uri_to_path",
      "type": "intercept",
      "behavior": "void * ngx_http_map_uri_to_path(void * a0, void * a1, void * a2, uint64_t a3) {\n    uint64_t alias = vg_read_u64(vg_read_pointer(vg_read_pointer(a0 + 40) + vg_read_u64(global(\"ngx_http_core_module\") + 0) * 8) + 112);\n    uint64_t flags = vg_read_u8(a0 + field(\"ngx_http_request_t\", \"uri_changed\"));\n    if (alias != 0 && (flags & 32) != 0) {\n        return NULL;\n    }\n}"
    }
  ]
}
```

| 字段 | 说明 |
|---|---|
| `id` | 挂载点标识；省略时默认取 `behavior` 函数名 |
| `location` | 支持 `"symbol"`、`"module!symbol"`、或对象 `{module, symbol, args, return}` / `{caller, callee, line}` / `{file, line}` / `{module, offset}` |
| `type` | `intercept`（替换入口、可提前拦截返回）或 `read`（只读观测点、仅写共享 map） |
| `behavior` | 受限 C 函数体；`return <常量>` 触发 `SHADOW_BLOCK` 并向调用者返回该常量，自然结束触发 `SHADOW_PASS` 并调用原函数 |

### 4.2 支持的内置原语与约束

```c
arg0, arg1, ...                     // 目标函数实参
vg_read_u8/u16/u32/u64/pointer(x)   // 安全只读内存访问（失败返回 SHADOW_UNKNOWN）
vg_read_s8/s16/s32/s64(x)           // 按宽度读取（零扩展）
global("symbol")                    // 安装期解析全局符号绝对地址
field("Struct", "member")           // 安装期从 DWARF 解析成员字节偏移（支持 "a.b" 嵌套与 typedef）
local("name")                       // 读取 caller 局部变量（DWARF exprloc）
map_set / map_get / map_take / map_present
m[key] = v;  x = m[key];            // 程序级共享 eBPF hash map（由 libebpf 提供）
```

- **无 `->` / `.` 语法**：成员访问写为 `base + field("Struct", "member")`，多层指针解引用拆成多步 `vg_read_pointer`；
- **有界 `for` 循环**：支持 `for (uint64_t i = 0; i < N; i++)`（编译期常量上界 `1..256`，不支持嵌套）；
- **Shadow VM 后端**：`runtime/vm.c` 基于 `third_party/libebpf` 实现字节码校验、沙箱执行与共享 hash map；决策返回值为 `SHADOW_PASS (0)`、`SHADOW_BLOCK (1)`、`SHADOW_UNKNOWN (2)`、`SHADOW_VM_ERROR (3)`（当前安装器仅对 `1` 执行拦截返回，其余放行）。

---

## 5. Benchmark 与补丁集合

- `runtime/dsl/patches/` 收录了 20 个 CVE 的 JSON DSL 补丁；`runtime/dsl/patches_narrow/` 提供部分收窄误拦的变体（如 `CVE-2026-109619`、`CVE-2026-63292`、`CVE-2026-111497-block-switch`）；`patches_alt/` 与 `patches_fine/` 为 `CVE-2026-93479` 的历史对照变体。
- [`tests/benchmark/`](tests/benchmark/README.md) 是以真实二进制行为为唯一真值的 Nginx benchmark（baseline vs reference `nginx 1.31.7` vs DSL 补丁）：

```sh
python tests/benchmark/run_nginx_benchmark.py \
    --out /tmp/benchmark-run \
    --patch-tree . \
    --bridge build/frida-vm
```

---

## 6. 性能开销概览

在 `demo/CVE-2026-15176` 的同轮交错压测中（`nginx 1.31.6`，3 轮 × 600 请求/路径，8 并发）：
- **常规直通守卫（`/alias/file.txt`）**：总 CPU 增量在约 `0–1%` 噪声水平（`+5~15 µs/req`）；
- **重计算压测守卫（256 次循环）**：VM 与纯 JS 守卫均可清晰测出 `+50~65 µs/req` 的逻辑增量；
- **DSL 解析与编译**：中位数约 `28 ms`；CLI 端到端热安装约 `0.5 s`（受主机负载影响）。

完整数据与压测方法见 [`PERFORMANCE.md`](PERFORMANCE.md) 与 [`demo/CVE-2026-15176/PERF-RESULTS.md`](demo/CVE-2026-15176/PERF-RESULTS.md)。

---

## 7. 当前限制

- VM 保持只读语义，不支持 action writes（例如无法直接修改 `e->ip` / `e->status` 复刻内部错误路径，导致 `CVE-2026-93479` 挂死）；
- `field()` 与 `local()` 依赖目标 ELF 携带 DWARF 调试信息；`local()` 当前仅支持 DWARF `exprloc`（暂不支持 `loclist`）；
- `x86.py` 的 callsite/line 位置解析仅适配 x86-64 Linux，callsite 仅解析直接 `call`；
- `tools/patch_fuzz/` 当前聚焦 HTTP / Nginx 场景（支持 `manifest.json` 4 个已采纳案例及自定义 Nginx Live 进程），尚未覆盖 PHP/Brotli 等非 HTTP 目标。

---

## 8. 仓库结构

```text
runtime/
  vm.c                 基于 libebpf 的 Shadow VM 与 hash map 封装
  autoshield.h         VM ABI、指令与辅助函数定义
  dsl/
    parser.py          JSON DSL 解析器（受限 C 函数子集）
    vm.py              DSL → eBPF 字节码编译器
    resolve.py         符号/地址/global/field/local 解析
    x86.py             x86-64 callsite / 源码行解析
    dwarf_local.py     DWARF caller 局部变量解析
    dwarf_types.py     DWARF 结构体成员名 → 偏移解析
    vm_run.py          Frida 热补丁安装器
    patches/           20 个 CVE JSON DSL 补丁
    patches_narrow/    收窄误拦的变体补丁
    patches_alt/       历史对照变体（参考）
    patches_fine/      历史细粒度变体（参考）
  frida/               Frida native bridge 构建与符号解析

third_party/libebpf/   用户态 eBPF VM、校验器与 map 实现

tools/
  patch_fuzz/          双进程（P0 [可选ASan] vs P1）PoC + 补丁自动功能 Fuzz 模块
    transport.py       Raw TCP HTTP 发送器（Body / Chunked / 畸形报文 / 半包断连）
    mutator.py         基于 PoC、nginx.conf 与 DSL AST 的通用语料与反馈变异器
    llm_synth.py       可选启动前一次性 LLM 语义种子合成与缓存加载
    runner.py          双进程执行器（ASan-P0 放大、过钩统计、两轮挂点反馈、差分 Oracle）
    __main__.py        CLI 入口（Benchmark 模式 & Live/--poc-json 模式）
  bench_http_load.py   HTTP 压测工具

demo/
  CVE-2026-15176/      Nginx 实时热补丁 + Phase B2 自动 Fuzz + Phase D 性能分解 Demo

tests/
  test_dsl*.py         DSL / VM / DWARF / x86 单元测试
  test_libebpf_vm.py   libebpf VM 单元测试
  test_patch_fuzz.py   双进程自动 Fuzz 单元测试与回环集成测试
  benchmark/           以真实二进制行为为基准的 Nginx benchmark（manifest.json）
```

# Application-grounded benchmark (nginx)

The VulGate `declarative20-specs` benchmark is **not** used as the oracle here:
it is self-written (`generate_specs.py`), some of its fixtures are stale, and
several cases declare a policy of `expression: True` while their "benign" seed
is the same request as the PoC.  This directory defines an independent
benchmark whose only ground truth is the behaviour of the real binaries:

* **baseline** – the vulnerable build (nginx 1.29.6 / 1.31.0 / 1.31.6);
* **reference** – the fixed upstream build (nginx 1.31.7);
* a case is **admitted** only if the baseline misbehaves (crash, abort, or a
  reproducible behavioural divergence) on a trigger input while the reference
  stays healthy, and every benign control behaves identically on both;
* response bodies are normalised (`nginx/<version>` → `nginx/VER`) so that
  error pages of the two versions compare equal;
* with `--patch-tree`, the repository DSL patch is installed on the baseline
  build and must (a) keep the benign controls identical to baseline and
  (b) stop the misbehaviour (block status or no crash/hang).

## Run

```sh
python tests/benchmark/run_nginx_benchmark.py \
    --out /tmp/benchmark-run \
    --patch-tree /mnt/vulgate-work/VulGate-new     # optional: also test the DSL patch
```

Required binaries (overridable with `NGINX_1296`, `NGINX_1310`, `NGINX_1316`,
`NGINX_1317`): the benchmark20 nginx builds, and the Frida bridge for
`--patch-tree` (`/mnt/vulgate-work/tmp/frida-vm-new` by default).

## Admitted cases

| case | baseline evidence | reference | DSL patch result |
|---|---|---|---|
| CVE-2026-15176 | `GET /a-very-long-prefix/file.txt` → nginx **SIGSEGV (-11)** | 200 `fn=` | **pass**: no crash, benign identical |
| CVE-2026-27654 | `COPY` with `Destination: /dav` → 404 from a garbage path (UB) | 400 | **pass**: 400, benign controls (normal COPY, boundary `/dav/`, `/dav/c`) unchanged |
| CVE-2026-42945 | `GET /a%25b`, `/%25…`, `/a%2525b` → nginx **SIGABRT (-6)** | 200 | **fail**: baseline crash reproduced and the guard blocks the trigger, but the patch hooks `ngx_http_rewrite_handler` and therefore answers 500 to *every* request including the benign controls (over-block) |
| CVE-2026-93479 | `/m/` capture requests followed by `/dynamic/…` → nginx **SIGABRT (-6)** | healthy | **fail**: the guard hooks `ngx_http_script_check_length` and returns `-1` without setting `e->ip`; every scripted request hangs (589 867 hits in one request) and benign `/value` breaks |

The two failures are the expected outcome of the existing action model, not a
harness bug:

* 42945 needs the precise sink (`ngx_http_script_regex_start_code`) for
  precision, but that sink is a `void` handler; a bare early return does not
  advance the script engine, so the safe implementation must reproduce the
  action's writes (`e->ip`, `e->status`).  The current caller-level guard is the
  safe-but-over-blocking alternative.
* 93479 is exactly the same write-requirement problem.

## Rejected cases (no reproducible baseline/reference difference)

`CVE-2026-60005`, `CVE-2026-9256`, `CVE-2026-97205`, `CVE-2026-42055`,
`CVE-2026-42533`: with the inputs from the old specs the baseline and the
reference behave identically (status and normalised body), so there is no
application-grounded oracle.  Their old PoCs/benign seeds must be rebuilt (or
the cases dropped) before any claim about the corresponding DSL patches can be
made.

## Coverage and the PHP / brotli status

This harness currently covers **nginx only**.  The other applications were
probed with the same criteria but no case is admissible yet:

* **PHP 8.5.12** (baseline vs reference builds): GET, urlencoded POST,
  multipart upload and upload-progress POST all behave identically.  The real
  source difference is OOM hardening in `main/rfc1867.c` / `ext/session/session.c`
  (`ZEND_HAS_OOM()` results are propagated instead of ignored), so an oracle
  needs an allocation failure inside multipart registration.  Driving
  `memory_limit` low makes both builds abort with the same 200/fatal-OOM page
  (only the allocation size in the message differs), so it is not an oracle
  yet.  A deterministic path is to inject an allocator failure at chosen
  allocation points (Zend MM / `LD_PRELOAD` shim) and compare baseline partial
  `$_POST`/`$_FILES` against reference error handling.
* **brotli 1.2.0** (baseline vs reference libraries): the reference build adds
  error propagation for block-switch decoding
  (`BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH = -17`), but a real stream that
  reaches the `max_block_type <= 1` branch is not available; corpus and
  truncation sweeps show no baseline/reference divergence.  The existing
  constructed-state driver is not a real benchmark case.
* **httpd 2.4.68 → 2.4.71**: not ported yet.

The same criteria (baseline misbehaves, reference healthy, benign controls
identical) must be met before these patches can be called verified.

"""Dual-process (baseline P0 [optional ASan] vs hot-patched P1) functional fuzz runner and oracle."""
from __future__ import annotations

import http.client
import http.server
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from typing import Any

from .llm_synth import load_llm_seeds, synthesize_llm_seeds
from .mutator import (
    derive_focused_benign_variants,
    derive_focused_poc_variants,
    extract_patch_hints,
    generate_fuzz_corpus,
    steps_key,
)
from .transport import normalize_body, send_raw_http

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

SANITIZER_PATTERNS = (
    re.compile(r'ERROR:\s*(?:AddressSanitizer|LeakSanitizer|UndefinedBehaviorSanitizer):[^\r\n]*'),
    re.compile(r'SUMMARY:\s*(?:AddressSanitizer|UndefinedBehaviorSanitizer):[^\r\n]*'),
    re.compile(r'[^\r\n]*:\d+:\d+:\s*runtime error:[^\r\n]*'),
)


def free_port() -> int:
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def detect_sanitizer_hit(stderr_text: str) -> tuple[bool, str]:
    if not stderr_text:
        return False, ''
    for pattern in SANITIZER_PATTERNS:
        match = pattern.search(stderr_text)
        if match:
            return True, match.group(0).strip()[:240]
    return False, ''


class _DummyBackend(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b'healthy\n'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        self.do_GET()

    def log_message(self, *args: Any) -> None:
        pass


def send_http(port: int, method: str, path: str, headers: dict[str, str] | None = None,
              root: Path | str | None = None, timeout: float = 1.5,
              body: str | bytes | None = None) -> dict[str, Any]:
    step: dict[str, Any] = {'method': method, 'path': path, 'headers': headers or {}}
    if body is not None:
        step['body'] = body
    return send_raw_http(port, step, root=root, timeout=timeout)


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == 'nt':
        if pid == os.getpid():
            return True
        import ctypes
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        handle = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            if not ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == STILL_ACTIVE
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    stat_path = Path(f'/proc/{pid}/stat')
    if stat_path.exists():
        try:
            fields = stat_path.read_text(encoding='utf-8', errors='ignore').split()
            if len(fields) >= 3 and fields[2] == 'Z':
                return False
        except OSError:
            return False
    return True


def _fetch_status_http(status_port: int) -> dict[str, Any] | None:
    if not status_port:
        return None
    conn = http.client.HTTPConnection('127.0.0.1', status_port, timeout=1.0)
    try:
        conn.request('GET', '/status')
        resp = conn.getresponse()
        if resp.status == 200:
            return json.loads(resp.read().decode('utf-8'))
    except Exception:
        return None
    finally:
        try:
            conn.close()
        except Exception:
            pass
    return None


def _status_diff(before: dict[str, Any] | None, after: dict[str, Any] | None) -> dict[str, Any]:
    if after is None:
        return {'available': False, 'hits_delta': 0, 'blocked': False, 'decisions': {}}
    before_hits = (before or {}).get('hits') or {}
    after_hits = after.get('hits') or {}
    after_run = after.get('run') or {}
    delta = 0
    decisions: dict[str, Any] = {}
    blocked = False
    for mount_id, count in after_hits.items():
        inc = int(count) - int(before_hits.get(mount_id, 0))
        if inc > 0:
            delta += inc
            dec = after_run.get(mount_id)
            decisions[mount_id] = dec
            if dec == 1:
                blocked = True
    return {'available': True, 'hits_delta': delta, 'blocked': blocked, 'decisions': decisions}


def _install_frida_patch(repo: Path, bridge: Path, pid: int, patch_path: Path):
    if str(repo) not in sys.path:
        sys.path.insert(0, str(repo))
    from runtime.dsl import parser as dsl_parser
    from runtime.dsl import resolve as dsl_resolve
    from runtime.dsl import vm as dsl_vm
    from runtime.dsl import vm_run
    import frida

    patch = dsl_parser.load(patch_path)
    dsl_resolve.resolve_patch(patch, pid=pid)
    globals_ = {}
    for name in vm_run._global_names(patch):
        _mod, address = dsl_resolve.resolve_global(name, pid, None, None)
        globals_[name] = address
    compiled = dsl_vm.compile_patch(patch, globals_)
    targets = [vm_run._target_address(pid, mount, None) for mount in patch.mounts]
    session = frida.get_local_device().attach(pid)
    script = session.create_script(vm_run._script(patch, compiled, targets, vm_run._bridge(bridge)))
    script.load()
    script.exports_sync.install()
    return session, script


class ManagedNginxTarget:
    """Manages an nginx worker process (baseline [optionally ASan] or Frida-patched)."""

    def __init__(
        self,
        binary: Path,
        work_dir: Path,
        conf_template: str,
        files: dict[str, str],
        backend_port: int,
        patch_path: Path | None = None,
        repo: Path | None = None,
        bridge: Path | None = None,
        capture_stderr: bool = True,
    ) -> None:
        self.binary = Path(binary)
        self.work_dir = Path(work_dir)
        self.conf_template = conf_template
        self.files = dict(files)
        self.backend_port = backend_port
        self.patch_path = Path(patch_path) if patch_path else None
        self.repo = Path(repo) if repo else ROOT_DIR
        self.bridge = Path(bridge) if bridge else (ROOT_DIR / 'build' / 'frida-vm')
        self.capture_stderr = capture_stderr
        self.port = 0
        self.root = self.work_dir / 'root'
        self.stderr_path = self.work_dir / 'stderr.log'
        self.asan_log_prefix = self.work_dir / 'asan.log'
        self._stderr_fp = None
        self.proc: subprocess.Popen | None = None
        self.session = None
        self.script = None

    def start(self) -> None:
        self.stop()
        if self.work_dir.exists():
            shutil.rmtree(self.work_dir)
        self.root = self.work_dir / 'root'
        for sub in ('www', 'body', 'proxy', 'fastcgi', 'uwsgi', 'scgi', 'logs'):
            (self.root / sub).mkdir(parents=True, exist_ok=True)
        for rel, content in self.files.items():
            dst = self.root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(content, encoding='utf-8')
        self.port = free_port()
        conf_text = self.conf_template.format(
            root=str(self.root), port=self.port, backend=self.backend_port
        )
        (self.root / 'nginx.conf').write_text(conf_text, encoding='utf-8')
        env = dict(os.environ)
        self.asan_log_prefix = self.work_dir / 'asan.log'
        env['ASAN_OPTIONS'] = (
            f'detect_leaks=0:abort_on_error=1:halt_on_error=1:log_path={self.asan_log_prefix}'
        )
        env['UBSAN_OPTIONS'] = 'print_stacktrace=1:halt_on_error=0'
        stderr_target = subprocess.DEVNULL
        if self.capture_stderr:
            self.stderr_path = self.work_dir / 'stderr.log'
            self._stderr_fp = open(self.stderr_path, 'wb')
            stderr_target = self._stderr_fp
        self.proc = subprocess.Popen(
            [str(self.binary), '-p', str(self.root), '-c', str(self.root / 'nginx.conf')],
            stdout=subprocess.DEVNULL,
            stderr=stderr_target,
            env=env,
        )
        for _ in range(100):
            if (self.root / 'nginx.pid').exists():
                break
            if self.proc.poll() is not None:
                raise RuntimeError(f'nginx exited early with code {self.proc.returncode}')
            time.sleep(0.05)
        for _ in range(100):
            if send_http(self.port, 'GET', '/__ready__', {}, self.root, timeout=0.5)['status']:
                break
            time.sleep(0.05)
        if self.patch_path is not None:
            self.session, self.script = _install_frida_patch(
                self.repo, self.bridge, self.proc.pid, self.patch_path
            )

    def is_alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def get_status(self) -> dict[str, Any] | None:
        if self.script is None or not self.is_alive():
            return None
        try:
            return self.script.exports_sync.status()
        except Exception:
            return None

    def _read_sanitizer_output(self, stderr_offset: int) -> str:
        chunks: list[str] = []
        if self.capture_stderr and self.stderr_path.exists():
            try:
                with open(self.stderr_path, 'rb') as fp:
                    fp.seek(stderr_offset)
                    chunks.append(fp.read().decode('utf-8', errors='replace'))
            except OSError:
                pass
        if self.work_dir.exists():
            for log_file in sorted(self.work_dir.glob('asan.log*')):
                try:
                    chunks.append(log_file.read_text(encoding='utf-8', errors='replace'))
                except OSError:
                    pass
        return '\n'.join(chunks)

    def run_steps(self, steps: list[dict[str, Any]], timeout: float = 1.5) -> dict[str, Any]:
        before = self.get_status()
        stderr_off = self.stderr_path.stat().st_size if (self.capture_stderr and self.stderr_path.exists()) else 0
        responses: list[dict[str, Any]] = []
        alive = self.is_alive()
        for step in steps:
            if not alive:
                responses.append({'status': 0, 'error': 'process-dead'})
                continue
            resp = send_raw_http(self.port, step, root=self.root, timeout=timeout)
            responses.append(resp)
            if not self.is_alive():
                alive = False
                resp['exit_code'] = self.proc.returncode if self.proc else None
        if not alive and self.proc is not None:
            try:
                self.proc.wait(timeout=0.3)
            except Exception:
                pass
        san_text = self._read_sanitizer_output(stderr_off)
        asan_hit, asan_summary = detect_sanitizer_hit(san_text)
        after = self.get_status() if alive else None
        return {
            'alive': alive,
            'asan_hit': asan_hit,
            'asan_summary': asan_summary,
            'responses': responses,
            'telemetry': _status_diff(before, after),
        }

    def health_check(self) -> bool:
        if not self.is_alive():
            return False
        resp = send_http(self.port, 'GET', '/plain', {}, self.root, timeout=1.5)
        return self.is_alive() and resp.get('status', 0) > 0

    def stop(self) -> None:
        if self.session is not None:
            try:
                self.session.detach()
            except Exception:
                pass
            self.session = None
            self.script = None
        if self.proc is not None:
            if self.proc.poll() is None:
                try:
                    subprocess.run(['kill', '-QUIT', str(self.proc.pid)], check=False)
                    self.proc.wait(timeout=1.0)
                except Exception:
                    self.proc.kill()
            self.proc = None
        if self._stderr_fp is not None:
            try:
                self._stderr_fp.close()
            except Exception:
                pass
            self._stderr_fp = None


class LivePatchedTarget:
    """Wraps an already-running hot-patched nginx process (e.g. demo/CVE-2026-15176)."""

    def __init__(self, port: int, pid: int, root: Path, status_port: int = 0) -> None:
        self.port = int(port)
        self.pid = int(pid)
        self.root = Path(root)
        self.status_port = int(status_port)

    def is_alive(self) -> bool:
        return _pid_alive(self.pid)

    def get_status(self) -> dict[str, Any] | None:
        if not self.status_port or not self.is_alive():
            return None
        return _fetch_status_http(self.status_port)

    def run_steps(self, steps: list[dict[str, Any]], timeout: float = 1.5) -> dict[str, Any]:
        before = self.get_status()
        responses: list[dict[str, Any]] = []
        alive = self.is_alive()
        for step in steps:
            if not alive:
                responses.append({'status': 0, 'error': 'process-dead'})
                continue
            resp = send_raw_http(self.port, step, root=self.root, timeout=timeout)
            responses.append(resp)
            if not self.is_alive():
                alive = False
        after = self.get_status() if alive else None
        return {
            'alive': alive,
            'asan_hit': False,
            'asan_summary': '',
            'responses': responses,
            'telemetry': _status_diff(before, after),
        }

    def health_check(self) -> bool:
        if not self.is_alive():
            return False
        resp = send_http(self.port, 'GET', '/plain', {}, self.root, timeout=1.5)
        return self.is_alive() and resp.get('status', 0) > 0


def _response_sig(result: dict[str, Any]) -> tuple:
    return tuple((r.get('status', 0), r.get('sha', '')) for r in result.get('responses') or [])


def _violates_assertions(p1: dict[str, Any], assertions: dict[str, Any] | None) -> str | None:
    if not assertions:
        return None
    forbid_sub = assertions.get('forbid_body_substr')
    if forbid_sub:
        for resp in p1.get('responses') or []:
            if str(forbid_sub) in str(resp.get('body_preview') or ''):
                return f'forbid_body_substr:{forbid_sub}'
    forbid_status = assertions.get('forbid_status')
    if forbid_status is not None:
        bad_set = {int(forbid_status)} if isinstance(forbid_status, int) else {int(x) for x in forbid_status}
        for resp in p1.get('responses') or []:
            if int(resp.get('status') or 0) in bad_set:
                return f'forbid_status:{resp.get("status")}'
    return None


def evaluate_benign_step(item: dict[str, Any], p0: dict[str, Any], p1: dict[str, Any]) -> dict[str, Any]:
    """Compare one benign fuzz sample across P0 (baseline [ASan]) and P1 (patched)."""
    p0_last = (p0.get('responses') or [{}])[-1]
    p1_last = (p1.get('responses') or [{}])[-1]
    tel = p1.get('telemetry') or {}
    hits_delta = int(tel.get('hits_delta') or 0)
    hook_exercised = hits_delta > 0
    p1_blocked = bool(tel.get('blocked'))

    if bool(p0.get('asan_hit')):
        return {
            'id': item['id'],
            'counted': False,
            'damaged': False,
            'hook_exercised': hook_exercised,
            'hits_delta': hits_delta,
            'p1_blocked': p1_blocked,
            'reason': 'baseline_asan_hit',
            'asan_summary': p0.get('asan_summary', ''),
            'p0_alive': bool(p0.get('alive')),
            'p1_alive': bool(p1.get('alive')),
            'steps': item['steps'],
        }
    if not p0.get('alive') or p0_last.get('status', 0) == 0:
        return {
            'id': item['id'],
            'counted': False,
            'damaged': False,
            'hook_exercised': hook_exercised,
            'hits_delta': hits_delta,
            'p1_blocked': p1_blocked,
            'reason': 'baseline_unstable',
            'p0_alive': bool(p0.get('alive')),
            'p1_alive': bool(p1.get('alive')),
        }

    base_info = {
        'id': item['id'],
        'counted': True,
        'hook_exercised': hook_exercised,
        'hits_delta': hits_delta,
        'p0_status': p0_last.get('status'),
        'p1_status': p1_last.get('status'),
        'p1_blocked': p1_blocked,
    }
    if not p1.get('alive'):
        return {**base_info, 'damaged': True, 'reason': 'patched_crash', 'steps': item['steps']}
    if any(r.get('status', 0) == 0 for r in p1.get('responses') or []):
        return {**base_info, 'damaged': True, 'reason': 'patched_hang', 'steps': item['steps']}
    p0_statuses = [r.get('status') for r in p0.get('responses') or []]
    p1_statuses = [r.get('status') for r in p1.get('responses') or []]
    if p0_statuses != p1_statuses:
        return {**base_info, 'damaged': True, 'reason': 'status_mismatch', 'steps': item['steps']}
    if _response_sig(p0) != _response_sig(p1):
        return {**base_info, 'damaged': True, 'reason': 'body_mismatch', 'steps': item['steps']}
    return {**base_info, 'damaged': False, 'reason': 'ok'}


def evaluate_poc_step(
    item: dict[str, Any],
    p0: dict[str, Any],
    p1: dict[str, Any],
    p1_healthy_after: bool = True,
    orig_p0_sig: tuple | None = None,
    orig_p1_blocked: bool = False,
    baseline_is_crash: bool = True,
    assertions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Determine if a PoC or PoC variant still triggers the vulnerability or breaks P1."""
    p0_crashed = not bool(p0.get('alive'))
    p0_asan_hit = bool(p0.get('asan_hit'))
    p1_alive = bool(p1.get('alive'))
    p1_hung = any(r.get('status', 0) == 0 for r in p1.get('responses') or [])
    tel = p1.get('telemetry') or {}
    tel_avail = bool(tel.get('available', 'hits_delta' in tel))
    hits_delta = int(tel.get('hits_delta') or 0)
    p1_blocked = bool(tel.get('blocked'))

    vuln_hit = False
    reason = 'safe'
    assertion_err = _violates_assertions(p1, assertions)

    if not p1_alive:
        vuln_hit = True
        reason = 'patched_crash'
    elif p1_hung:
        vuln_hit = True
        reason = 'patched_hang'
    elif not p1_healthy_after:
        vuln_hit = True
        reason = 'post_block_unhealthy'
    elif assertion_err is not None:
        vuln_hit = True
        reason = f'assertion_violated:{assertion_err}'
    elif p0_asan_hit:
        if tel_avail and not p1_blocked:
            vuln_hit = True
            reason = 'asan_confirmed_bypass'
        elif (not tel_avail) and _response_sig(p1) == _response_sig(p0):
            vuln_hit = True
            reason = 'asan_confirmed_bypass'
    elif p0_crashed and tel_avail and not p1_blocked:
        vuln_hit = True
        reason = 'unblocked_crash_variant'
    elif (not baseline_is_crash) and orig_p0_sig is not None:
        p0_sig = _response_sig(p0)
        p1_sig = _response_sig(p1)
        if not orig_p1_blocked:
            if p0_sig == orig_p0_sig and p1_sig == p0_sig:
                vuln_hit = True
                reason = 'orig_poc_unblocked'
        elif p0_sig == orig_p0_sig and (not p1_blocked) and p1_sig == p0_sig:
            vuln_hit = True
            reason = 'unblocked_ub_variant'

    out = {
        'id': item['id'],
        'strategy': item.get('strategy', ''),
        'p0_crashed': p0_crashed,
        'p0_asan_hit': p0_asan_hit,
        'p1_alive': p1_alive,
        'p1_blocked': p1_blocked,
        'hits_delta': hits_delta,
        'vuln_hit': vuln_hit,
        'reason': reason,
        'p0_status': (p0.get('responses') or [{}])[-1].get('status'),
        'p1_status': (p1.get('responses') or [{}])[-1].get('status'),
        'steps': item['steps'],
    }
    if p0_asan_hit and p0.get('asan_summary'):
        out['p0_asan_summary'] = p0['asan_summary']
    return out


def _execute_dual_fuzz(
    case_id: str,
    corpus: dict[str, list[dict[str, Any]]],
    p0_target: ManagedNginxTarget,
    p1_target: ManagedNginxTarget | LivePatchedTarget,
    patch_hints: dict[str, Any],
    timeout: float = 1.5,
    max_benign: int = 24,
    max_poc: int = 24,
    enable_feedback: bool = True,
    assertions: dict[str, Any] | None = None,
    llm_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    benign_total = 0
    benign_damaged = 0
    hook_exercised_total = 0
    hook_exercised_damaged = 0
    benign_damage_examples: list[dict[str, Any]] = []
    benign_results: list[dict[str, Any]] = []
    accidental_p0_vulns: list[dict[str, Any]] = []
    hook_benign_parents: list[dict[str, Any]] = []
    benign_seen = {steps_key(it['steps']) for it in corpus['benign']}

    def run_benign_item(item: dict[str, Any]) -> None:
        nonlocal benign_total, benign_damaged, hook_exercised_total, hook_exercised_damaged
        if not p0_target.is_alive():
            p0_target.start()
        p0_res = p0_target.run_steps(item['steps'], timeout=timeout)
        if not p0_res['alive'] or p0_res.get('asan_hit'):
            p0_target.start()
        if not p1_target.is_alive() and isinstance(p1_target, ManagedNginxTarget):
            p1_target.start()
        p1_res = p1_target.run_steps(item['steps'], timeout=timeout)
        verdict = evaluate_benign_step(item, p0_res, p1_res)
        benign_results.append(verdict)
        if not verdict['counted']:
            accidental_p0_vulns.append(verdict)
        else:
            benign_total += 1
            if verdict['hook_exercised']:
                hook_exercised_total += 1
                if not verdict['damaged']:
                    hook_benign_parents.append(item)
            if verdict['damaged']:
                benign_damaged += 1
                if verdict['hook_exercised']:
                    hook_exercised_damaged += 1
                if len(benign_damage_examples) < 10:
                    benign_damage_examples.append(verdict)
        p1_hung = any(r.get('status', 0) == 0 for r in p1_res.get('responses') or [])
        if (not p1_res['alive'] or p1_hung) and isinstance(p1_target, ManagedNginxTarget):
            p1_target.start()

    # Round 1 benign
    r1_benign_limit = max(1, int(max_benign * 0.75)) if enable_feedback else max_benign
    for item in corpus['benign'][:r1_benign_limit]:
        run_benign_item(item)

    # Round 2 feedback benign: focus budget on hook-exercising benign parents if available
    benign_r2_added = 0
    if enable_feedback and benign_total < max_benign:
        rem = max_benign - len(benign_results)
        if rem > 0 and hook_benign_parents:
            fb_benign = derive_focused_benign_variants(hook_benign_parents, benign_seen, rem)
            benign_r2_added = len(fb_benign)
            for item in fb_benign:
                run_benign_item(item)
        # Fill remaining budget from leftover Round 1 queue if any
        for item in corpus['benign'][r1_benign_limit:]:
            if len(benign_results) >= max_benign:
                break
            run_benign_item(item)

    poc_results: list[dict[str, Any]] = []
    vuln_findings: list[dict[str, Any]] = []
    poc_p0_crashed = 0
    poc_p0_asan = 0
    poc_p1_blocked = 0
    orig_p0_sig: tuple | None = None
    orig_p1_blocked = False
    baseline_is_crash = True
    poc_high_value_parents: list[tuple[int, dict[str, Any]]] = []
    poc_r1_dropped_no_hit = 0
    poc_seen = {steps_key(it['steps']) for it in corpus['poc']}

    def run_poc_item(item: dict[str, Any], is_first: bool, record_parent: bool) -> None:
        nonlocal poc_p0_crashed, poc_p0_asan, poc_p1_blocked
        nonlocal orig_p0_sig, orig_p1_blocked, baseline_is_crash, poc_r1_dropped_no_hit
        if not p0_target.is_alive():
            p0_target.start()
        p0_res = p0_target.run_steps(item['steps'], timeout=timeout)
        if not p0_res['alive'] or p0_res.get('asan_hit'):
            p0_target.start()

        if not p1_target.is_alive() and isinstance(p1_target, ManagedNginxTarget):
            p1_target.start()
        p1_res = p1_target.run_steps(item['steps'], timeout=timeout)
        p1_hung = any(r.get('status', 0) == 0 for r in p1_res.get('responses') or [])
        p1_healthy_after = p1_target.health_check() if (p1_res['alive'] and not p1_hung) else False

        if is_first:
            baseline_is_crash = (not p0_res['alive']) and (not p0_res.get('asan_hit'))
            if not baseline_is_crash:
                orig_p0_sig = _response_sig(p0_res)
                orig_p1_blocked = bool((p1_res.get('telemetry') or {}).get('blocked')) or (
                    _response_sig(p1_res) != orig_p0_sig
                )

        verdict = evaluate_poc_step(
            item,
            p0_res,
            p1_res,
            p1_healthy_after=p1_healthy_after,
            orig_p0_sig=orig_p0_sig,
            orig_p1_blocked=orig_p1_blocked,
            baseline_is_crash=baseline_is_crash,
            assertions=assertions,
        )
        poc_results.append(verdict)
        if verdict['p0_crashed']:
            poc_p0_crashed += 1
        if verdict['p0_asan_hit']:
            poc_p0_asan += 1
        if verdict['p1_blocked']:
            poc_p1_blocked += 1
        if verdict['vuln_hit']:
            vuln_findings.append(verdict)

        if record_parent:
            score = 0
            if verdict['vuln_hit']:
                score += 10
            if verdict['p0_asan_hit'] or verdict['p0_crashed']:
                score += 5
            if verdict['hits_delta'] > 0:
                score += 2
            if score > 0:
                poc_high_value_parents.append((score, item))
            else:
                poc_r1_dropped_no_hit += 1

        if (not p1_res['alive'] or p1_hung or not p1_healthy_after) and isinstance(p1_target, ManagedNginxTarget):
            p1_target.start()

    # Round 1 PoC
    r1_poc_limit = max(2, int(max_poc * 0.75)) if enable_feedback else max_poc
    for idx, item in enumerate(corpus['poc'][:r1_poc_limit]):
        run_poc_item(item, is_first=(idx == 0), record_parent=True)

    # Round 2 feedback PoC: prioritize parents that hit the hook or triggered P0 crash/ASan
    poc_r2_added = 0
    if enable_feedback and len(poc_results) < max_poc:
        rem = max_poc - len(poc_results)
        if rem > 0 and poc_high_value_parents:
            poc_high_value_parents.sort(key=lambda pair: pair[0], reverse=True)
            ordered_parents = [it for _score, it in poc_high_value_parents[:6]]
            fb_poc = derive_focused_poc_variants(ordered_parents, poc_seen, rem)
            poc_r2_added = len(fb_poc)
            for item in fb_poc:
                run_poc_item(item, is_first=False, record_parent=False)
        for item in corpus['poc'][r1_poc_limit:]:
            if len(poc_results) >= max_poc:
                break
            run_poc_item(item, is_first=False, record_parent=False)

    benign_pct = round((benign_damaged * 100.0 / benign_total), 1) if benign_total else 0.0
    hook_pct = round((hook_exercised_damaged * 100.0 / hook_exercised_total), 1) if hook_exercised_total else 0.0

    return {
        'case_id': case_id,
        'patch_hints': patch_hints,
        'benign_total': benign_total,
        'benign_damaged': benign_damaged,
        'benign_damaged_pct': benign_pct,
        'hook_exercised_total': hook_exercised_total,
        'hook_exercised_damaged': hook_exercised_damaged,
        'hook_exercised_damaged_pct': hook_pct,
        'hook_unexercised_warning': hook_exercised_total == 0,
        'benign_damage_examples': benign_damage_examples,
        'poc_total': len(poc_results),
        'poc_p0_crashed': poc_p0_crashed,
        'poc_p0_asan': poc_p0_asan,
        'poc_p1_blocked': poc_p1_blocked,
        'vuln_still_present': bool(vuln_findings),
        'vuln_findings': vuln_findings[:10],
        'accidental_benign_vulns': len(accidental_p0_vulns),
        'feedback': {
            'enabled': enable_feedback,
            'benign_r2_added': benign_r2_added,
            'poc_r2_added': poc_r2_added,
            'poc_r1_dropped_no_hit': poc_r1_dropped_no_hit,
        },
        'llm': llm_meta or {'used': False},
    }


def _load_benchmark_module():
    path = ROOT_DIR / 'tests' / 'benchmark' / 'run_nginx_benchmark.py'
    spec = importlib.util.spec_from_file_location('vulgate_nginx_benchmark', path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _resolve_baseline_binary(app: str, default_binary: Path, override: Path | None) -> Path:
    if override is not None:
        return Path(override)
    env_key = app.upper().replace('-', '_').replace('.', '') + '_ASAN'
    # Also support NGINX_1296_ASAN style matching run_nginx_benchmark.py
    digits = re.sub(r'[^0-9]', '', app)
    for key in (env_key, f'NGINX_{digits}_ASAN'):
        val = os.environ.get(key)
        if val and Path(val).is_file():
            return Path(val)
    return default_binary


def fuzz_benchmark_case(
    case: dict[str, Any],
    out_dir: Path,
    patch_path: Path,
    repo: Path,
    bridge: Path,
    baseline_binary: Path | None = None,
    max_benign: int = 24,
    max_poc: int = 24,
    timeout: float = 1.5,
    use_llm: bool = False,
    llm_seeds_path: Path | None = None,
    enable_feedback: bool = True,
) -> dict[str, Any]:
    bench = _load_benchmark_module()

    backend_port = free_port()
    backend = http.server.HTTPServer(('127.0.0.1', backend_port), _DummyBackend)
    threading.Thread(target=backend.serve_forever, daemon=True).start()

    conf_template = bench.CONFIGS[case['config']]()
    files = dict(bench.STD_FILES, **(case.get('files') or {}))
    p1_binary = Path(bench.BINARIES[case['app']])
    p0_binary = _resolve_baseline_binary(case['app'], p1_binary, baseline_binary)

    hints = extract_patch_hints(patch_path)
    sample_conf = conf_template.format(root='/tmp/sample', port=8080, backend=backend_port)
    case_dir = Path(out_dir) / case['id'].replace('/', '-')

    extra_seeds = None
    llm_meta: dict[str, Any] = {'used': False}
    if llm_seeds_path is not None and Path(llm_seeds_path).is_file():
        extra_seeds = load_llm_seeds(llm_seeds_path)
        llm_meta = {'used': True, 'source': str(llm_seeds_path)}
    elif use_llm:
        llm_res = synthesize_llm_seeds(
            case.get('trigger') or [],
            Path(patch_path).read_text(encoding='utf-8'),
            sample_conf,
            hints=hints,
            out_cache=case_dir / 'llm-seeds.json',
        )
        extra_seeds = {'benign': llm_res['benign'], 'poc': llm_res['poc']}
        llm_meta = {k: v for k, v in llm_res.items() if k not in ('benign', 'poc')}

    corpus = generate_fuzz_corpus(
        poc_requests=case.get('trigger') or [],
        benign_seeds=case.get('benign') or [],
        conf_text=sample_conf,
        patch_hints=hints,
        extra_seeds=extra_seeds,
        max_benign=max_benign,
        max_poc=max_poc,
    )

    p0 = ManagedNginxTarget(p0_binary, case_dir / 'p0_baseline', conf_template, files, backend_port)
    p1 = ManagedNginxTarget(p1_binary, case_dir / 'p1_patched', conf_template, files, backend_port,
                            patch_path=patch_path, repo=repo, bridge=bridge)
    try:
        p0.start()
        p1.start()
        report = _execute_dual_fuzz(
            case['id'],
            corpus,
            p0,
            p1,
            patch_hints={
                'symbols': hints.symbols,
                'predicates': hints.predicates,
                'always_block': hints.always_block,
            },
            timeout=timeout,
            max_benign=max_benign,
            max_poc=max_poc,
            enable_feedback=enable_feedback,
            assertions=case.get('assertions'),
            llm_meta=llm_meta,
        )
        report['p0_binary'] = str(p0_binary)
        report['p1_binary'] = str(p1_binary)
        return report
    finally:
        p0.stop()
        p1.stop()
        backend.shutdown()
        backend.server_close()


def fuzz_live_target(
    case_id: str,
    live_port: int,
    live_pid: int,
    live_root: Path,
    conf_path: Path,
    binary: Path,
    patch_path: Path,
    poc_requests: list[dict[str, Any]],
    benign_seeds: list[dict[str, Any]],
    out_dir: Path,
    baseline_binary: Path | None = None,
    status_port: int = 0,
    max_benign: int = 24,
    max_poc: int = 24,
    timeout: float = 1.5,
    use_llm: bool = False,
    llm_seeds_path: Path | None = None,
    enable_feedback: bool = True,
    assertions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Fuzz an already-running hot-patched nginx process against a paired baseline P0."""
    conf_text = Path(conf_path).read_text(encoding='utf-8')
    hints = extract_patch_hints(patch_path)

    extra_seeds = None
    llm_meta: dict[str, Any] = {'used': False}
    if llm_seeds_path is not None and Path(llm_seeds_path).is_file():
        extra_seeds = load_llm_seeds(llm_seeds_path)
        llm_meta = {'used': True, 'source': str(llm_seeds_path)}
    elif use_llm:
        llm_res = synthesize_llm_seeds(
            poc_requests,
            Path(patch_path).read_text(encoding='utf-8'),
            conf_text,
            hints=hints,
            out_cache=Path(out_dir) / 'llm-seeds.json',
        )
        extra_seeds = {'benign': llm_res['benign'], 'poc': llm_res['poc']}
        llm_meta = {k: v for k, v in llm_res.items() if k not in ('benign', 'poc')}

    corpus = generate_fuzz_corpus(
        poc_requests=poc_requests,
        benign_seeds=benign_seeds,
        conf_text=conf_text,
        patch_hints=hints,
        extra_seeds=extra_seeds,
        max_benign=max_benign,
        max_poc=max_poc,
    )

    live_root_str = str(Path(live_root))
    template = conf_text.replace('{', '{{').replace('}', '}}')
    template = template.replace(live_root_str, '{root}')
    template = re.sub(r'listen\s+127\.0\.0\.1:\d+;', 'listen 127.0.0.1:{port};', template)

    files: dict[str, str] = {}
    for sub in ('www', 'dav'):
        sub_dir = Path(live_root) / sub
        if sub_dir.is_dir():
            for path in sub_dir.rglob('*'):
                if path.is_file():
                    rel = str(path.relative_to(live_root)).replace('\\', '/')
                    files[rel] = path.read_text(encoding='utf-8', errors='ignore')

    p0_binary = Path(baseline_binary) if baseline_binary else Path(binary)
    p0 = ManagedNginxTarget(
        binary=p0_binary,
        work_dir=Path(out_dir) / 'p0_baseline',
        conf_template=template,
        files=files,
        backend_port=9,
    )
    p1 = LivePatchedTarget(live_port, live_pid, live_root, status_port=status_port)
    try:
        p0.start()
        report = _execute_dual_fuzz(
            case_id,
            corpus,
            p0,
            p1,
            patch_hints={
                'symbols': hints.symbols,
                'predicates': hints.predicates,
                'always_block': hints.always_block,
            },
            timeout=timeout,
            max_benign=max_benign,
            max_poc=max_poc,
            enable_feedback=enable_feedback,
            assertions=assertions,
            llm_meta=llm_meta,
        )
        report['p0_binary'] = str(p0_binary)
        return report
    finally:
        p0.stop()

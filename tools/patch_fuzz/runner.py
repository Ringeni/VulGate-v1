"""Dual-process (baseline P0 vs hot-patched P1) functional fuzz runner and oracle."""
from __future__ import annotations

import hashlib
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

from .mutator import extract_patch_hints, generate_fuzz_corpus

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


def free_port() -> int:
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class _DummyBackend(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b'healthy\n'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


def normalize_body(body: bytes, root: Path | str | None = None) -> bytes:
    out = re.sub(rb'nginx/[0-9.]+', b'nginx/VER', body)
    if root is not None:
        root_bytes = str(root).encode('utf-8', errors='ignore')
        if root_bytes:
            out = out.replace(root_bytes, b'@ROOT@')
    return out


def send_http(port: int, method: str, path: str, headers: dict[str, str] | None = None,
              root: Path | str | None = None, timeout: float = 2.5) -> dict[str, Any]:
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    started = time.time()
    try:
        conn.request(method, path, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read(4096)
        norm = normalize_body(body, root)
        return {
            'status': int(resp.status),
            'len': len(norm),
            'sha': hashlib.sha256(norm).hexdigest()[:16],
            'seconds': round(time.time() - started, 3),
        }
    except Exception as exc:
        return {
            'status': 0,
            'error': type(exc).__name__,
            'seconds': round(time.time() - started, 3),
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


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
    if not after:
        return {'hits_delta': 0, 'blocked': False, 'decisions': {}}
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
    return {'hits_delta': delta, 'blocked': blocked, 'decisions': decisions}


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
    """Manages an nginx worker process (baseline or Frida-patched) with restart support."""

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
    ) -> None:
        self.binary = Path(binary)
        self.work_dir = Path(work_dir)
        self.conf_template = conf_template
        self.files = dict(files)
        self.backend_port = backend_port
        self.patch_path = Path(patch_path) if patch_path else None
        self.repo = Path(repo) if repo else ROOT_DIR
        self.bridge = Path(bridge) if bridge else (ROOT_DIR / 'build' / 'frida-vm')
        self.port = 0
        self.root = self.work_dir / 'root'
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
        self.proc = subprocess.Popen(
            [str(self.binary), '-p', str(self.root), '-c', str(self.root / 'nginx.conf')],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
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

    def run_steps(self, steps: list[dict[str, Any]], timeout: float = 2.5) -> dict[str, Any]:
        before = self.get_status()
        responses: list[dict[str, Any]] = []
        alive = self.is_alive()
        for step in steps:
            if not alive:
                responses.append({'status': 0, 'error': 'process-dead'})
                continue
            resp = send_http(self.port, step['method'], step['path'],
                             step.get('headers'), self.root, timeout=timeout)
            responses.append(resp)
            if not self.is_alive():
                alive = False
                resp['exit_code'] = self.proc.returncode if self.proc else None
        after = self.get_status() if alive else None
        return {
            'alive': alive,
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
                    self.proc.wait(timeout=2)
                except Exception:
                    self.proc.kill()
            self.proc = None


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

    def run_steps(self, steps: list[dict[str, Any]], timeout: float = 2.5) -> dict[str, Any]:
        before = self.get_status()
        responses: list[dict[str, Any]] = []
        alive = self.is_alive()
        for step in steps:
            if not alive:
                responses.append({'status': 0, 'error': 'process-dead'})
                continue
            resp = send_http(self.port, step['method'], step['path'],
                             step.get('headers'), self.root, timeout=timeout)
            responses.append(resp)
            if not self.is_alive():
                alive = False
        after = self.get_status() if alive else None
        return {
            'alive': alive,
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


def evaluate_benign_step(item: dict[str, Any], p0: dict[str, Any], p1: dict[str, Any]) -> dict[str, Any]:
    """Compare one benign fuzz sample across P0 (baseline) and P1 (patched)."""
    p0_last = (p0.get('responses') or [{}])[-1]
    p1_last = (p1.get('responses') or [{}])[-1]
    if not p0.get('alive') or p0_last.get('status', 0) == 0:
        return {
            'id': item['id'],
            'counted': False,
            'damaged': False,
            'reason': 'baseline_unstable',
            'p0_alive': bool(p0.get('alive')),
            'p1_alive': bool(p1.get('alive')),
        }
    if not p1.get('alive'):
        return {
            'id': item['id'],
            'counted': True,
            'damaged': True,
            'reason': 'patched_crash',
            'p0_status': p0_last.get('status'),
            'p1_status': p1_last.get('status'),
            'p1_blocked': bool((p1.get('telemetry') or {}).get('blocked')),
            'steps': item['steps'],
        }
    if any(r.get('status', 0) == 0 for r in p1.get('responses') or []):
        return {
            'id': item['id'],
            'counted': True,
            'damaged': True,
            'reason': 'patched_hang',
            'p0_status': p0_last.get('status'),
            'p1_status': p1_last.get('status'),
            'p1_blocked': bool((p1.get('telemetry') or {}).get('blocked')),
            'steps': item['steps'],
        }
    p0_statuses = [r.get('status') for r in p0.get('responses') or []]
    p1_statuses = [r.get('status') for r in p1.get('responses') or []]
    if p0_statuses != p1_statuses:
        return {
            'id': item['id'],
            'counted': True,
            'damaged': True,
            'reason': 'status_mismatch',
            'p0_status': p0_statuses[-1] if p0_statuses else None,
            'p1_status': p1_statuses[-1] if p1_statuses else None,
            'p1_blocked': bool((p1.get('telemetry') or {}).get('blocked')),
            'steps': item['steps'],
        }
    if _response_sig(p0) != _response_sig(p1):
        return {
            'id': item['id'],
            'counted': True,
            'damaged': True,
            'reason': 'body_mismatch',
            'p0_status': p0_last.get('status'),
            'p1_status': p1_last.get('status'),
            'p1_blocked': bool((p1.get('telemetry') or {}).get('blocked')),
            'steps': item['steps'],
        }
    return {
        'id': item['id'],
        'counted': True,
        'damaged': False,
        'reason': 'ok',
        'p0_status': p0_last.get('status'),
        'p1_status': p1_last.get('status'),
        'p1_blocked': bool((p1.get('telemetry') or {}).get('blocked')),
    }


def evaluate_poc_step(
    item: dict[str, Any],
    p0: dict[str, Any],
    p1: dict[str, Any],
    p1_healthy_after: bool = True,
    orig_p0_sig: tuple | None = None,
    orig_p1_blocked: bool = False,
    baseline_is_crash: bool = True,
) -> dict[str, Any]:
    """Determine if a PoC or PoC variant still triggers the vulnerability or breaks P1."""
    p0_crashed = not bool(p0.get('alive'))
    p1_alive = bool(p1.get('alive'))
    p1_hung = any(r.get('status', 0) == 0 for r in p1.get('responses') or [])
    p1_blocked = bool((p1.get('telemetry') or {}).get('blocked'))

    vuln_hit = False
    reason = 'safe'
    if not p1_alive:
        vuln_hit = True
        reason = 'patched_crash'
    elif p1_hung:
        vuln_hit = True
        reason = 'patched_hang'
    elif not p1_healthy_after:
        vuln_hit = True
        reason = 'post_block_unhealthy'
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

    return {
        'id': item['id'],
        'strategy': item.get('strategy', ''),
        'p0_crashed': p0_crashed,
        'p1_alive': p1_alive,
        'p1_blocked': p1_blocked,
        'vuln_hit': vuln_hit,
        'reason': reason,
        'p0_status': (p0.get('responses') or [{}])[-1].get('status'),
        'p1_status': (p1.get('responses') or [{}])[-1].get('status'),
        'steps': item['steps'],
    }


def _execute_dual_fuzz(
    case_id: str,
    corpus: dict[str, list[dict[str, Any]]],
    p0_target: ManagedNginxTarget,
    p1_target: ManagedNginxTarget | LivePatchedTarget,
    patch_hints: dict[str, Any],
    timeout: float = 2.5,
) -> dict[str, Any]:
    benign_total = 0
    benign_damaged = 0
    benign_damage_examples: list[dict[str, Any]] = []
    benign_results: list[dict[str, Any]] = []
    accidental_p0_crashes: list[dict[str, Any]] = []

    for item in corpus['benign']:
        if not p0_target.is_alive():
            p0_target.start()
        p0_res = p0_target.run_steps(item['steps'], timeout=timeout)
        if not p0_res['alive']:
            p0_target.start()
        if not p1_target.is_alive() and isinstance(p1_target, ManagedNginxTarget):
            p1_target.start()
        p1_res = p1_target.run_steps(item['steps'], timeout=timeout)
        verdict = evaluate_benign_step(item, p0_res, p1_res)
        benign_results.append(verdict)
        if not verdict['counted']:
            accidental_p0_crashes.append(verdict)
            continue
        benign_total += 1
        if verdict['damaged']:
            benign_damaged += 1
            if len(benign_damage_examples) < 10:
                benign_damage_examples.append(verdict)
        p1_hung = any(r.get('status', 0) == 0 for r in p1_res.get('responses') or [])
        if (not p1_res['alive'] or p1_hung) and isinstance(p1_target, ManagedNginxTarget):
            p1_target.start()

    poc_results: list[dict[str, Any]] = []
    vuln_findings: list[dict[str, Any]] = []
    poc_p0_crashed = 0
    poc_p1_blocked = 0
    orig_p0_sig: tuple | None = None
    orig_p1_blocked = False
    baseline_is_crash = True

    for idx, item in enumerate(corpus['poc']):
        if not p0_target.is_alive():
            p0_target.start()
        p0_res = p0_target.run_steps(item['steps'], timeout=timeout)
        if not p0_res['alive']:
            p0_target.start()

        if not p1_target.is_alive() and isinstance(p1_target, ManagedNginxTarget):
            p1_target.start()
        p1_res = p1_target.run_steps(item['steps'], timeout=timeout)
        p1_hung = any(r.get('status', 0) == 0 for r in p1_res.get('responses') or [])
        p1_healthy_after = p1_target.health_check() if (p1_res['alive'] and not p1_hung) else False

        if idx == 0:
            baseline_is_crash = not p0_res['alive']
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
        )
        poc_results.append(verdict)
        if verdict['p0_crashed']:
            poc_p0_crashed += 1
        if verdict['p1_blocked']:
            poc_p1_blocked += 1
        if verdict['vuln_hit']:
            vuln_findings.append(verdict)
        if (not p1_res['alive'] or p1_hung or not p1_healthy_after) and isinstance(p1_target, ManagedNginxTarget):
            p1_target.start()

    pct = round((benign_damaged * 100.0 / benign_total), 1) if benign_total else 0.0
    return {
        'case_id': case_id,
        'patch_hints': patch_hints,
        'benign_total': benign_total,
        'benign_damaged': benign_damaged,
        'benign_damaged_pct': pct,
        'benign_damage_examples': benign_damage_examples,
        'poc_total': len(poc_results),
        'poc_p0_crashed': poc_p0_crashed,
        'poc_p1_blocked': poc_p1_blocked,
        'vuln_still_present': bool(vuln_findings),
        'vuln_findings': vuln_findings[:10],
        'accidental_benign_crashes': len(accidental_p0_crashes),
    }


def _load_benchmark_module():
    path = ROOT_DIR / 'tests' / 'benchmark' / 'run_nginx_benchmark.py'
    spec = importlib.util.spec_from_file_location('vulgate_nginx_benchmark', path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def fuzz_benchmark_case(
    case: dict[str, Any],
    out_dir: Path,
    patch_path: Path,
    repo: Path,
    bridge: Path,
    max_benign: int = 24,
    max_poc: int = 24,
    timeout: float = 2.5,
) -> dict[str, Any]:
    bench = _load_benchmark_module()

    backend_port = free_port()
    backend = http.server.HTTPServer(('127.0.0.1', backend_port), _DummyBackend)
    threading.Thread(target=backend.serve_forever, daemon=True).start()

    conf_template = bench.CONFIGS[case['config']]()
    files = dict(bench.STD_FILES, **(case.get('files') or {}))
    binary = Path(bench.BINARIES[case['app']])

    hints = extract_patch_hints(patch_path)
    sample_conf = conf_template.format(root='/tmp/sample', port=8080, backend=backend_port)
    corpus = generate_fuzz_corpus(
        poc_requests=case.get('trigger') or [],
        benign_seeds=case.get('benign') or [],
        conf_text=sample_conf,
        patch_hints=hints,
        max_benign=max_benign,
        max_poc=max_poc,
    )

    case_dir = Path(out_dir) / case['id'].replace('/', '-')
    p0 = ManagedNginxTarget(binary, case_dir / 'p0_baseline', conf_template, files, backend_port)
    p1 = ManagedNginxTarget(binary, case_dir / 'p1_patched', conf_template, files, backend_port,
                            patch_path=patch_path, repo=repo, bridge=bridge)
    try:
        p0.start()
        p1.start()
        return _execute_dual_fuzz(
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
        )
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
    status_port: int = 0,
    max_benign: int = 24,
    max_poc: int = 24,
    timeout: float = 2.5,
) -> dict[str, Any]:
    """Fuzz an already-running hot-patched nginx process against a paired baseline P0."""
    conf_text = Path(conf_path).read_text(encoding='utf-8')
    hints = extract_patch_hints(patch_path)
    corpus = generate_fuzz_corpus(
        poc_requests=poc_requests,
        benign_seeds=benign_seeds,
        conf_text=conf_text,
        patch_hints=hints,
        max_benign=max_benign,
        max_poc=max_poc,
    )

    # Convert the live nginx.conf into a template for spawning paired baseline P0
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

    p0 = ManagedNginxTarget(
        binary=Path(binary),
        work_dir=Path(out_dir) / 'p0_baseline',
        conf_template=template,
        files=files,
        backend_port=9,
    )
    p1 = LivePatchedTarget(live_port, live_pid, live_root, status_port=status_port)
    try:
        p0.start()
        return _execute_dual_fuzz(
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
        )
    finally:
        p0.stop()

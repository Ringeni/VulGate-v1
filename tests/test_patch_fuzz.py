"""Unit tests for dual-process PoC + patch functional fuzzing (tools.patch_fuzz)."""
from __future__ import annotations

import http.server
import json
from pathlib import Path
import sys
import threading

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.patch_fuzz.mutator import (
    extract_patch_hints,
    generate_fuzz_corpus,
    parse_nginx_locations,
)
from tools.patch_fuzz.runner import (
    LivePatchedTarget,
    _execute_dual_fuzz,
    _load_benchmark_module,
    _status_diff,
    evaluate_benign_step,
    evaluate_poc_step,
    free_port,
    normalize_body,
)

bench = _load_benchmark_module()
PATCH_DIR = REPO / 'runtime' / 'dsl' / 'patches'
MANIFEST = REPO / 'tests' / 'benchmark' / 'manifest.json'


def test_extract_patch_hints_all_four_nginx_cves():
    h15176 = extract_patch_hints(PATCH_DIR / 'CVE-2026-15176.json')
    assert h15176.symbols == ['ngx_http_map_uri_to_path']
    assert not h15176.always_block
    assert ('ngx_http_request_t', 'uri_changed') in h15176.field_names
    assert len(h15176.predicates) >= 2

    h27654 = extract_patch_hints(PATCH_DIR / 'CVE-2026-27654.json')
    assert h27654.symbols == ['ngx_http_dav_copy_move_handler']
    assert 400 in h27654.action_values
    assert any('<' in p for p in h27654.predicates)

    h42945 = extract_patch_hints(PATCH_DIR / 'CVE-2026-42945.json')
    assert h42945.symbols == ['ngx_http_rewrite_handler']
    assert h42945.always_block is True
    assert 500 in h42945.action_values

    h93479 = extract_patch_hints(PATCH_DIR / 'CVE-2026-93479.json')
    assert h93479.symbols == ['ngx_http_script_check_length']
    assert -1 in h93479.action_values


def test_parse_nginx_locations_skips_dead_backend():
    demo_conf = (REPO / 'demo' / 'CVE-2026-15176' / 'run.sh').read_text(encoding='utf-8')
    start = demo_conf.index("cat > \"$root/nginx.conf.template\" <<'CONF'")
    end = demo_conf.index('\nCONF\n', start)
    conf_text = demo_conf[start:end]
    locs = parse_nginx_locations(conf_text)
    by_path = {loc.path: loc for loc in locs}
    assert '/a-very-long-prefix/' in by_path
    assert by_path['/a-very-long-prefix/'].has_alias is True
    assert by_path['/a-very-long-prefix/'].has_rewrite is True
    assert by_path['/slice'].dead_backend is True
    assert by_path['/grpc'].dead_backend is True


def test_generate_corpus_for_all_four_manifest_cases():
    cases = json.loads(MANIFEST.read_text(encoding='utf-8'))['cases']
    assert len(cases) == 4
    for case in cases:
        conf_text = bench.CONFIGS[case['config']]().format(root='/tmp/r', port=8080, backend=9)
        hints = extract_patch_hints(PATCH_DIR / f"{case['id']}.json")
        corpus = generate_fuzz_corpus(
            poc_requests=case['trigger'],
            benign_seeds=case['benign'],
            conf_text=conf_text,
            patch_hints=hints,
            max_benign=24,
            max_poc=24,
        )
        assert 8 <= len(corpus['benign']) <= 24
        assert 10 <= len(corpus['poc']) <= 24

        if case['id'] == 'CVE-2026-15176':
            # Trigger-only prefix /a-very-long-prefix/ must not leak into benign set
            assert all('/a-very-long-prefix/' not in item['steps'][0]['path'] for item in corpus['benign'])
            assert any(item['steps'][0]['path'] == '/a-very-long-prefix/file.txt' for item in corpus['poc'])

        if case['id'] == 'CVE-2026-27654':
            dests = [
                item['steps'][0]['headers'].get('Destination', '')
                for item in corpus['poc']
            ]
            assert '/dav' in dests
            assert '/da' in dests
            assert any(item['steps'][0]['method'] == 'MOVE' for item in corpus['poc'])

        if case['id'] == 'CVE-2026-93479':
            assert len(corpus['poc'][0]['steps']) == 3


def test_normalize_body_and_status_diff():
    b1 = normalize_body(b'fn=/tmp/p0/www/file.txt nginx/1.31.6', root='/tmp/p0')
    b2 = normalize_body(b'fn=/tmp/p1/www/file.txt nginx/1.31.7', root='/tmp/p1')
    assert b1 == b2

    diff = _status_diff(
        {'hits': {'m1': 2}, 'run': {'m1': 0}},
        {'hits': {'m1': 3}, 'run': {'m1': 1}},
    )
    assert diff['hits_delta'] == 1
    assert diff['blocked'] is True


def test_oracle_benign_and_poc_verdicts():
    item = {'id': 'b0', 'steps': [{'method': 'GET', 'path': '/plain', 'headers': {}}]}
    ok_res = {'alive': True, 'responses': [{'status': 200, 'sha': 'aaa'}], 'telemetry': {'blocked': False}}
    blk_res = {'alive': True, 'responses': [{'status': 500, 'sha': 'bbb'}], 'telemetry': {'blocked': True}}
    dead_res = {'alive': False, 'responses': [{'status': 0}], 'telemetry': {'blocked': False}}
    hang_res = {'alive': True, 'responses': [{'status': 0, 'error': 'TimeoutError'}], 'telemetry': {'blocked': True}}

    assert evaluate_benign_step(item, ok_res, ok_res)['damaged'] is False
    v_dmg = evaluate_benign_step(item, ok_res, blk_res)
    assert v_dmg['counted'] is True and v_dmg['damaged'] is True and v_dmg['reason'] == 'status_mismatch'
    v_uncounted = evaluate_benign_step(item, dead_res, ok_res)
    assert v_uncounted['counted'] is False

    # Crash bug blocked -> safe
    assert evaluate_poc_step(item, dead_res, blk_res, p1_healthy_after=True, baseline_is_crash=True)['vuln_hit'] is False
    # Crash bug bypass -> vuln_hit
    v_bypass = evaluate_poc_step(item, dead_res, dead_res, p1_healthy_after=False, baseline_is_crash=True)
    assert v_bypass['vuln_hit'] is True and v_bypass['reason'] == 'patched_crash'
    # Hang bug (like 93479) -> vuln_hit
    v_hang = evaluate_poc_step(item, dead_res, hang_res, p1_healthy_after=False, baseline_is_crash=True)
    assert v_hang['vuln_hit'] is True and v_hang['reason'] == 'patched_hang'
    # Non-crash UB bug (like 27654): unblocked variant matching anomalous baseline -> vuln_hit
    ub_p0 = {'alive': True, 'responses': [{'status': 404, 'sha': 'bad'}], 'telemetry': {'blocked': False}}
    ub_p1_pass = {'alive': True, 'responses': [{'status': 404, 'sha': 'bad'}], 'telemetry': {'blocked': False}}
    ub_p1_block = {'alive': True, 'responses': [{'status': 400, 'sha': 'blk'}], 'telemetry': {'blocked': True}}
    assert evaluate_poc_step(
        item, ub_p0, ub_p1_block, p1_healthy_after=True,
        orig_p0_sig=((404, 'bad'),), orig_p1_blocked=True, baseline_is_crash=False,
    )['vuln_hit'] is False
    v_ub = evaluate_poc_step(
        item, ub_p0, ub_p1_pass, p1_healthy_after=True,
        orig_p0_sig=((404, 'bad'),), orig_p1_blocked=True, baseline_is_crash=False,
    )
    assert v_ub['vuln_hit'] is True and v_ub['reason'] == 'unblocked_ub_variant'


class _FakeTarget:
    def __init__(self, handler):
        self._handler = handler
        self._alive = True

    def start(self):
        self._alive = True

    def is_alive(self):
        return self._alive

    def run_steps(self, steps, timeout=1.5):
        res = self._handler(steps)
        self._alive = res['alive']
        return res

    def health_check(self):
        return self._alive


def test_execute_dual_fuzz_overblocking_and_healthy_scenarios():
    corpus = {
        'benign': [
            {'id': f'b{i}', 'kind': 'benign', 'strategy': 'seed',
             'steps': [{'method': 'GET', 'path': f'/p{i}', 'headers': {}}]}
            for i in range(4)
        ],
        'poc': [
            {'id': 'poc0', 'kind': 'poc', 'strategy': 'orig-0',
             'steps': [{'method': 'GET', 'path': '/vuln', 'headers': {}}]},
            {'id': 'poc1', 'kind': 'poc', 'strategy': 'len-0',
             'steps': [{'method': 'GET', 'path': '/vuln2', 'headers': {}}]},
        ],
    }

    def p0_fn(steps):
        if steps[0]['path'].startswith('/vuln'):
            return {'alive': False, 'responses': [{'status': 0}], 'telemetry': {'blocked': False}}
        return {'alive': True, 'responses': [{'status': 200, 'sha': 'ok'}], 'telemetry': {'blocked': False}}

    # Scenario 1: good patch (0% benign damage, vuln fixed)
    def p1_good(steps):
        if steps[0]['path'].startswith('/vuln'):
            return {'alive': True, 'responses': [{'status': 200, 'sha': 'blocked'}], 'telemetry': {'blocked': True}}
        return {'alive': True, 'responses': [{'status': 200, 'sha': 'ok'}], 'telemetry': {'blocked': False}}

    r_good = _execute_dual_fuzz('CVE-GOOD', corpus, _FakeTarget(p0_fn), _FakeTarget(p1_good), {})
    assert r_good['benign_damaged'] == 0
    assert r_good['benign_total'] == 4
    assert r_good['benign_damaged_pct'] == 0.0
    assert r_good['vuln_still_present'] is False
    assert r_good['poc_p0_crashed'] == 2
    assert r_good['poc_p1_blocked'] == 2

    # Scenario 2: over-blocking patch like CVE-2026-42945 (100% benign damaged, vuln not crashing)
    def p1_overblock(steps):
        return {'alive': True, 'responses': [{'status': 500, 'sha': 'err'}], 'telemetry': {'blocked': True}}

    r_over = _execute_dual_fuzz('CVE-OVER', corpus, _FakeTarget(p0_fn), _FakeTarget(p1_overblock), {})
    assert r_over['benign_damaged'] == 4
    assert r_over['benign_damaged_pct'] == 100.0
    assert r_over['vuln_still_present'] is False


def test_live_patched_target_over_real_loopback_http(tmp_path):
    state = {'hits': 0, 'last_run': 0}

    class AppHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            state['hits'] += 1
            if self.path.startswith('/a-very-long-prefix/'):
                state['last_run'] = 1
                body = b'fn=\n'
            else:
                state['last_run'] = 0
                body = b'healthy'
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    class StatusHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            payload = json.dumps({
                'hits': {'CVE-2026-15176/ngx_http_map_uri_to_path': state['hits']},
                'run': {'CVE-2026-15176/ngx_http_map_uri_to_path': state['last_run']},
            }).encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    app_port = free_port()
    status_port = free_port()
    app_srv = http.server.HTTPServer(('127.0.0.1', app_port), AppHandler)
    status_srv = http.server.HTTPServer(('127.0.0.1', status_port), StatusHandler)
    threading.Thread(target=app_srv.serve_forever, daemon=True).start()
    threading.Thread(target=status_srv.serve_forever, daemon=True).start()
    try:
        import os
        target = LivePatchedTarget(app_port, os.getpid(), tmp_path, status_port=status_port)
        r_ok = target.run_steps([{'method': 'GET', 'path': '/plain', 'headers': {}}])
        assert r_ok['alive'] is True
        assert r_ok['responses'][0]['status'] == 200
        assert r_ok['telemetry']['hits_delta'] == 1
        assert r_ok['telemetry']['blocked'] is False

        r_blk = target.run_steps([{'method': 'GET', 'path': '/a-very-long-prefix/file.txt', 'headers': {}}])
        assert r_blk['alive'] is True
        assert r_blk['telemetry']['hits_delta'] == 1
        assert r_blk['telemetry']['blocked'] is True
        assert target.health_check() is True
    finally:
        app_srv.shutdown()
        app_srv.server_close()
        status_srv.shutdown()
        status_srv.server_close()


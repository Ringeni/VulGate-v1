"""Unit and loopback integration tests for tools.patch_fuzz (Steps 1, 2, 3)."""
from __future__ import annotations

import base64
import http.server
import json
import os
from pathlib import Path
import sys
import threading

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tools.patch_fuzz.llm_synth import parse_llm_seeds_json, synthesize_llm_seeds
from tools.patch_fuzz.mutator import (
    extract_patch_hints,
    generate_fuzz_corpus,
    load_poc_json,
    parse_nginx_locations,
)
from tools.patch_fuzz.runner import (
    LivePatchedTarget,
    _execute_dual_fuzz,
    _load_benchmark_module,
    _status_diff,
    detect_sanitizer_hit,
    evaluate_benign_step,
    evaluate_poc_step,
    free_port,
)
from tools.patch_fuzz.transport import build_raw_http_bytes, normalize_body, send_raw_http

bench = _load_benchmark_module()
PATCH_DIR = REPO / 'runtime' / 'dsl' / 'patches'
MANIFEST = REPO / 'tests' / 'benchmark' / 'manifest.json'


def test_extract_patch_hints_all_four_nginx_cves():
    h15176 = extract_patch_hints(PATCH_DIR / 'CVE-2026-15176.json')
    assert h15176.symbols == ['ngx_http_map_uri_to_path']
    assert not h15176.always_block
    assert ('ngx_http_request_t', 'uri_changed') in h15176.field_names

    h27654 = extract_patch_hints(PATCH_DIR / 'CVE-2026-27654.json')
    assert h27654.symbols == ['ngx_http_dav_copy_move_handler']
    assert 400 in h27654.action_values

    h42945 = extract_patch_hints(PATCH_DIR / 'CVE-2026-42945.json')
    assert h42945.always_block is True
    assert 500 in h42945.action_values

    h93479 = extract_patch_hints(PATCH_DIR / 'CVE-2026-93479.json')
    assert -1 in h93479.action_values


def test_parse_nginx_locations_skips_dead_backend():
    demo_conf = (REPO / 'demo' / 'CVE-2026-15176' / 'run.sh').read_text(encoding='utf-8')
    start = demo_conf.index("cat > \"$root/nginx.conf.template\" <<'CONF'")
    end = demo_conf.index('\nCONF\n', start)
    locs = parse_nginx_locations(demo_conf[start:end])
    by_path = {loc.path: loc for loc in locs}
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
            assert all('/a-very-long-prefix/' not in item['steps'][0]['path'] for item in corpus['benign'])
        if case['id'] == 'CVE-2026-27654':
            dests = [item['steps'][0]['headers'].get('Destination', '') for item in corpus['poc']]
            assert '/dav' in dests and 'http://127.0.0.1/dav' in dests
        if case['id'] == 'CVE-2026-93479':
            assert len(corpus['poc'][0]['steps']) == 3


def test_generic_header_and_body_mutations_and_poc_json(tmp_path):
    poc_file = tmp_path / 'custom_poc.json'
    poc_file.write_text(json.dumps({
        'id': 'CVE-CUSTOM-1',
        'trigger': [{
            'method': 'POST',
            'path': '/api/upload',
            'headers': {'Range': 'bytes=0-10', 'X-Target': '/internal'},
            'body': '{"user":"alice"}',
        }],
        'benign': [{'method': 'GET', 'path': '/plain', 'headers': {}}],
        'assertions': {'forbid_body_substr': 'SECRET_LEAK'},
    }), encoding='utf-8')
    loaded = load_poc_json(poc_file)
    assert loaded['id'] == 'CVE-CUSTOM-1'
    assert loaded['assertions']['forbid_body_substr'] == 'SECRET_LEAK'

    corpus = generate_fuzz_corpus(
        poc_requests=loaded['trigger'],
        benign_seeds=loaded['benign'],
        conf_text='location = /plain { return 200 "ok"; } location /api/ { proxy_pass http://127.0.0.1:8081; }',
        max_benign=16,
        max_poc=32,
    )
    strategies = {item['strategy'] for item in corpus['poc']}
    assert any('hdr-range' in s for s in strategies)
    assert any('hdr-x-targ' in s for s in strategies)
    assert any('body-chunk1' in s for s in strategies)
    assert any('json-null' in s for s in strategies)


def test_step1_sanitizer_detection_and_oracle():
    hit, summary = detect_sanitizer_hit(
        '==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n'
    )
    assert hit is True
    assert 'heap-buffer-overflow' in summary

    ub_hit, ub_sum = detect_sanitizer_hit('src/http/ngx_http_dav_module.c:812:5: runtime error: pointer overflow\n')
    assert ub_hit is True and 'runtime error' in ub_sum
    assert detect_sanitizer_hit('normal nginx notice log\n') == (False, '')

    item = {'id': 'x0', 'steps': [{'method': 'GET', 'path': '/x', 'headers': {}}]}
    p0_asan = {'alive': False, 'asan_hit': True, 'asan_summary': 'heap-buffer-overflow',
               'responses': [{'status': 0}], 'telemetry': {}}
    p1_pass = {'alive': True, 'responses': [{'status': 404, 'sha': 'aaa', 'body_preview': 'ok'}],
               'telemetry': {'available': True, 'hits_delta': 1, 'blocked': False}}
    p1_blk = {'alive': True, 'responses': [{'status': 400, 'sha': 'bbb', 'body_preview': 'bad'}],
              'telemetry': {'available': True, 'hits_delta': 1, 'blocked': True}}

    # Benign accidentally hitting ASan on P0 is excluded from benign_total (not false benign damage)
    v_ben = evaluate_benign_step(item, p0_asan, p1_blk)
    assert v_ben['counted'] is False and v_ben['reason'] == 'baseline_asan_hit'

    # PoC triggering ASan on P0 but not blocked by P1 -> asan_confirmed_bypass
    v_byp = evaluate_poc_step(item, p0_asan, p1_pass, p1_healthy_after=True, baseline_is_crash=False)
    assert v_byp['vuln_hit'] is True and v_byp['reason'] == 'asan_confirmed_bypass'

    # PoC triggering ASan on P0 and blocked by P1 -> safe
    v_safe = evaluate_poc_step(item, p0_asan, p1_blk, p1_healthy_after=True, baseline_is_crash=False)
    assert v_safe['vuln_hit'] is False

    # PoC crashing ASan/baseline P0 while P1 passes without blocking -> unblocked_crash_variant
    p0_crash = {'alive': False, 'asan_hit': False, 'responses': [{'status': 0}], 'telemetry': {}}
    v_ub_crash = evaluate_poc_step(item, p0_crash, p1_pass, p1_healthy_after=True, baseline_is_crash=True)
    assert v_ub_crash['vuln_hit'] is True and v_ub_crash['reason'] == 'unblocked_crash_variant'

    # Logic assertion violation
    p0_ok = {'alive': True, 'asan_hit': False, 'responses': [{'status': 200, 'sha': 'a', 'body_preview': 'SECRET'}]}
    p1_leak = {'alive': True, 'responses': [{'status': 200, 'sha': 'a', 'body_preview': 'data SECRET here'}],
               'telemetry': {'available': True, 'hits_delta': 1, 'blocked': False}}
    v_assert = evaluate_poc_step(item, p0_ok, p1_leak, assertions={'forbid_body_substr': 'SECRET'})
    assert v_assert['vuln_hit'] is True and 'assertion_violated' in v_assert['reason']


def test_step2_raw_http_transport_body_chunked_and_raw_bytes():
    raw = build_raw_http_bytes(8080, {
        'method': 'POST',
        'path': '/echo',
        'headers': {'X-Test': '1'},
        'body': 'hello-world',
        'chunked': True,
        'chunk_size': 5,
    })
    assert b'Transfer-Encoding: chunked\r\n' in raw
    assert b'5\r\nhello\r\n' in raw
    assert b'0\r\n\r\n' in raw

    custom = base64.b64encode(b'GET /raw HTTP/1.1\r\nHost: x\r\nX-Dup: 1\r\nX-Dup: 2\r\n\r\n').decode('ascii')
    assert b'X-Dup: 2' in build_raw_http_bytes(8080, {'raw_bytes_b64': custom})

    # Real loopback server testing POST body + chunked response decoding
    class EchoHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_POST(self):
            clen = int(self.headers.get('Content-Length') or 0)
            data = self.rfile.read(clen) if clen else b'chunked-ok'
            out = b'echo:' + data + b' nginx/1.31.6'
            self.send_response(200)
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            self.wfile.write(f'{len(out):x}\r\n'.encode('ascii') + out + b'\r\n0\r\n\r\n')

        def log_message(self, *args):
            pass

    port = free_port()
    srv = http.server.HTTPServer(('127.0.0.1', port), EchoHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        res = send_raw_http(port, {'method': 'POST', 'path': '/echo', 'headers': {}, 'body': 'abc123'})
        assert res['status'] == 200
        assert 'echo:abc123 nginx/VER' in res['body_preview']
    finally:
        srv.shutdown()
        srv.server_close()


def test_step3_llm_seed_parser_and_offline_fallback():
    sample = """Here are the seeds:
```json
{
  "benign": [{"strategy": "llm-safe", "steps": [{"method": "GET", "path": "/alias/ok.txt", "headers": {}}]}],
  "poc": [{"strategy": "llm-bypass", "steps": [{"method": "COPY", "path": "/dav/src", "headers": {"Destination": "http://127.0.0.1/dav"}}]}]
}
```
"""
    parsed = parse_llm_seeds_json(sample)
    assert len(parsed['benign']) == 1 and parsed['benign'][0]['steps'][0]['path'] == '/alias/ok.txt'
    assert len(parsed['poc']) == 1 and parsed['poc'][0]['steps'][0]['headers']['Destination'] == 'http://127.0.0.1/dav'

    # Missing API key gracefully falls back without throwing
    res = synthesize_llm_seeds([], '{}', '', api_key='')
    assert res['used'] is False and res['benign'] == [] and res['poc'] == []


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


def test_feedback_loop_and_hook_exercised_benign_metrics():
    corpus = {
        'benign': [
            {'id': 'b0', 'kind': 'benign', 'strategy': 'seed',
             'steps': [{'method': 'GET', 'path': '/plain', 'headers': {}}]},
            {'id': 'b1', 'kind': 'benign', 'strategy': 'location',
             'steps': [{'method': 'GET', 'path': '/alias/file.txt', 'headers': {}}]},
        ],
        'poc': [
            {'id': 'poc0', 'kind': 'poc', 'strategy': 'orig-0',
             'steps': [{'method': 'GET', 'path': '/vuln/a', 'headers': {}}]},
            {'id': 'poc1', 'kind': 'poc', 'strategy': 'miss',
             'steps': [{'method': 'GET', 'path': '/unrelated', 'headers': {}}]},
        ],
    }

    def p0_fn(steps):
        path = steps[0]['path']
        if path.startswith('/vuln/'):
            return {'alive': False, 'asan_hit': True, 'asan_summary': 'heap-oob',
                    'responses': [{'status': 0}], 'telemetry': {}}
        return {'alive': True, 'asan_hit': False,
                'responses': [{'status': 200, 'sha': 'ok'}], 'telemetry': {}}

    def p1_fn(steps):
        path = steps[0]['path']
        if path.startswith('/vuln/'):
            return {'alive': True, 'responses': [{'status': 200, 'sha': 'blk'}],
                    'telemetry': {'available': True, 'hits_delta': 1, 'blocked': True}}
        if path.startswith('/alias/'):
            return {'alive': True, 'responses': [{'status': 200, 'sha': 'ok'}],
                    'telemetry': {'available': True, 'hits_delta': 1, 'blocked': False}}
        return {'alive': True, 'responses': [{'status': 200, 'sha': 'ok'}],
                'telemetry': {'available': True, 'hits_delta': 0, 'blocked': False}}

    report = _execute_dual_fuzz(
        'CVE-FB', corpus, _FakeTarget(p0_fn), _FakeTarget(p1_fn), {},
        max_benign=6, max_poc=6, enable_feedback=True,
    )
    assert report['benign_damaged'] == 0
    assert report['hook_exercised_total'] >= 2  # b1 + Round 2 feedback around /alias/
    assert report['feedback']['benign_r2_added'] > 0
    assert report['feedback']['poc_r2_added'] > 0
    assert report['feedback']['poc_r1_dropped_no_hit'] == 1
    assert report['poc_p0_asan'] >= 2
    assert report['vuln_still_present'] is False


def test_live_patched_target_over_real_loopback_http(tmp_path):
    state = {'hits': 0, 'last_run': 0}

    class AppHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            state['hits'] += 1
            state['last_run'] = 1 if self.path.startswith('/a-very-long-prefix/') else 0
            body = b'fn=\n' if state['last_run'] else b'healthy'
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

    app_port, status_port = free_port(), free_port()
    app_srv = http.server.HTTPServer(('127.0.0.1', app_port), AppHandler)
    status_srv = http.server.HTTPServer(('127.0.0.1', status_port), StatusHandler)
    threading.Thread(target=app_srv.serve_forever, daemon=True).start()
    threading.Thread(target=status_srv.serve_forever, daemon=True).start()
    try:
        target = LivePatchedTarget(app_port, os.getpid(), tmp_path, status_port=status_port)
        r_ok = target.run_steps([{'method': 'GET', 'path': '/plain', 'headers': {}}])
        assert r_ok['alive'] is True and r_ok['telemetry']['blocked'] is False
        r_blk = target.run_steps([{'method': 'GET', 'path': '/a-very-long-prefix/file.txt', 'headers': {}}])
        assert r_blk['alive'] is True and r_blk['telemetry']['blocked'] is True
        assert target.health_check() is True
    finally:
        app_srv.shutdown()
        app_srv.server_close()
        status_srv.shutdown()
        status_srv.server_close()


def test_normalize_body_and_status_diff():
    assert normalize_body(b'/tmp/p0/a nginx/1.31.6', '/tmp/p0') == normalize_body(b'/tmp/p1/a nginx/1.31.7', '/tmp/p1')
    diff = _status_diff({'hits': {'m1': 2}, 'run': {'m1': 0}}, {'hits': {'m1': 3}, 'run': {'m1': 1}})
    assert diff['available'] is True and diff['hits_delta'] == 1 and diff['blocked'] is True

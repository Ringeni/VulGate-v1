"""Independent nginx benchmark grounded in real baseline/reference behaviour.

Only cases where the baseline build demonstrably misbehaves while the reference
build stays healthy are admitted.  Specification files are used as hints for
inputs only, never as the oracle.

Run on the lab host:

    python tests/benchmark/run_nginx_benchmark.py --out /tmp/bench --patch-tree <repo>

`--patch-tree` also installs the repository DSL patch on the baseline build and
checks that the trigger no longer misbehaves while benign traffic is unchanged.
"""
import argparse
import hashlib
import http.client
import http.server
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

BINARIES = {
    'nginx-1.29.6': os.environ.get('NGINX_1296', '/tmp/vulgate-benchmark20-20261112/nginx-1.29.6/objs/nginx'),
    'nginx-1.31.0': os.environ.get('NGINX_1310', '/tmp/vulgate-benchmark20-20261112/nginx-1.31.0/objs/nginx'),
    'nginx-1.31.6': os.environ.get('NGINX_1316', '/tmp/vulgate-benchmark20-20261112/nginx-1.31.6/objs/nginx'),
    'nginx-1.31.7': os.environ.get('NGINX_1317', '/tmp/vulgate-benchmark20-20261112/nginx-1.31.7/objs/nginx'),
}

BASE_CONF = '''daemon off;
master_process off;
worker_processes 1;
pid {root}/nginx.pid;
error_log {root}/error.log notice;
events {{ worker_connections 128; }}
http {{
 access_log off;
 client_body_temp_path {root}/body;
 proxy_temp_path {root}/proxy;
 fastcgi_temp_path {root}/fastcgi;
 uwsgi_temp_path {root}/uwsgi;
 scgi_temp_path {root}/scgi;
 map $uri $ordinary_map {{ default ordinary; ~^/map/(.*)$ mapped; }}
 server {{
  listen 127.0.0.1:{port}; server_name localhost;
  root {root}/www;
  location = /plain {{ return 200 'healthy'; }}
  location = /value {{ return 200 'value=$arg_name'; }}
  location /map/ {{ return 200 $ordinary_map; }}
  location /rewrite/ {{ rewrite ^/rewrite/(.*)$ /plain redirect; }}
  location /files/ {{ alias {root}/www/; aio threads; sendfile off; }}
  location /dynamic/ {{ root {root}/$arg_dir; }}
  location /slice {{ slice 512; proxy_set_header Range $slice_range; proxy_pass http://127.0.0.1:{backend}/range; }}
  location /h2proxy {{ proxy_http_version 2; proxy_pass http://127.0.0.1:{backend}/plain; }}
  location /grpc {{ grpc_pass grpc://127.0.0.1:{backend}; }}
  location /dav/ {{ root {root}; dav_methods PUT DELETE MKCOL COPY MOVE; create_full_put_path on; }}
 }}
}}
'''

STD_FILES = {
    'www/file.txt': 'ordinary file\n' * 512,
    'www/source.txt': 'ordinary DAV file\n',
    'www/dynamic/file.txt': 'ordinary dynamic root\n',
    'dav/source.txt': 'ordinary DAV file\n',
}


def conf_alias_rewrite():
    return BASE_CONF.replace(
        "  location /dynamic/ {{ root {root}/$arg_dir; }}",
        "  location /dynamic/ {{ root {root}/$arg_dir; }}\n"
        "  location /a-very-long-prefix/ {{\n"
        "   alias {root}/www/;\n"
        "   rewrite ^/a-very-long-prefix/(.*)$ /$1;\n"
        "   set $fn $request_filename;\n"
        "   return 200 \"fn=$fn\\n\";\n"
        "  }}")


def conf_dav_alias():
    return BASE_CONF.replace(
        "  location /dav/ {{ root {root}; dav_methods PUT DELETE MKCOL COPY MOVE; create_full_put_path on; }}",
        "  location /dav/ {{ alias {root}/www/really-long-directory-name/; dav_methods PUT DELETE MKCOL COPY MOVE; create_full_put_path on; }}")


def conf_isargs():
    return BASE_CONF.replace(
        "  location /dav/ {{ root {root}; dav_methods PUT DELETE MKCOL COPY MOVE; create_full_put_path on; }}",
        "  location /dav/ {{ root {root}; dav_methods PUT DELETE MKCOL COPY MOVE; create_full_put_path on; }}\n"
        "  location / {{\n"
        "   rewrite ^(.*) /new?c=1;\n"
        "   set $myvar $1;\n"
        "   return 200 $myvar;\n"
        "  }}")


def conf_script_capture():
    text = BASE_CONF.replace(
        " map $uri $ordinary_map {{ default ordinary; ~^/map/(.*)$ mapped; }}",
        " map $uri $ordinary_map {{ default ordinary; ~^/map/(.*)$ mapped; }}\n"
        " map $uri $mapped {{ ~^/m/(?<cap>.*)$ $cap; default \"\"; }}")
    return text.replace(
        "  location /dynamic/ {{ root {root}/$arg_dir; }}",
        "  location /dynamic/ {{ root {root}/$arg_dir; }}\n"
        "  location /m/ {{ root {root}/www/$cap$mapped; }}")


CONFIGS = {
    'alias_rewrite': conf_alias_rewrite,
    'dav_alias': conf_dav_alias,
    'isargs': conf_isargs,
    'script_capture': conf_script_capture,
    'base': lambda: BASE_CONF,
}


def free_port():
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class Backend(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'healthy\n'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def request(port, method, path, headers, timeout=3.0):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    started = time.time()
    try:
        conn.request(method, path, headers=headers or {})
        response = conn.getresponse()
        body = response.read(4096)
        normalized = re.sub(rb'nginx/[0-9.]+', b'nginx/VER', body)
        return {'status': response.status, 'len': len(normalized),
                'sha': hashlib.sha256(normalized).hexdigest()[:16],
                'seconds': round(time.time() - started, 3)}
    except Exception as exc:
        return {'status': 0, 'error': type(exc).__name__,
                'seconds': round(time.time() - started, 3)}
    finally:
        try:
            conn.close()
        except Exception:
            pass


def write_tree(root, extra_files):
    for name, content in dict(STD_FILES, **(extra_files or {})).items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')


def install_patch(tree, bridge, pid, patch_path):
    sys.path.insert(0, str(tree))
    import importlib
    for name in [m for m in sys.modules if m == 'runtime' or m.startswith('runtime.')]:
        del sys.modules[name]
    from runtime.dsl import parser as dsl_parser, resolve as dsl_resolve, vm as dsl_vm, vm_run
    patch = dsl_parser.load(Path(patch_path))
    dsl_resolve.resolve_patch(patch, pid=pid)
    globals_ = {}
    for name in vm_run._global_names(patch):
        module, address = dsl_resolve.resolve_global(name, pid, None, None)
        globals_[name] = address
    compiled = dsl_vm.compile_patch(patch, globals_)
    targets = [vm_run._target_address(pid, mount, None) for mount in patch.mounts]
    import frida
    session = frida.get_local_device().attach(pid)
    script = session.create_script(vm_run._script(patch, compiled, targets, vm_run._bridge(Path(bridge))))
    script.load()
    script.exports_sync.install()
    return session, script


def run_world(case, app, directory, backend_port, tree=None, bridge=None, patch=None):
    if directory.exists():
        shutil.rmtree(directory)
    root = directory / 'root'
    for sub in ('www', 'body', 'proxy', 'fastcgi', 'uwsgi', 'scgi'):
        (root / sub).mkdir(parents=True, exist_ok=True)
    write_tree(root, case.get('files'))
    port = free_port()
    conf_text = CONFIGS[case['config']]().format(root=str(root), port=port, backend=backend_port)
    (root / 'nginx.conf').write_text(conf_text, encoding='utf-8')
    binary = BINARIES[app]
    proc = subprocess.Popen([binary, '-p', str(root), '-c', str(root / 'nginx.conf')],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    session = script = None
    results = {'alive': True, 'requests': {}}
    try:
        for _ in range(100):
            if (root / 'nginx.pid').exists():
                break
            time.sleep(0.05)
        for _ in range(100):
            if request(port, 'GET', '/__ready__', {}, timeout=0.5)['status']:
                break
            time.sleep(0.05)
        if patch:
            session, script = install_patch(tree, bridge, proc.pid, patch)
        sequence = [('benign', item) for item in case.get('benign', [])]
        sequence += [('trigger', item) for item in case.get('trigger', [])]
        for group, item in sequence:
            if isinstance(item, dict):
                method, path, headers = item['method'], item['path'], item.get('headers') or {}
            else:
                method, path, headers = item
            label = '%s%d' % (group, len([k for k in results['requests'] if k.startswith(group)]))
            if not results['alive']:
                results['requests'][label] = {'status': 0, 'error': 'process-dead'}
                continue
            results['requests'][label] = request(port, method, path, headers)
            if proc.poll() is not None:
                results['alive'] = False
                results['requests'][label]['nginx_exit'] = proc.returncode
        if script is not None:
            results['vm_status'] = script.exports_sync.status()
    finally:
        pid_file = root / 'nginx.pid'
        pid = int(pid_file.read_text().strip()) if pid_file.exists() else None
        if session is not None:
            try:
                session.detach()
            except Exception:
                pass
        if pid:
            subprocess.run(['kill', '-QUIT', str(pid)], check=False)
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
    results['root'] = str(root)
    return results


def judge(case, baseline, reference, patched):
    detail = {'id': case['id'], 'app': case['app'], 'checks': {}}
    ok = True
    benign_same = all(
        baseline['requests'].get(label, {}).get('status') == reference['requests'].get(label, {}).get('status')
        and baseline['requests'].get(label, {}).get('sha') == reference['requests'].get(label, {}).get('sha')
        for label in baseline['requests'] if label.startswith('benign'))
    detail['checks']['benign_matches_reference'] = benign_same
    ok = ok and benign_same
    if case['expect']['baseline'] == 'crash':
        crashed = not baseline['alive']
        detail['checks']['baseline_crashed'] = crashed
        ok = ok and crashed
    else:
        trigger_differs = any(
            baseline['requests'].get(label, {}).get('status') != reference['requests'].get(label, {}).get('status')
            or baseline['requests'].get(label, {}).get('sha') != reference['requests'].get(label, {}).get('sha')
            for label in baseline['requests'] if label.startswith('trigger'))
        detail['checks']['baseline_diverges'] = trigger_differs
        ok = ok and trigger_differs
    detail['checks']['reference_healthy'] = reference['alive']
    ok = ok and reference['alive']
    if patched is not None:
        expected = case['expect'].get('patched') or {}
        patched_alive = patched['alive']
        detail['checks']['patched_alive'] = patched_alive
        ok = ok and patched_alive
        benign_ok = all(
            patched['requests'].get(label, {}).get('status') == baseline['requests'].get(label, {}).get('status')
            and patched['requests'].get(label, {}).get('sha') == baseline['requests'].get(label, {}).get('sha')
            for label in patched['requests'] if label.startswith('benign'))
        detail['checks']['patched_benign_matches_baseline'] = benign_ok
        ok = ok and benign_ok
        if 'block_status' in expected:
            blocked = any(
                patched['requests'].get(label, {}).get('status') in expected['block_status']
                for label in patched['requests'] if label.startswith('trigger'))
            detail['checks']['patched_blocked'] = blocked
            ok = ok and blocked
        if expected.get('no_hang'):
            hangs = [label for label in patched['requests']
                     if label.startswith('trigger') and patched['requests'][label].get('status') == 0]
            detail['checks']['patched_no_hang'] = not hangs
            ok = ok and not hangs
    detail['pass'] = ok
    detail['baseline'] = baseline
    detail['reference'] = reference
    if patched is not None:
        detail['patched'] = patched
    return detail


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--manifest', type=Path,
                        default=Path(__file__).with_name('manifest.json'))
    parser.add_argument('--patch-tree', type=Path)
    parser.add_argument('--bridge', type=Path,
                        default=Path('/mnt/vulgate-work/tmp/frida-vm-new'))
    args = parser.parse_args()
    cases = json.loads(args.manifest.read_text(encoding='utf-8'))['cases']
    args.out.mkdir(parents=True, exist_ok=True)
    backend_port = free_port()
    backend = http.server.HTTPServer(('127.0.0.1', backend_port), Backend)
    threading.Thread(target=backend.serve_forever, daemon=True).start()
    report = []
    for case in cases:
        directory = args.out / case['id'].replace('/', '-')
        try:
            baseline = run_world(case, case['app'], directory / 'baseline', backend_port)
            reference = run_world(case, 'nginx-1.31.7', directory / 'reference', backend_port)
            patched = None
            if args.patch_tree:
                patch_path = args.patch_tree / 'runtime' / 'dsl' / 'patches' / (case['id'] + '.json')
                if patch_path.exists():
                    patched = run_world(case, case['app'], directory / 'patched', backend_port,
                                        tree=args.patch_tree, bridge=args.bridge, patch=patch_path)
        except Exception:
            traceback.print_exc()
            continue
        detail = judge(case, baseline, reference, patched)
        report.append(detail)
        print('%-20s pass=%-5s %s' % (case['id'], detail['pass'], json.dumps(detail['checks'])))
    (args.out / 'report.json').write_text(json.dumps(report, indent=1), encoding='utf-8')
    print('report:', args.out / 'report.json')
    return 0 if all(item['pass'] for item in report) else 1


if __name__ == '__main__':
    raise SystemExit(main())

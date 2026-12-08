"""Generate benign and PoC-variant HTTP fuzz corpora from PoC, nginx.conf, and DSL patch."""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from typing import Any

from runtime.dsl import parser as dsl_parser

CMP_OPS = frozenset({'==', '!=', '<', '<=', '>', '>='})
SKIP_MUTATE_HEADERS = frozenset({'connection', 'content-length', 'accept-encoding'})


@dataclass
class PatchHints:
    mount_ids: list[str] = field(default_factory=list)
    symbols: list[str] = field(default_factory=list)
    action_values: list[Any] = field(default_factory=list)
    always_block: bool = False
    predicates: list[str] = field(default_factory=list)
    constants: list[int] = field(default_factory=list)
    var_names: list[str] = field(default_factory=list)
    field_names: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class NginxLocation:
    modifier: str
    path: str
    body: str
    has_alias: bool = False
    has_rewrite: bool = False
    has_dav: bool = False
    has_proxy: bool = False
    dead_backend: bool = False
    arg_vars: list[str] = field(default_factory=list)


def _format_expr(node: Any) -> str:
    if not isinstance(node, tuple) or not node:
        return str(node)
    kind = node[0]
    if kind == 'const':
        return str(node[1])
    if kind == 'var':
        return str(node[1])
    if kind == 'arg':
        return f'arg{node[1]}'
    if kind == 'global':
        return f'global("{node[1]}")'
    if kind == 'local':
        return f'local("{node[1]}")'
    if kind == 'field':
        return f'field("{node[1]}","{node[2]}")'
    if kind == 'read':
        return f'{node[1]}({_format_expr(node[2])})'
    if kind == 'unary':
        return f'{node[1]}({_format_expr(node[2])})'
    if kind == 'bin':
        return f'({_format_expr(node[2])} {node[1]} {_format_expr(node[3])})'
    return str(node)


def _collect_expr_hints(node: Any, hints: PatchHints) -> None:
    if not isinstance(node, tuple) or not node:
        return
    kind = node[0]
    if kind == 'const':
        val = int(node[1])
        if 0 <= val <= 65536 and val not in hints.constants:
            hints.constants.append(val)
        return
    if kind == 'var':
        name = str(node[1])
        if name not in hints.var_names:
            hints.var_names.append(name)
        return
    if kind == 'bin':
        op = node[1]
        if op in ('&&', '||'):
            _collect_expr_hints(node[2], hints)
            _collect_expr_hints(node[3], hints)
            return
        if op in CMP_OPS:
            text = _format_expr(node)
            if text not in hints.predicates:
                hints.predicates.append(text)
        _collect_expr_hints(node[2], hints)
        _collect_expr_hints(node[3], hints)
        return
    for sub in node[1:]:
        if isinstance(sub, tuple):
            _collect_expr_hints(sub, hints)


def _walk_stmt_hints(stmt: Any, hints: PatchHints) -> None:
    if not isinstance(stmt, tuple) or not stmt:
        return
    kind = stmt[0]
    if kind == 'block':
        for item in stmt[1]:
            _walk_stmt_hints(item, hints)
    elif kind == 'if':
        cond = stmt[1]
        if cond == ('const', 1):
            hints.always_block = True
            if 'true' not in hints.predicates:
                hints.predicates.append('true')
        else:
            _collect_expr_hints(cond, hints)
        _walk_stmt_hints(stmt[2], hints)
        if stmt[3] is not None:
            _walk_stmt_hints(stmt[3], hints)
    elif kind == 'for':
        _walk_stmt_hints(stmt[4], hints)


def extract_patch_hints(patch_path: Path | str | None) -> PatchHints:
    hints = PatchHints()
    if patch_path is None:
        return hints
    spec = dsl_parser.load(patch_path)
    for mount in spec.mounts:
        if mount.id not in hints.mount_ids:
            hints.mount_ids.append(mount.id)
        if mount.symbol not in hints.symbols:
            hints.symbols.append(mount.symbol)
        for item in mount.field_names:
            if item not in hints.field_names:
                hints.field_names.append(item)
        if mount.function is not None:
            for stmt in mount.function.body:
                _walk_stmt_hints(stmt, hints)
    for action in spec.actions.values():
        if action.value not in hints.action_values:
            hints.action_values.append(action.value)
    return hints


def parse_nginx_locations(conf_text: str) -> list[NginxLocation]:
    locations: list[NginxLocation] = []
    pattern = re.compile(r'location\s+(?:(=|\^~|~\*|~)\s+)?(\S+)\s*\{')
    pos = 0
    while True:
        match = pattern.search(conf_text, pos)
        if not match:
            break
        modifier = match.group(1) or ''
        path = match.group(2)
        brace_start = match.end() - 1
        depth = 0
        cursor = brace_start
        while cursor < len(conf_text):
            ch = conf_text[cursor]
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    break
            cursor += 1
        body = conf_text[brace_start + 1:cursor]
        pos = cursor + 1
        has_proxy = ('proxy_pass' in body) or ('grpc_pass' in body)
        dead_backend = '127.0.0.1:9' in body
        arg_vars = sorted(set(re.findall(r'\$arg_([A-Za-z0-9_]+)', body)))
        locations.append(NginxLocation(
            modifier=modifier,
            path=path,
            body=body,
            has_alias='alias ' in body,
            has_rewrite='rewrite ' in body,
            has_dav='dav_methods' in body,
            has_proxy=has_proxy,
            dead_backend=dead_backend,
            arg_vars=arg_vars,
        ))
    return locations


def normalize_step(item: dict[str, Any]) -> dict[str, Any]:
    raw_headers = item.get('headers') or {}
    if isinstance(raw_headers, list):
        headers: Any = [(str(k), str(v)) for k, v in raw_headers]
    else:
        headers = {str(k): str(v) for k, v in raw_headers.items()}
    out: dict[str, Any] = {
        'method': str(item.get('method', 'GET')).upper(),
        'path': str(item.get('path', '/')),
        'headers': headers,
    }
    for opt in ('body', 'body_b64', 'chunked', 'chunk_size', 'raw_bytes_b64', 'disconnect_after_bytes'):
        if opt in item and item[opt] not in (None, '', False, 0):
            out[opt] = item[opt]
    return out


def steps_key(steps: list[dict[str, Any]]) -> tuple:
    parts = []
    for s in steps:
        hdrs = s.get('headers') or {}
        if isinstance(hdrs, list):
            hkey = tuple((str(k), str(v)) for k, v in hdrs)
        else:
            hkey = tuple(sorted((str(k), str(v)) for k, v in hdrs.items()))
        parts.append((
            s.get('method', 'GET'),
            s.get('path', '/'),
            hkey,
            str(s.get('body', '')),
            str(s.get('body_b64', '')),
            bool(s.get('chunked', False)),
            int(s.get('chunk_size', 0) or 0),
            str(s.get('raw_bytes_b64', '')),
            int(s.get('disconnect_after_bytes', 0) or 0),
        ))
    return tuple(parts)


def _split_path(path: str) -> tuple[str, str, str]:
    stem, query = (path.split('?', 1) + [''])[:2]
    if stem.endswith('/'):
        return stem, '', query
    idx = stem.rfind('/')
    if idx < 0:
        return '/', stem, query
    return stem[:idx + 1], stem[idx + 1:], query


def _match_location_prefix(path: str, locations: list[NginxLocation]) -> str | None:
    stem = path.split('?', 1)[0]
    best = None
    for loc in locations:
        if loc.modifier in ('~', '~*'):
            continue
        if loc.modifier == '=':
            if stem == loc.path:
                return loc.path
            continue
        if stem.startswith(loc.path):
            if best is None or len(loc.path) > len(best):
                best = loc.path
    return best


def _default_request_for_location(loc: NginxLocation) -> dict[str, Any] | None:
    if loc.modifier in ('~', '~*'):
        return None
    if loc.has_proxy and (loc.dead_backend or 'grpc_pass' in loc.body):
        return None
    if loc.has_proxy:
        return {'method': 'GET', 'path': loc.path, 'headers': {}}
    if loc.path == '/':
        return None
    if loc.modifier == '=':
        if loc.arg_vars:
            query = '&'.join(f'{name}=ordinary' for name in loc.arg_vars)
            return {'method': 'GET', 'path': f'{loc.path}?{query}', 'headers': {}}
        return {'method': 'GET', 'path': loc.path, 'headers': {}}
    if loc.has_dav:
        return {'method': 'GET', 'path': loc.path + 'source.txt', 'headers': {}}
    if loc.arg_vars:
        query_parts = []
        for name in loc.arg_vars:
            val = 'www' if name == 'dir' else 'ordinary'
            query_parts.append(f'{name}={val}')
        leaf = 'file.txt' if loc.path.endswith('/') else ''
        return {'method': 'GET', 'path': f'{loc.path}{leaf}?' + '&'.join(query_parts), 'headers': {}}
    if loc.has_alias:
        leaf = 'file.txt' if loc.path.endswith('/') else ''
        return {'method': 'GET', 'path': loc.path + leaf, 'headers': {}}
    if loc.has_rewrite:
        leaf = 'sample' if loc.path.endswith('/') else ''
        return {'method': 'GET', 'path': loc.path + leaf, 'headers': {}}
    leaf = 'sample' if loc.path.endswith('/') else ''
    return {'method': 'GET', 'path': loc.path + leaf, 'headers': {}}


def _mutate_header_values(key: str, value: str) -> list[tuple[str, Any]]:
    """Generic value-aware mutations for any custom HTTP header."""
    kl = key.lower()
    results: list[tuple[str, Any]] = []
    if value.startswith('/'):
        for cut in range(len(value) - 1, 0, -1):
            results.append((f'trunc{cut}', value[:cut]))
        results.extend([
            ('slash', value + '/'),
            ('dslash', value + '//'),
            ('sub', value.rstrip('/') + '/a'),
            ('absuri', 'http://127.0.0.1' + value),
        ])
    elif value.startswith(('http://', 'https://')):
        idx = value.find('/', value.find('://') + 3)
        if idx > 0:
            rel = value[idx:]
            results.append(('relpath', rel))
            if len(rel) > 1:
                results.append(('reltrunc', rel[:-1]))
        results.append(('empty', ''))
    elif kl == 'range' or value.lower().startswith('bytes='):
        results.extend([
            ('zero', 'bytes=0-0'),
            ('open', 'bytes=0-'),
            ('suffix', 'bytes=-1'),
            ('multi', 'bytes=0-1, 1-2, 2-3'),
            ('huge', 'bytes=0-999999999999999'),
        ])
    elif value.isdigit():
        num = int(value)
        results.extend([
            ('zero', '0'),
            ('minus1', str(max(0, num - 1))),
            ('plus1', str(num + 1)),
            ('huge', '2147483648'),
        ])
    else:
        results.extend([
            ('empty', ''),
            ('enc', value + '%25'),
            ('long', value + ('A' * 128)),
        ])
    return results


def _mutate_body_variants(step: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    body = step.get('body')
    if body is None and not step.get('body_b64'):
        return []
    text = str(body) if body is not None else ''
    variants: list[tuple[str, dict[str, Any]]] = []
    for tag, overrides in [
        ('body-empty', {'body': '', 'body_b64': None}),
        ('body-chunk1', {'chunked': True, 'chunk_size': 1}),
        ('body-chunk8', {'chunked': True, 'chunk_size': 8}),
        ('body-long', {'body': text + ('A' * 512)}),
        ('body-enc', {'body': text + '%25%2f'}),
    ]:
        mut = dict(step)
        for k, v in overrides.items():
            if v is None:
                mut.pop(k, None)
            else:
                mut[k] = v
        variants.append((tag, normalize_step(mut)))
    if text.strip().startswith('{'):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict) and parsed:
                first_key = next(iter(parsed))
                for tag, val in [('json-null', None), ('json-long', 'A' * 256), ('json-zero', 0)]:
                    mut_obj = dict(parsed)
                    mut_obj[first_key] = val
                    mut = dict(step)
                    mut['body'] = json.dumps(mut_obj)
                    variants.append((tag, normalize_step(mut)))
        except Exception:
            pass
    return variants


def load_poc_json(path: Path | str) -> dict[str, Any]:
    """Load an external PoC specification file (--poc-json)."""
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if isinstance(data, list):
        return {'trigger': data, 'benign': [], 'assertions': {}}
    if not isinstance(data, dict):
        raise ValueError('poc json must be an object or a list of requests')
    trigger = data.get('trigger') or data.get('poc') or data.get('steps') or []
    if isinstance(trigger, dict):
        trigger = [trigger]
    benign = data.get('benign') or []
    if isinstance(benign, dict):
        benign = [benign]
    return {
        'id': str(data.get('id') or Path(path).stem),
        'trigger': [normalize_step(x) for x in trigger],
        'benign': [normalize_step(x) for x in benign],
        'assertions': dict(data.get('assertions') or {}),
    }


def generate_fuzz_corpus(
    poc_requests: list[dict[str, Any]],
    benign_seeds: list[dict[str, Any]],
    conf_text: str,
    patch_hints: PatchHints | None = None,
    extra_seeds: dict[str, list[dict[str, Any]]] | None = None,
    max_benign: int = 24,
    max_poc: int = 24,
) -> dict[str, list[dict[str, Any]]]:
    hints = patch_hints or PatchHints()
    locations = parse_nginx_locations(conf_text)
    norm_pocs = [normalize_step(item) for item in poc_requests]
    norm_benigns = [normalize_step(item) for item in benign_seeds]

    benign_prefixes = {
        _match_location_prefix(req['path'], locations)
        for req in norm_benigns
    }
    trigger_only_prefixes: set[str] = set()
    for req in norm_pocs:
        pref = _match_location_prefix(req['path'], locations)
        if pref and pref != '/' and pref not in benign_prefixes:
            trigger_only_prefixes.add(pref)

    benign_items: list[dict[str, Any]] = []
    benign_seen: set[tuple] = set()
    poc_exact_keys = {steps_key([req]) for req in norm_pocs}

    def add_benign(strategy: str, steps: list[dict[str, Any]]) -> None:
        if len(benign_items) >= max_benign:
            return
        norm_steps = [normalize_step(s) for s in steps]
        key = steps_key(norm_steps)
        if key in benign_seen or key in poc_exact_keys:
            return
        benign_seen.add(key)
        benign_items.append({
            'id': f'benign-{len(benign_items):02d}-{strategy}',
            'kind': 'benign',
            'strategy': strategy,
            'steps': norm_steps,
        })

    for req in norm_benigns:
        add_benign('seed', [req])

    if extra_seeds:
        for extra in extra_seeds.get('benign') or []:
            steps = extra.get('steps') if isinstance(extra, dict) and 'steps' in extra else [extra]
            strat = str(extra.get('strategy', 'llm')) if isinstance(extra, dict) else 'llm'
            add_benign(strat, steps)

    discovered_benigns: list[dict[str, Any]] = []
    for loc in locations:
        if loc.path in trigger_only_prefixes:
            continue
        req = _default_request_for_location(loc)
        if req is not None:
            discovered_benigns.append(req)
            add_benign('location', [req])

    base_benign_pool = norm_benigns + discovered_benigns
    for req in base_benign_pool:
        method = req['method']
        path = req['path']
        headers = dict(req['headers']) if isinstance(req['headers'], dict) else req['headers']
        prefix, leaf, query = _split_path(path)
        if method == 'GET':
            add_benign('head', [{'method': 'HEAD', 'path': path, 'headers': headers}])
            q_new = (query + '&vg=1') if query else 'vg=1'
            add_benign('query', [{'method': 'GET', 'path': f'{prefix}{leaf}?{q_new}', 'headers': headers}])
            if isinstance(headers, dict):
                hdr2 = dict(headers)
                hdr2['Accept'] = 'text/plain, */*'
                add_benign('header', [{'method': 'GET', 'path': path, 'headers': hdr2}])
            if leaf and '.' in leaf:
                add_benign('missing', [{'method': 'GET', 'path': f'{prefix}nonexistent.txt', 'headers': headers}])
            elif not leaf and prefix != '/':
                add_benign('subpath', [{'method': 'GET', 'path': f'{prefix}item1', 'headers': headers}])
        elif method == 'COPY' and isinstance(headers, dict) and 'Destination' in headers:
            dest = headers['Destination']
            if dest.endswith('/'):
                dest_variants = [dest + 'copy2.txt', dest + 'nested-ok.txt']
            else:
                dest_variants = [dest + '.bak', dest + '2']
            for idx, dv in enumerate(dest_variants):
                hdr2 = dict(headers)
                hdr2['Destination'] = dv
                add_benign(f'dav-dest{idx}', [{'method': 'COPY', 'path': path, 'headers': hdr2}])
            hdr3 = dict(headers)
            hdr3['Overwrite'] = 'F'
            add_benign('dav-nooverwrite', [{'method': 'COPY', 'path': path, 'headers': hdr3}])

    poc_items: list[dict[str, Any]] = []
    poc_seen: set[tuple] = set()

    def add_poc(strategy: str, steps: list[dict[str, Any]]) -> None:
        if len(poc_items) >= max_poc:
            return
        norm_steps = [normalize_step(s) for s in steps]
        key = steps_key(norm_steps)
        if key in poc_seen:
            return
        poc_seen.add(key)
        poc_items.append({
            'id': f'poc-{len(poc_items):02d}-{strategy}',
            'kind': 'poc',
            'strategy': strategy,
            'steps': norm_steps,
        })

    if len(norm_pocs) > 1:
        add_poc('orig-seq', norm_pocs)
    for idx, req in enumerate(norm_pocs):
        add_poc(f'orig-{idx}', [req])

    if extra_seeds:
        for extra in extra_seeds.get('poc') or []:
            steps = extra.get('steps') if isinstance(extra, dict) and 'steps' in extra else [extra]
            strat = str(extra.get('strategy', 'llm')) if isinstance(extra, dict) else 'llm'
            add_poc(strat, steps)

    primary = norm_pocs[0] if norm_pocs else normalize_step({'method': 'GET', 'path': '/', 'headers': {}})
    method = primary['method']
    path = primary['path']
    headers = primary['headers']
    prefix, leaf, query = _split_path(path)
    q_tail = f'?{query}' if query else ''

    # 1. Generic header value mutations (Destination, Range, Host, Cookie, X-*, etc.)
    if isinstance(headers, dict):
        for hkey, hval in headers.items():
            if hkey.lower() in SKIP_MUTATE_HEADERS:
                continue
            for tag, new_val in _mutate_header_values(hkey, hval):
                hdr2 = dict(headers)
                hdr2[hkey] = new_val
                mut_step = dict(primary)
                mut_step['headers'] = hdr2
                add_poc(f'hdr-{hkey.lower()[:6]}-{tag}', [mut_step])
            if hkey.lower() == 'destination' and method == 'COPY':
                mut_move = dict(primary)
                mut_move['method'] = 'MOVE'
                add_poc('move-method', [mut_move])
                if len(hval) > 2:
                    hdr_short = dict(headers)
                    hdr_short[hkey] = hval[:-1]
                    mut_ms = dict(primary)
                    mut_ms['method'] = 'MOVE'
                    mut_ms['headers'] = hdr_short
                    add_poc('move-short', [mut_ms])

    # 2. Body mutations (if PoC carries a body)
    for tag, mut_step in _mutate_body_variants(primary):
        add_poc(tag, [mut_step])

    # 3. Path length mutations preserving route prefix
    length_leaves = ['', 'a', 'f.t', 'a' * 32, 'a' * 128, 'a' * 512, f'sub/dir/{leaf or "file.txt"}']
    for idx, new_leaf in enumerate(length_leaves):
        mut_step = dict(primary)
        mut_step['path'] = f'{prefix}{new_leaf}{q_tail}'
        add_poc(f'len-{idx}', [mut_step])

    # 4. Encoding & normalization mutations
    enc_paths = [
        f'{prefix}/{leaf}{q_tail}',
        f'{prefix}./{leaf}{q_tail}',
        f'{prefix}x/../{leaf}{q_tail}',
        f'{prefix}%25{leaf}{q_tail}',
        f'{prefix}%2525{leaf}{q_tail}',
        f'{prefix}' + '%25' * 16 + (leaf or 'x') + q_tail,
        f'{prefix}{leaf or "file.txt"}?vg=%25',
    ]
    if leaf:
        first_hex = f'%{ord(leaf[0]):02x}{leaf[1:]}'
        enc_paths.append(f'{prefix}{first_hex}{q_tail}')
    for idx, ep in enumerate(enc_paths):
        mut_step = dict(primary)
        mut_step['path'] = ep
        add_poc(f'enc-{idx}', [mut_step])

    # 5. Method & header variations on primary PoC
    for alt_method in ('HEAD', 'POST', 'OPTIONS'):
        if alt_method != method:
            mut_step = dict(primary)
            mut_step['method'] = alt_method
            add_poc(f'method-{alt_method.lower()}', [mut_step])
    if isinstance(headers, dict):
        hdr_ka = dict(headers)
        hdr_ka['Range'] = 'bytes=0-15'
        mut_step = dict(primary)
        mut_step['headers'] = hdr_ka
        add_poc('hdr-range', [mut_step])

    # 6. Multi-step sequence variants
    if len(norm_pocs) > 1:
        for length in (16, 128, 1024):
            mut_seq = [dict(s) for s in norm_pocs]
            p0, _l0, q0 = _split_path(mut_seq[0]['path'])
            qt = f'?{q0}' if q0 else ''
            mut_seq[0] = dict(mut_seq[0])
            mut_seq[0]['path'] = f'{p0}' + ('B' * length) + qt
            add_poc(f'seq-len-{length}', mut_seq)

    # 7. DSL constant-guided path length variants
    for const in hints.constants:
        if 1 <= const <= 256 and len(poc_items) < max_poc:
            for delta in (-1, 0, 1):
                size = max(1, const + delta)
                mut_step = dict(primary)
                mut_step['path'] = f'{prefix}' + ('c' * size) + q_tail
                add_poc(f'dsl-const-{size}', [mut_step])

    return {'benign': benign_items, 'poc': poc_items}


def derive_focused_poc_variants(
    parent_items: list[dict[str, Any]],
    seen_keys: set[tuple],
    budget: int,
) -> list[dict[str, Any]]:
    """Feedback Round 2: mutate high-value PoC seeds that hit the patched hook."""
    derived: list[dict[str, Any]] = []
    if budget <= 0:
        return derived

    def emit(tag: str, steps: list[dict[str, Any]]) -> None:
        if len(derived) >= budget:
            return
        norm = [normalize_step(s) for s in steps]
        key = steps_key(norm)
        if key in seen_keys:
            return
        seen_keys.add(key)
        derived.append({
            'id': f'poc-fb-{len(derived):02d}-{tag}',
            'kind': 'poc',
            'strategy': f'feedback-{tag}',
            'steps': norm,
        })

    for parent in parent_items:
        if len(derived) >= budget:
            break
        steps = parent.get('steps') or []
        if not steps:
            continue
        last = dict(steps[-1])
        prefix, leaf, query = _split_path(last['path'])
        q_tail = f'?{query}' if query else ''

        # Focused near-parent perturbations (length +/-, double encode, uppercase method, extra query)
        for tag, new_path in [
            ('grow', f'{prefix}{leaf}X' * 1 + q_tail),
            ('trim', f'{prefix}{leaf[:-1]}{q_tail}' if len(leaf) > 1 else f'{prefix}z{q_tail}'),
            ('pct', f'{prefix}{leaf}%252f{q_tail}'),
            ('qadd', f'{prefix}{leaf}?{query}&fb=1' if query else f'{prefix}{leaf}?fb=1'),
        ]:
            mut = dict(last)
            mut['path'] = new_path
            emit(tag, steps[:-1] + [mut])

        if isinstance(last.get('headers'), dict) and last['headers']:
            for hkey, hval in last['headers'].items():
                if hkey.lower() in SKIP_MUTATE_HEADERS:
                    continue
                if hval.startswith('/'):
                    mut = dict(last)
                    hdrs = dict(last['headers'])
                    hdrs[hkey] = 'http://localhost' + hval
                    mut['headers'] = hdrs
                    emit('uri-local', steps[:-1] + [mut])
    return derived


def derive_focused_benign_variants(
    parent_items: list[dict[str, Any]],
    seen_keys: set[tuple],
    budget: int,
) -> list[dict[str, Any]]:
    """Feedback Round 2: generate extra benign variants around seeds that exercised the hook."""
    derived: list[dict[str, Any]] = []
    if budget <= 0:
        return derived

    def emit(tag: str, steps: list[dict[str, Any]]) -> None:
        if len(derived) >= budget:
            return
        norm = [normalize_step(s) for s in steps]
        key = steps_key(norm)
        if key in seen_keys:
            return
        seen_keys.add(key)
        derived.append({
            'id': f'benign-fb-{len(derived):02d}-{tag}',
            'kind': 'benign',
            'strategy': f'feedback-{tag}',
            'steps': norm,
        })

    for parent in parent_items:
        if len(derived) >= budget:
            break
        steps = parent.get('steps') or []
        if not steps:
            continue
        base = dict(steps[0])
        prefix, leaf, query = _split_path(base['path'])
        if base['method'] == 'GET':
            for idx, qv in enumerate(('ok1', 'normal_value', '12345')):
                mut = dict(base)
                q_str = f'{query}&f={qv}' if query else f'f={qv}'
                mut['path'] = f'{prefix}{leaf}?{q_str}'
                emit(f'q{idx}', [mut])
            mut_h = dict(base)
            hdrs = dict(base.get('headers') or {}) if isinstance(base.get('headers'), dict) else {}
            hdrs['X-VG-Probe'] = 'benign'
            mut_h['headers'] = hdrs
            emit('hdr', [mut_h])
        elif base['method'] == 'COPY' and isinstance(base.get('headers'), dict) and 'Destination' in base['headers']:
            dest = base['headers']['Destination']
            for idx, suffix in enumerate(('.fb1', '.fb2', '.fb3')):
                mut = dict(base)
                hdrs = dict(base['headers'])
                hdrs['Destination'] = (dest + f'fb{idx}.txt') if dest.endswith('/') else (dest + suffix)
                mut['headers'] = hdrs
                emit(f'dav{idx}', [mut])
    return derived

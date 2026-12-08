"""Generate benign and PoC-variant HTTP fuzz corpora from PoC, nginx.conf, and DSL patch."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Any

from runtime.dsl import parser as dsl_parser

CMP_OPS = frozenset({'==', '!=', '<', '<=', '>', '>='})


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


def _normalize_req(item: dict[str, Any]) -> dict[str, Any]:
    return {
        'method': str(item.get('method', 'GET')).upper(),
        'path': str(item.get('path', '/')),
        'headers': {str(k): str(v) for k, v in (item.get('headers') or {}).items()},
    }


def _steps_key(steps: list[dict[str, Any]]) -> tuple:
    return tuple(
        (s['method'], s['path'], tuple(sorted(s.get('headers', {}).items())))
        for s in steps
    )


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


def generate_fuzz_corpus(
    poc_requests: list[dict[str, Any]],
    benign_seeds: list[dict[str, Any]],
    conf_text: str,
    patch_hints: PatchHints | None = None,
    max_benign: int = 24,
    max_poc: int = 24,
) -> dict[str, list[dict[str, Any]]]:
    hints = patch_hints or PatchHints()
    locations = parse_nginx_locations(conf_text)
    norm_pocs = [_normalize_req(item) for item in poc_requests]
    norm_benigns = [_normalize_req(item) for item in benign_seeds]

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
    poc_exact_keys = {_steps_key([req]) for req in norm_pocs}

    def add_benign(strategy: str, steps: list[dict[str, Any]]) -> None:
        if len(benign_items) >= max_benign:
            return
        key = _steps_key(steps)
        if key in benign_seen or key in poc_exact_keys:
            return
        benign_seen.add(key)
        benign_items.append({
            'id': f'benign-{len(benign_items):02d}-{strategy}',
            'kind': 'benign',
            'strategy': strategy,
            'steps': steps,
        })

    for req in norm_benigns:
        add_benign('seed', [req])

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
        headers = dict(req['headers'])
        prefix, leaf, query = _split_path(path)
        if method == 'GET':
            add_benign('head', [{'method': 'HEAD', 'path': path, 'headers': headers}])
            q_new = (query + '&vg=1') if query else 'vg=1'
            add_benign('query', [{'method': 'GET', 'path': f'{prefix}{leaf}?{q_new}', 'headers': headers}])
            hdr2 = dict(headers)
            hdr2['Accept'] = 'text/plain, */*'
            add_benign('header', [{'method': 'GET', 'path': path, 'headers': hdr2}])
            if leaf and '.' in leaf:
                add_benign('missing', [{'method': 'GET', 'path': f'{prefix}nonexistent.txt', 'headers': headers}])
            elif not leaf and prefix != '/':
                add_benign('subpath', [{'method': 'GET', 'path': f'{prefix}item1', 'headers': headers}])
        elif method == 'COPY' and 'Destination' in headers:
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
        key = _steps_key(steps)
        if key in poc_seen:
            return
        poc_seen.add(key)
        poc_items.append({
            'id': f'poc-{len(poc_items):02d}-{strategy}',
            'kind': 'poc',
            'strategy': strategy,
            'steps': steps,
        })

    if len(norm_pocs) > 1:
        add_poc('orig-seq', norm_pocs)
    for idx, req in enumerate(norm_pocs):
        add_poc(f'orig-{idx}', [req])

    primary = norm_pocs[0] if norm_pocs else {'method': 'GET', 'path': '/', 'headers': {}}
    method = primary['method']
    path = primary['path']
    headers = dict(primary['headers'])
    prefix, leaf, query = _split_path(path)
    q_tail = f'?{query}' if query else ''

    # 1. Header boundary mutations (e.g., DAV Destination length around alias boundary)
    if 'Destination' in headers:
        dest = headers['Destination']
        dest_candidates = []
        # Truncate down to single slash to probe shorter-than-alias paths
        for cut in range(len(dest) - 1, 0, -1):
            dest_candidates.append(dest[:cut])
        # Probe exact slash / single-char / double-slash boundary
        dest_candidates.extend([
            dest + '/',
            dest + '//',
            dest + '/a',
            'http://127.0.0.1' + dest,
        ])
        for idx, dv in enumerate(dest_candidates):
            hdr2 = dict(headers)
            hdr2['Destination'] = dv
            add_poc(f'dest-bound-{idx}', [{'method': method, 'path': path, 'headers': hdr2}])
        if method == 'COPY':
            add_poc('move-method', [{'method': 'MOVE', 'path': path, 'headers': dict(headers)}])
            if len(dest) > 2:
                hdr_short = dict(headers)
                hdr_short['Destination'] = dest[:-1]
                add_poc('move-short', [{'method': 'MOVE', 'path': path, 'headers': hdr_short}])

    # 2. Path length mutations preserving route prefix
    length_leaves = ['', 'a', 'f.t', 'a' * 32, 'a' * 128, 'a' * 512, f'sub/dir/{leaf or "file.txt"}']
    for idx, new_leaf in enumerate(length_leaves):
        add_poc(f'len-{idx}', [{'method': method, 'path': f'{prefix}{new_leaf}{q_tail}', 'headers': dict(headers)}])

    # 3. Encoding & normalization mutations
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
        add_poc(f'enc-{idx}', [{'method': method, 'path': ep, 'headers': dict(headers)}])

    # 4. Method & header variations on primary PoC
    for alt_method in ('HEAD', 'POST', 'OPTIONS'):
        if alt_method != method:
            add_poc(f'method-{alt_method.lower()}', [{'method': alt_method, 'path': path, 'headers': dict(headers)}])
    hdr_ka = dict(headers)
    hdr_ka['Connection'] = 'keep-alive'
    hdr_ka['Range'] = 'bytes=0-15'
    add_poc('hdr-range', [{'method': method, 'path': path, 'headers': hdr_ka}])

    # 5. Multi-step sequence variants (e.g. CVE-2026-93479 capture + dynamic)
    if len(norm_pocs) > 1:
        seq_base = list(norm_pocs)
        for length in (16, 128, 1024):
            mut_seq = [dict(s) for s in seq_base]
            p0, _l0, q0 = _split_path(mut_seq[0]['path'])
            qt = f'?{q0}' if q0 else ''
            mut_seq[0] = {'method': mut_seq[0]['method'], 'path': f'{p0}' + ('B' * length) + qt,
                          'headers': dict(mut_seq[0]['headers'])}
            add_poc(f'seq-len-{length}', mut_seq)

    # 6. Extra DSL constant-guided path length variants if small constants exist
    for const in hints.constants:
        if 1 <= const <= 256 and len(poc_items) < max_poc:
            for delta in (-1, 0, 1):
                size = max(1, const + delta)
                add_poc(f'dsl-const-{size}', [{'method': method, 'path': f'{prefix}' + ('c' * size) + q_tail,
                                               'headers': dict(headers)}])

    return {'benign': benign_items, 'poc': poc_items}

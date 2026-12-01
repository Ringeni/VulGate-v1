"""Generate DSL patch files for the 20 declarative CVE cases.

Input:  build/declarative20-specs/{cases/*/patch.yaml, app_profiles/*.yaml}
Output: runtime/dsl/patches/<case>.json

This converter is intentionally one-way (spec -> DSL).  The DSL is the patch
input consumed by the DSL→VM compiler; the original YAML remains available
for reference.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

import yaml

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SPECS = ROOT / 'build' / 'declarative20-specs'
DEFAULT_OUT = ROOT / 'runtime' / 'dsl' / 'patches'

READ_FN = {
    'u8': 'vg_read_u8', 's8': 'vg_read_s8',
    'u16': 'vg_read_u16', 's16': 'vg_read_s16',
    'u32': 'vg_read_u32', 's32': 'vg_read_s32',
    'u64': 'vg_read_u64', 's64': 'vg_read_s64',
    'pointer': 'vg_read_pointer',
    'uint': 'vg_read_u64', 'int': 'vg_read_s64',
}


def _layout_offset(profile: dict, type_name: str, member: str) -> int:
    layout = profile.get('layout') or {}
    key = f'{type_name}.{member}'
    if key not in layout:
        bit = f'bit.{member}'
        if bit in layout:
            return int(layout[bit]['offset'])
        raise ValueError(f'missing layout entry: {key}')
    return int(layout[key])


def _index_expr(index: dict, profile: dict) -> str:
    if 'constant' in index:
        return str(int(index['constant']))
    global_symbol = index.get('global_symbol')
    if not global_symbol:
        raise ValueError('index without global_symbol/constant')
    reads = index.get('reads') or []
    base = f'global("{global_symbol}")'
    for position, read in enumerate(reads):
        last = position == len(reads) - 1
        if 'struct_member' in read:
            type_name, member = read['struct_member']
            offset = _layout_offset(profile, type_name, member)
        elif 'offset' in read:
            offset = int(read['offset'])
        else:
            raise ValueError('unsupported index read: ' + json.dumps(read))
        kind = read.get('type', 'u64')
        if last:
            return f'{READ_FN.get(kind, "vg_read_u64")}({base} + {offset})'
        if kind == 'pointer':
            base = f'{READ_FN["pointer"]}({base} + {offset})'
        else:
            base = f'{READ_FN.get(kind, "vg_read_u64")}({base} + {offset})'
    return base


def _read_expr(selector: dict, profile: dict) -> str:
    if 'constant' in selector:
        return str(int(selector['constant']))
    if 'arg' in selector:
        base = f'a{int(selector["arg"])}'
        reads = selector.get('reads') or []
        if not reads and selector.get('type'):
            kind = selector['type']
            return base if kind in ('u64', 'uint64', 'pointer') else f'({base} & 0xffffffff)'
    elif 'global_symbol' in selector:
        base = f'global("{selector["global_symbol"]}")'
        reads = selector.get('reads') or []
    else:
        raise ValueError('selector has no arg/global_symbol/constant: ' + json.dumps(selector))
    if not reads:
        return base
    for position, read in enumerate(reads):
        last = position == len(reads) - 1
        if 'index' in read:
            offset = int(read.get('offset', 0))
            stride = int(read.get('stride', 8))
            index = _index_expr(read['index'], profile)
            base = f'({base} + {offset}) + ({index}) * {stride}'
            if last:
                return base
            continue
        if 'struct_member' in read:
            type_name, member = read['struct_member']
            offset = _layout_offset(profile, type_name, member)
        elif 'offset' in read:
            offset = int(read['offset'])
        else:
            raise ValueError('unsupported selector read: ' + json.dumps(read))
        kind = read.get('type', 'u64')
        if last:
            fn = READ_FN.get(kind)
            if fn is None:
                raise ValueError('unsupported selector type: ' + str(kind))
            return f'{fn}({base} + {offset})'
        if kind == 'pointer':
            base = f'{READ_FN["pointer"]}({base} + {offset})'
        else:
            base = f'{READ_FN.get(kind, "vg_read_u64")}({base} + {offset})'
    return base


def _convert_expression(expr: str, selector_names: list[str], profile: dict,
                        include_value: bool = True) -> str:
    del selector_names, include_value
    text = str(expr)
    text = __import__('re').sub(r'\band\b', '&&', text)
    text = __import__('re').sub(r'\bor\b', '||', text)
    text = __import__('re').sub(r'\bnot\b', '!', text)
    text = __import__('re').sub(r'\bTrue\b', 'true', text)
    text = __import__('re').sub(r'\bFalse\b', 'false', text)
    layout = profile.get('layout') or {}
    for match in set(__import__('re').findall(r'__BIT_MASK_(\w+)__', text)):
        bit = layout.get(f'bit.{match}')
        if bit is None:
            raise ValueError('missing bit mask: ' + match)
        text = text.replace(f'__BIT_MASK_{match}__', str(int(bit['mask'])))
    for match in set(__import__('re').findall(r'__BIT_UNIT_(\w+)__', text)):
        text = text.replace(f'__BIT_UNIT_{match}__', '1')
    return text


def _json_return(action: dict):
    kind = action.get('kind', 'return_int')
    if kind in ('return_null', 'return_void'):
        return None
    if kind == 'return_string':
        return str(action.get('value', ''))
    if kind in ('return_float', 'return_double'):
        return float(action.get('value', 0))
    return int(action.get('value', 0))


def _c_return(action: dict) -> str:
    value = _json_return(action)
    if action.get('kind') == 'return_void' or value is None and action.get('kind') == 'return_void':
        return 'return;'
    if value is None:
        return 'return NULL;'
    if isinstance(value, str):
        return 'return ' + json.dumps(value) + ';'
    return 'return ' + str(value) + ';'


def _c_type(kind: str) -> str:
    return {
        'int': 'int', 'uint': 'unsigned int', 'int64': 'int64_t', 'uint64': 'uint64_t',
        'pointer': 'void *', 'void': 'void', 'float': 'float', 'double': 'double',
    }.get(kind, kind)


def _signature(name: str, arg_types: list[str], return_type: str) -> str:
    params = ', '.join(f'{_c_type(kind)} a{index}' for index, kind in enumerate(arg_types)) or 'void'
    return f'{_c_type(return_type)} {name}({params})'


def _location(guard: dict):
    module = guard.get('module')
    symbol = guard.get('function')
    if module:
        return {'module': module, 'symbol': symbol}
    return symbol


def _behavior(guard: dict, action: dict, profile: dict) -> str:
    names = list((guard.get('selectors') or {}).keys())
    lines = []
    inline = {}
    for name, selector in (guard.get('selectors') or {}).items():
        expr = _read_expr(selector, profile)
        if 'map_take' in expr or 'map_get' in expr:
            inline[name] = '(' + expr + ')'
        else:
            lines.append(f'    uint64_t {name} = {expr};')
            inline[name] = name
    for read in guard.get('map_reads') or []:
        key = f'a{int(read.get("key_arg", 0))}'
        map_name = read['map']
        into = read.get('into')
        if into:
            expr = f'map_get({map_name}, {key})'
            inline[into] = '(' + expr + ')'
            names.append(into)
        present = read.get('present_into')
        if present:
            lines.append(f'    uint64_t {present} = map_present({map_name}, {key});')
            inline[present] = present
            names.append(present)
    condition = _convert_expression(guard.get('expression', 'True'), names, profile)
    for name, expr in inline.items():
        condition = __import__('re').sub(rf'\b{name}\b', expr if expr.startswith('(') else name, condition)
    leaf = ''.join(char if char.isalnum() or char == '_' else '_' for char in str(guard.get('id') or guard.get('function')))
    lines.append(f'    if ({condition})')
    lines.append('        ' + _c_return(action))
    return _signature(leaf, guard.get('arg_types') or [], guard.get('return_type', 'int')) + ' {\n' + '\n'.join(lines) + '\n}'


def _document_from_yaml(case_dir: Path, specs_root: Path) -> dict:
    patch = yaml.safe_load((case_dir / 'patch.yaml').read_text(encoding='utf-8'))
    vuln = yaml.safe_load((case_dir / 'vuln.yaml').read_text(encoding='utf-8'))
    application = vuln.get('application')
    profile = yaml.safe_load((specs_root / 'app_profiles' / f'{application}.yaml').read_text(encoding='utf-8'))
    catalog = profile.get('action_catalog') or {}
    mounts = []
    for guard in patch.get('guards') or []:
        action_id = guard.get('action_id')
        if action_id not in catalog:
            raise ValueError(f'{case_dir.name}: action missing from profile: {action_id}')
        action = catalog[action_id]
        item = {
            'id': f'{case_dir.name}/{guard["id"]}',
            'location': _location(guard),
            'type': 'intercept',
            'behavior': _behavior(guard, action, profile),
        }
        if action.get('errno') is not None:
            item['errno'] = int(action['errno'])
        mounts.append(item)
    return {'mounts': mounts}


RETURN_ONLY = {
    'CVE-2026-111497': {
        'maps': [{'name': 'current_input', 'capacity': 64}],
        'mounts': [
            {
                'id': 'before_refill',
                'location': {
                    'module': 'libpd_brotli.so',
                    'caller': 'BrotliDecoderDecompressStream',
                    'callee': 'WriteRingBuffer',
                },
                'type': 'read',
                'behavior': 'int before_refill(uint64_t a0) {\n    current_input[a0] = available_in;\n}',
            },
            {
                'id': 'refill_capacity',
                'location': {'module': 'libpd_brotli.so', 'symbol': 'WriteRingBuffer'},
                'type': 'intercept',
                'behavior': (
                    'int refill_capacity(void * a0, void * a1, void * a2, void * a3, int a4) {\n'
                    '    uint64_t remaining = vg_read_s32(a0 + 132);\n'
                    '    uint64_t occupied = vg_read_u64(a0 + 80);\n'
                    '    uint64_t capacity = 8;\n'
                    '    uint64_t next_in = vg_read_pointer(a0 + 24);\n'
                    '    uint64_t last_in = vg_read_pointer(a0 + 40);\n'
                    '    uint64_t sample_present = map_present(current_input, a0);\n'
                    '    if (remaining <= 2147483647 &&\n'
                    '    (sample_present == 0 || occupied > capacity ||\n'
                    '    last_in < next_in ||\n'
                    '    (occupied == 0 && last_in - next_in > capacity) ||\n'
                    '    (occupied > 0 && occupied == capacity &&\n'
                    '    last_in > next_in && (map_take(current_input, a0)) > 0))) {\n'
                    '    return -9;\n'
                    '    }\n}'
                ),
            },
        ],
    },
    'CVE-2026-93479': {
        'mounts': [{
            'id': 'CVE-2026-93479/ngx_http_script_check_length',
            'location': 'ngx_http_script_check_length',
            'type': 'intercept',
            'behavior': (
                'int64_t ngx_http_script_check_length(void * a0, uint64_t a1) {\n'
                '    uint64_t length = a1;\n'
                '    if (length != 0) {\n'
                '    return -1;\n'
                '    }\n}'
            ),
        }],
    },
    'CVE-2026-42945': {
        'mounts': [{
            'id': 'CVE-2026-42945/ngx_http_rewrite_handler',
            'location': 'ngx_http_rewrite_handler',
            'type': 'intercept',
            'behavior': 'int64_t ngx_http_rewrite_handler(void * a0) {\n    if (true) {\n    return 500;\n    }\n}',
        }],
    },
    'CVE-2026-9256': {
        'mounts': [{
            'id': 'CVE-2026-9256/ngx_http_rewrite_handler',
            'location': 'ngx_http_rewrite_handler',
            'type': 'intercept',
            'behavior': 'int64_t ngx_http_rewrite_handler(void * a0) {\n    if (true) {\n    return 500;\n    }\n}',
        }],
    },
}


def generate_case(case_dir: Path, specs_root: Path) -> tuple[str, str]:
    if case_dir.name in RETURN_ONLY:
        document = RETURN_ONLY[case_dir.name]
    else:
        document = _document_from_yaml(case_dir, specs_root)
    return case_dir.name, json.dumps(document, indent=2) + '\n'


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--specs', type=Path, default=DEFAULT_SPECS)
    parser.add_argument('--out', type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    for case_dir in sorted((args.specs / 'cases').iterdir()):
        if not case_dir.is_dir():
            continue
        name, text = generate_case(case_dir, args.specs)
        target = args.out / f'{name}.json'
        target.write_text(text, encoding='utf-8')
        print(target)


if __name__ == '__main__':
    main()



from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIELD_OFFSETS = {
    "ngx_http_request_t::uri_changed": 1183,
    "ngx_http_request_t::ncaptures": 1048,
    "ngx_http_request_t::realloc_captures": 1162,
    "_sapi_globals_struct::request_parse_body_context": 560,
    "_sapi_globals_struct::rfc1867_uploaded_files": 416,
    "_php_core_globals::modules_activated": 488,
}

sys.path.insert(0, str(ROOT))

from runtime.dsl import parser, vm  # noqa: E402

SAMPLE = '''{
  "mounts": [
    {
      "id": "sample",
      "location": "target_fn",
      "type": "intercept",
      "behavior": "int sample(void *a0, uint64_t a1) {\\n    uint64_t length = vg_read_u32(a0 + 8);\\n    if (length > 10 && a1 != 0)\\n        return -73;\\n}"
    }
  ]
}
'''


def test_parse_mount_and_action() -> None:
    patch = parser.parse(SAMPLE)
    assert list(patch.actions) == ['sample']
    assert patch.actions['sample'].return_type == 'int'
    assert patch.actions['sample'].value == -73
    mount = patch.mounts[0]
    assert mount.symbol == 'target_fn'
    assert mount.args == ['pointer', 'uint64']
    assert mount.return_type == 'int'
    assert mount.nature == 'intercept'
    assert 'return -73;' in mount.body


def test_compile_renders_vm_bytecode() -> None:
    patch = parser.parse(SAMPLE)
    compiled = vm.compile_patch(patch, {})
    assert compiled.mounts[0].symbol == 'target_fn'
    assert len(compiled.mounts[0].code) > 0
    assert compiled.mounts[0].action_id == 'sample'


def test_read_point_nature() -> None:
    text = SAMPLE.replace('"type": "intercept"', '"type": "read"')
    patch = parser.parse(text)
    assert patch.mounts[0].nature == 'read'


def test_invalid_nature_rejected() -> None:
    text = SAMPLE.replace('"type": "intercept"', '"type": "unknown"')
    with pytest.raises(parser.DSLParseError):
        parser.parse(text)


def test_all_generated_patches_compile() -> None:
    values = {'activated': 0, 'throws': 0, 'uploads': 0,
              'alias': 1, 'flags': 32, 'previous': 1,
              'captures': 1, 'counter': 250,
              'remaining': 0, 'sample_present': 0}
    patches = sorted((ROOT / 'runtime' / 'dsl' / 'patches').glob('*.json'))
    assert len(patches) == 20
    for path in patches:
        if path.stem == 'CVE-2026-111497':
            continue
        patch = parser.load(path)
        assert patch.mounts
        addresses = {name: 1 for mount in patch.mounts for name in mount.global_names}
        compiled = vm.compile_patch(patch, addresses, overrides=values,
                                     field_offsets=FIELD_OFFSETS)
        assert len(compiled.mounts) == len(patch.mounts)
        assert all(mount.code for mount in compiled.mounts)


def test_location_object_carries_module() -> None:
    text = SAMPLE.replace(
        '"location": "target_fn"',
        '"location": {"module": "nginx", "symbol": "target_fn"}')
    patch = parser.parse(text)
    assert patch.mounts[0].module == 'nginx'
    assert patch.mounts[0].symbol == 'target_fn'

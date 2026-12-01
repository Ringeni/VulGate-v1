from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from runtime.dsl import parser, vm  # noqa: E402

SAMPLE = '''{
  "mounts": [
    {
      "id": "sample",
      "location": "target_fn",
      "type": "intercept",
      "behavior": "int sample(void *a0, uint64_t a1) {\\n    uint64_t length = vg_read_u32(a0 + 8);\\n    if (length > 10)\\n        return -73;\\n}"
    }
  ]
}
'''


def test_compile_sample_to_vm() -> None:
    patch = parser.parse(SAMPLE)
    compiled = vm.compile_patch(patch, overrides={'length': 11})
    assert compiled.mounts[0].code
    assert len(compiled.mounts[0].code) % 8 == 0
    # last two instructions are mov r0, (0|1); exit
    assert compiled.mounts[0].code[-8] == 0x95


def test_generated_patches_compile_with_overrides() -> None:
    values = {'activated': 0, 'throws': 0, 'uploads': 0,
              'alias': 1, 'flags': 32, 'previous': 1,
              'captures': 1, 'counter': 250,
              'remaining': 0, 'sample_present': 0}
    for path in sorted((ROOT / 'runtime' / 'dsl' / 'patches').glob('*.json')):
        if path.stem == 'CVE-2026-111497':
            continue
        patch = parser.load(path)
        addresses = {name: 1 for mount in patch.mounts for name in mount.global_names}
        compiled = vm.compile_patch(patch, addresses, overrides=values)
        assert compiled.mounts
        assert all(mount.code for mount in compiled.mounts)


def test_map_observer_compiles() -> None:
    path = ROOT / 'tests' / 'workloads' / 'dsl' / 'map_demo.json'
    patch = parser.load(path)
    compiled = vm.compile_patch(patch, {})
    assert [mount.nature for mount in compiled.mounts] == ['read', 'intercept']
    assert compiled.maps and compiled.maps[0]['id'] == 'limits'
    assert compiled.maps[0]['keys'] == {
        '0': 'very_long_variable_name_for_map_key',
    }
    assert compiled.mounts[0].action_id is None
    assert compiled.mounts[1].action_id == 'check_limit'




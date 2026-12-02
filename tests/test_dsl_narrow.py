"""The narrowed patches must stay loadable and compilable."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from runtime.dsl import parser, vm  # noqa: E402

NARROW = ROOT / 'runtime' / 'dsl' / 'patches_narrow'

GLOBALS = {'ps_globals': 0x1000}

FIELD_OFFSETS = {
    'zend_ps_globals::rfc1867_progress': 392,
    'php_session_rfc1867_progress::key': 16,
    'request_rec::hostname': 80,
    'BrotliDecoderStateStruct::num_block_types': 312,
}


def test_narrow_patches_compile() -> None:
    paths = sorted(NARROW.glob('*.json'))
    assert paths, 'no narrowed patches found'
    for path in paths:
        patch = parser.load(path)
        compiled = vm.compile_patch(patch, dict(GLOBALS), field_offsets=dict(FIELD_OFFSETS))
        assert compiled.mounts
        assert all(mount.code for mount in compiled.mounts), path.name

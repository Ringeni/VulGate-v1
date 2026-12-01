"""DWARF field resolution: nested member paths and clear failure modes.

These tests need a debug-info binary; point VULGATE_DWARF_FIXTURES at a JSON map
of {"label": "/path/to/binary"} or rely on the default lab paths. They skip
when the artifact is absent (e.g. on Windows).
"""
import json
import os
from pathlib import Path

import pytest

pytest.importorskip('elftools')

from runtime.dsl import dwarf_types  # noqa: E402

DEFAULTS = {
    'brotli': '/kyz/VulGate-verification/build/postdeploy-brotli/baseline/libpd_brotli.so',
    'nginx': '/tmp/vulgate-benchmark20-20261112/nginx-1.29.6/objs/nginx',
}


def _fixtures():
    raw = os.environ.get('VULGATE_DWARF_FIXTURES')
    mapping = dict(DEFAULTS)
    if raw:
        mapping.update(json.loads(raw))
    return {label: Path(path) for label, path in mapping.items() if Path(path).is_file()}


def _binary(label):
    fixtures = _fixtures()
    if label not in fixtures:
        pytest.skip('debug-info fixture %r is not available' % label)
    return fixtures[label]


@pytest.mark.parametrize('struct,member,expected', [
    ('BrotliDecoderStateStruct', 'ringbuffer', 136),
    ('BrotliDecoderStateStruct', 'partial_pos_out', 432),
    ('BrotliDecoderStateStruct', 'br.val_', 8),
    ('BrotliDecoderStateStruct', 'br.bit_pos_', 16),
    ('BrotliDecoderStateStruct', 'br.next_in', 24),
    ('BrotliDecoderStateStruct', 'br.guard_in', 32),
    ('BrotliDecoderStateStruct', 'br.last_in', 40),
])
def test_nested_member_paths(struct, member, expected):
    assert dwarf_types.member_offset(_binary('brotli'), struct, member) == expected


def test_typedef_names_resolve_to_their_struct():
    binary = _binary('nginx')
    assert dwarf_types.member_offset(binary, 'ngx_http_request_t', 'uri.len') == 856
    assert dwarf_types.member_offset(binary, 'ngx_http_request_t', 'uri.data') == 864
    assert dwarf_types.member_offset(binary, 'ngx_http_request_t',
                                     'headers_in.destination') == 344
    assert dwarf_types.member_offset(binary, 'ngx_http_core_loc_conf_t', 'alias') == 96


def test_pointer_member_ends_the_path_with_a_clear_error():
    binary = _binary('brotli')
    with pytest.raises(dwarf_types.ResolveError, match='not a struct/union'):
        dwarf_types.member_offset(binary, 'BrotliDecoderStateStruct', 'ringbuffer.data')


def test_unknown_member_and_struct_are_rejected():
    binary = _binary('brotli')
    with pytest.raises(dwarf_types.ResolveError, match='no member'):
        dwarf_types.member_offset(binary, 'BrotliDecoderStateStruct', 'nope')
    with pytest.raises(dwarf_types.ResolveError, match='struct not found'):
        dwarf_types.member_offset(binary, 'NoSuchStruct', 'x')

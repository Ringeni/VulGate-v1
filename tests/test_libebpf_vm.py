from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TEST_VALUES = {
    'CVE-2026-109618': {'activated': 0, 'throws': 0, 'uploads': 0},
    'CVE-2026-111497': {'remaining': 0, 'sample_present': 0, 'occupied': 0,
                        'capacity': 8, 'next_in': 0, 'last_in': 0, 'available_in': 0},
    'CVE-2026-15176': {'alias': 1, 'flags': 8},
    'CVE-2026-47360': {'previous': 1},
    'CVE-2026-60005': {'captures': 1, 'flags': 32},
    'CVE-2026-97205': {'counter': 250},
}

sys.path.insert(0, str(ROOT))

from runtime.dsl import parser, vm  # noqa: E402
from runtime.frida.build import libebpf_objects  # noqa: E402


def _cc() -> str:
    found = shutil.which('gcc') or shutil.which('cc')
    if found:
        return found
    windows = Path('C:/msys64/mingw64/bin/gcc.exe')
    if windows.exists():
        return str(windows)
    raise RuntimeError('gcc is required to execute the libebpf VM')


def _harness(directory: Path) -> Path:
    cc = _cc()
    binary = directory / 'libebpf_vm_check'
    objects = libebpf_objects(cc, directory)
    command = [cc, '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-O2', '-g',
               '-I', str(ROOT / 'runtime'),
               '-I', str(ROOT / 'third_party' / 'libebpf' / 'include'),
               str(ROOT / 'tests' / 'libebpf_vm_check.c'),
               str(ROOT / 'runtime' / 'vm.c'),
               *objects, '-o', str(binary)]
    subprocess.run(command, check=True)
    return binary


def _decision(binary: Path, code: bytes, directory: Path, name: str,
              map_count: int = 0, capacity: int = 0, args: list[int] | None = None) -> int:
    path = directory / (name + '.bin')
    path.write_bytes(code)
    command = [str(binary), 'exec', str(path), str(map_count), str(capacity)]
    command.extend(str(item) for item in (args or []))
    result = subprocess.run(command, check=True, capture_output=True, text=True)
    return int(result.stdout.strip())


def test_libebpf_vm_self_and_patches() -> None:
    with tempfile.TemporaryDirectory(prefix='libebpf-vm-') as raw:
        directory = Path(raw)
        binary = _harness(directory)
        subprocess.run([str(binary), 'self'], check=True)
        patch = parser.load(ROOT / 'tests' / 'workloads' / 'dsl' / 'loop_demo.json')
        compiled = vm.compile_patch(patch, {})
        observe = directory / 'observe.bin'
        check = directory / 'check.bin'
        observe.write_bytes(compiled.mounts[0].code)
        check.write_bytes(compiled.mounts[1].code)
        paired = subprocess.run(
            [str(binary), 'pair', '16', str(observe), str(check)],
            check=True, capture_output=True, text=True)
        first, second, value, count = paired.stdout.split()
        assert (first, second, value, count) == ('0', '1', '1', '4'), paired.stdout
        overrides = {'activated': 0, 'throws': 0, 'uploads': 0,
                     'alias': 1, 'flags': 32, 'previous': 1,
                     'captures': 1, 'counter': 250,
                     'remaining': 0, 'sample_present': 0, 'occupied': 0,
                     'capacity': 8, 'next_in': 0, 'last_in': 0, 'available_in': 0}
        for path in sorted((ROOT / 'runtime' / 'dsl' / 'patches').glob('*.json')):
            spec = parser.load(path)
            try:
                built = vm.compile_patch(
                    spec, {}, overrides={**overrides, **TEST_VALUES.get(path.stem, {})})
            except vm.ExprError as exc:
                if 'not resolved' not in str(exc):
                    raise
                continue
            for mount in built.mounts:
                decision = _decision(
                    binary, mount.code, directory,
                    (path.stem + '-' + mount.id).replace('/', '-').replace('\\', '-'),
                    map_count=len(built.maps),
                    capacity=max((int(item['capacity']) for item in built.maps), default=0))
                assert decision in (0, 1, 2), (path.name, mount.id, decision)

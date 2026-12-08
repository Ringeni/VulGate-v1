"""CLI entry point for dual-process PoC + patch functional fuzzing."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import traceback

from .runner import fuzz_benchmark_case, fuzz_live_target

REPO_ROOT = Path(__file__).resolve().parents[2]


def _print_summary(reports: list[dict]) -> None:
    print('\n========== Post-Patch Auto-Fuzz Summary (Dual-Process P0 vs P1) ==========')
    print(f'  {"case":<18} {"benign_damaged":<20} {"vuln_still_present":<20} detail')
    print('  ' + '-' * 84)
    for item in reports:
        dmg = f"{item['benign_damaged']}/{item['benign_total']} ({item['benign_damaged_pct']:.1f}%)"
        if item['vuln_still_present']:
            reasons = sorted({f['reason'] for f in item.get('vuln_findings') or []})
            vuln_str = 'YES (' + ','.join(reasons) + ')'
        else:
            vuln_str = 'NO'
        detail = (
            f"poc={item['poc_total']} "
            f"p0_crash={item['poc_p0_crashed']} "
            f"p1_block={item['poc_p1_blocked']}"
        )
        print(f"  {item['case_id']:<18} {dmg:<20} {vuln_str:<20} {detail}")


def main() -> int:
    ap = argparse.ArgumentParser(description='Dual-process PoC + patch functional fuzzer')
    ap.add_argument('--out', type=Path, required=True, help='Output directory for fuzz report & temp roots')

    # Benchmark mode (tests/benchmark/manifest.json)
    ap.add_argument('--manifest', type=Path,
                    default=REPO_ROOT / 'tests' / 'benchmark' / 'manifest.json')
    ap.add_argument('--patch-tree', type=Path, default=REPO_ROOT)
    ap.add_argument('--bridge', type=Path, default=REPO_ROOT / 'build' / 'frida-vm')
    ap.add_argument('--case', action='append', default=[], help='Filter CVE id(s) from manifest')
    ap.add_argument('--patch', type=Path, help='Override patch JSON path (for single case or live mode)')

    # Live already-patched process mode (for demo/CVE-2026-15176/run.sh)
    ap.add_argument('--live-port', type=int, default=0)
    ap.add_argument('--live-pid', type=int, default=0)
    ap.add_argument('--live-root', type=Path)
    ap.add_argument('--status-port', type=int, default=0)
    ap.add_argument('--binary', type=Path)
    ap.add_argument('--conf', type=Path)
    ap.add_argument('--poc-method', default='GET')
    ap.add_argument('--poc-path', default='')
    ap.add_argument('--benign-path', action='append', default=[])
    ap.add_argument('--case-id', default='live-case')

    # Budget & timing
    ap.add_argument('--max-benign', type=int, default=24)
    ap.add_argument('--max-poc', type=int, default=24)
    ap.add_argument('--timeout', type=float, default=1.5)
    args = ap.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    reports: list[dict] = []

    if args.live_port and args.live_pid:
        if not (args.binary and args.conf and args.live_root and args.patch and args.poc_path):
            ap.error('live mode requires --binary, --conf, --live-root, --patch, and --poc-path')
        poc_reqs = [{'method': args.poc_method, 'path': args.poc_path, 'headers': {}}]
        benign_reqs = [{'method': 'GET', 'path': p, 'headers': {}} for p in args.benign_path]
        report = fuzz_live_target(
            case_id=args.case_id,
            live_port=args.live_port,
            live_pid=args.live_pid,
            live_root=args.live_root,
            conf_path=args.conf,
            binary=args.binary,
            patch_path=args.patch,
            poc_requests=poc_reqs,
            benign_seeds=benign_reqs,
            out_dir=args.out,
            status_port=args.status_port,
            max_benign=args.max_benign,
            max_poc=args.max_poc,
            timeout=args.timeout,
        )
        reports.append(report)
    else:
        cases = json.loads(args.manifest.read_text(encoding='utf-8'))['cases']
        if args.case:
            wanted = set(args.case)
            cases = [c for c in cases if c['id'] in wanted]
        if not cases:
            print('No matching benchmark cases found.', file=sys.stderr)
            return 2
        for case in cases:
            patch_path = args.patch or (args.patch_tree / 'runtime' / 'dsl' / 'patches' / f"{case['id']}.json")
            if not patch_path.is_file():
                print(f"[skip] missing patch: {patch_path}", file=sys.stderr)
                continue
            try:
                report = fuzz_benchmark_case(
                    case=case,
                    out_dir=args.out,
                    patch_path=patch_path,
                    repo=args.patch_tree,
                    bridge=args.bridge,
                    max_benign=args.max_benign,
                    max_poc=args.max_poc,
                    timeout=args.timeout,
                )
                reports.append(report)
            except Exception:
                traceback.print_exc()

    _print_summary(reports)
    out_file = args.out / 'fuzz-report.json'
    out_file.write_text(json.dumps(reports, indent=2, ensure_ascii=False), encoding='utf-8')
    print(f'\n  fuzz report: {out_file}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

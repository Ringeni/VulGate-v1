"""CLI entry point for dual-process PoC + patch functional fuzzing."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import traceback

from .mutator import load_poc_json
from .runner import fuzz_benchmark_case, fuzz_live_target

REPO_ROOT = Path(__file__).resolve().parents[2]


def _parse_headers(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in items:
        if ':' in raw:
            k, v = raw.split(':', 1)
            out[k.strip()] = v.strip()
    return out


def _print_summary(reports: list[dict]) -> None:
    print('\n========== Post-Patch Auto-Fuzz Summary (Dual-Process P0 vs P1) ==========')
    print(f'  {"case":<16} {"benign_damaged":<18} {"hook_benign_dmg":<18} {"vuln_still_present":<26} detail')
    print('  ' + '-' * 108)
    for item in reports:
        dmg = f"{item['benign_damaged']}/{item['benign_total']} ({item['benign_damaged_pct']:.1f}%)"
        htot = item.get('hook_exercised_total', 0)
        hdmg = item.get('hook_exercised_damaged', 0)
        hpct = item.get('hook_exercised_damaged_pct', 0.0)
        hook_str = f'{hdmg}/{htot} ({hpct:.1f}%)' if htot > 0 else '0/0 (unhit!)'
        if item['vuln_still_present']:
            reasons = sorted({f['reason'] for f in item.get('vuln_findings') or []})
            vuln_str = 'YES (' + ','.join(reasons) + ')'
        else:
            vuln_str = 'NO'
        detail = (
            f"poc={item['poc_total']} "
            f"p0_crash={item['poc_p0_crashed']} "
            f"p0_asan={item.get('poc_p0_asan', 0)} "
            f"p1_block={item['poc_p1_blocked']}"
        )
        print(f"  {item['case_id']:<16} {dmg:<18} {hook_str:<18} {vuln_str:<26} {detail}")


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
    ap.add_argument('--baseline-binary', type=Path,
                    help='Optional separate baseline P0 binary (e.g. ASan/UBSan-instrumented nginx)')

    # Live already-patched process mode (for demo/CVE-2026-15176/run.sh or arbitrary nginx)
    ap.add_argument('--live-port', type=int, default=0)
    ap.add_argument('--live-pid', type=int, default=0)
    ap.add_argument('--live-root', type=Path)
    ap.add_argument('--status-port', type=int, default=0)
    ap.add_argument('--binary', type=Path)
    ap.add_argument('--conf', type=Path)
    ap.add_argument('--poc-json', type=Path, help='JSON file with trigger/benign/assertions for arbitrary PoC')
    ap.add_argument('--poc-method', default='GET')
    ap.add_argument('--poc-path', default='')
    ap.add_argument('--poc-header', action='append', default=[], help='Custom PoC header "Name: Value"')
    ap.add_argument('--poc-body', default='')
    ap.add_argument('--benign-path', action='append', default=[])
    ap.add_argument('--case-id', default='live-case')

    # Step 3: optional one-shot LLM synthesis & hook-feedback control
    ap.add_argument('--llm', action='store_true', help='Enable one-shot LLM semantic seed synthesis')
    ap.add_argument('--llm-seeds', type=Path, help='Load pre-generated/cached LLM seeds JSON')
    ap.add_argument('--no-feedback', action='store_true', help='Disable Round 2 hook-feedback mutation')

    # Budget & timing
    ap.add_argument('--max-benign', type=int, default=24)
    ap.add_argument('--max-poc', type=int, default=24)
    ap.add_argument('--timeout', type=float, default=1.5)
    args = ap.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    reports: list[dict] = []
    enable_feedback = not args.no_feedback

    if args.live_port and args.live_pid:
        if not (args.binary and args.conf and args.live_root and args.patch):
            ap.error('live mode requires --binary, --conf, --live-root, and --patch')
        assertions = None
        if args.poc_json:
            loaded = load_poc_json(args.poc_json)
            poc_reqs = loaded['trigger']
            benign_reqs = loaded['benign'] + [{'method': 'GET', 'path': p, 'headers': {}} for p in args.benign_path]
            assertions = loaded.get('assertions')
            case_id = args.case_id if args.case_id != 'live-case' else loaded.get('id', 'live-case')
        else:
            if not args.poc_path:
                ap.error('live mode requires either --poc-json or --poc-path')
            req: dict = {
                'method': args.poc_method,
                'path': args.poc_path,
                'headers': _parse_headers(args.poc_header),
            }
            if args.poc_body:
                req['body'] = args.poc_body
            poc_reqs = [req]
            benign_reqs = [{'method': 'GET', 'path': p, 'headers': {}} for p in args.benign_path]
            case_id = args.case_id

        report = fuzz_live_target(
            case_id=case_id,
            live_port=args.live_port,
            live_pid=args.live_pid,
            live_root=args.live_root,
            conf_path=args.conf,
            binary=args.binary,
            patch_path=args.patch,
            poc_requests=poc_reqs,
            benign_seeds=benign_reqs,
            out_dir=args.out,
            baseline_binary=args.baseline_binary,
            status_port=args.status_port,
            max_benign=args.max_benign,
            max_poc=args.max_poc,
            timeout=args.timeout,
            use_llm=args.llm,
            llm_seeds_path=args.llm_seeds,
            enable_feedback=enable_feedback,
            assertions=assertions,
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
                    baseline_binary=args.baseline_binary,
                    max_benign=args.max_benign,
                    max_poc=args.max_poc,
                    timeout=args.timeout,
                    use_llm=args.llm,
                    llm_seeds_path=args.llm_seeds,
                    enable_feedback=enable_feedback,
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

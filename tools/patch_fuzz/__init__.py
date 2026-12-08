"""Lightweight PoC + patch driven dual-process functional fuzzer for VulGate-v1."""
from .mutator import PatchHints, extract_patch_hints, generate_fuzz_corpus, parse_nginx_locations
from .runner import evaluate_benign_step, evaluate_poc_step, fuzz_benchmark_case, fuzz_live_target

__all__ = [
    'PatchHints',
    'extract_patch_hints',
    'parse_nginx_locations',
    'generate_fuzz_corpus',
    'evaluate_benign_step',
    'evaluate_poc_step',
    'fuzz_benchmark_case',
    'fuzz_live_target',
]

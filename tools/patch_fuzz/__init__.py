"""Dual-process PoC + patch driven functional fuzzer for VulGate-v1."""
from .llm_synth import load_llm_seeds, parse_llm_seeds_json, synthesize_llm_seeds
from .mutator import (
    PatchHints,
    derive_focused_benign_variants,
    derive_focused_poc_variants,
    extract_patch_hints,
    generate_fuzz_corpus,
    load_poc_json,
    parse_nginx_locations,
)
from .runner import (
    detect_sanitizer_hit,
    evaluate_benign_step,
    evaluate_poc_step,
    fuzz_benchmark_case,
    fuzz_live_target,
)
from .transport import build_raw_http_bytes, normalize_body, send_raw_http

__all__ = [
    'PatchHints',
    'extract_patch_hints',
    'parse_nginx_locations',
    'generate_fuzz_corpus',
    'load_poc_json',
    'derive_focused_benign_variants',
    'derive_focused_poc_variants',
    'build_raw_http_bytes',
    'normalize_body',
    'send_raw_http',
    'detect_sanitizer_hit',
    'evaluate_benign_step',
    'evaluate_poc_step',
    'fuzz_benchmark_case',
    'fuzz_live_target',
    'parse_llm_seeds_json',
    'load_llm_seeds',
    'synthesize_llm_seeds',
]

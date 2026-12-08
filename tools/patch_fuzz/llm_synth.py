"""Optional one-shot LLM semantic seed synthesizer (stdlib-only, OpenAI-compatible)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
from typing import Any
import urllib.request

from .mutator import PatchHints, normalize_step

SYSTEM_PROMPT = (
    'You are a security testing assistant for Nginx hot-patches. '
    'Given an original PoC HTTP request, an installed DSL patch guard, and nginx.conf, '
    'generate concise JSON containing two lists: '
    '(1) "poc": up to 6 semantically targeted HTTP request variants likely to bypass or test edge cases of the patch guard; '
    '(2) "benign": up to 6 legitimate near-boundary HTTP requests that exercise the patched function without triggering the vulnerability. '
    'Return ONLY valid JSON with schema: '
    '{"benign": [{"strategy": "llm-...", "steps": [{"method": "GET", "path": "/...", "headers": {}, "body": ""}]}], '
    '"poc": [{"strategy": "llm-...", "steps": [{"method": "GET", "path": "/...", "headers": {}, "body": ""}]}]}.'
)


def _extract_json_block(text: str) -> str:
    stripped = text.strip()
    fence = re.search(r'```(?:json)?\s*(\{.*\})\s*```', stripped, flags=re.DOTALL)
    if fence:
        return fence.group(1)
    start = stripped.find('{')
    end = stripped.rfind('}')
    if start >= 0 and end > start:
        return stripped[start:end + 1]
    return stripped


def parse_llm_seeds_json(text: str) -> dict[str, list[dict[str, Any]]]:
    data = json.loads(_extract_json_block(text))
    if not isinstance(data, dict):
        raise ValueError('LLM response is not a JSON object')
    out: dict[str, list[dict[str, Any]]] = {'benign': [], 'poc': []}
    for bucket in ('benign', 'poc'):
        raw_list = data.get(bucket) or []
        if not isinstance(raw_list, list):
            continue
        for idx, item in enumerate(raw_list[:12]):
            if not isinstance(item, dict):
                continue
            raw_steps = item.get('steps')
            if isinstance(raw_steps, list) and raw_steps:
                steps = [normalize_step(s) for s in raw_steps if isinstance(s, dict)]
            elif 'path' in item or 'raw_bytes_b64' in item:
                steps = [normalize_step(item)]
            else:
                continue
            if not steps:
                continue
            strategy = str(item.get('strategy') or f'llm-{bucket}-{idx}')
            strategy = re.sub(r'[^A-Za-z0-9_-]+', '-', strategy)[:32] or f'llm-{idx}'
            out[bucket].append({'strategy': strategy, 'steps': steps})
    return out


def load_llm_seeds(path: Path | str) -> dict[str, list[dict[str, Any]]]:
    return parse_llm_seeds_json(Path(path).read_text(encoding='utf-8'))


def synthesize_llm_seeds(
    poc_requests: list[dict[str, Any]],
    patch_text: str,
    conf_text: str,
    hints: PatchHints | None = None,
    out_cache: Path | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    key = api_key or os.environ.get('OPENAI_API_KEY') or ''
    if not key:
        return {'benign': [], 'poc': [], 'used': False, 'error': 'OPENAI_API_KEY not set'}
    endpoint = (base_url or os.environ.get('OPENAI_BASE_URL') or 'https://api.openai.com/v1').rstrip('/')
    chosen_model = model or os.environ.get('OPENAI_MODEL') or 'gpt-4o-mini'

    user_prompt = (
        'Original PoC requests:\n'
        + json.dumps(poc_requests, indent=2)
        + '\n\nInstalled DSL Patch:\n'
        + patch_text[:4000]
        + '\n\nExtracted Patch Predicates:\n'
        + json.dumps(hints.predicates if hints else [])
        + '\n\nnginx.conf:\n'
        + conf_text[:4000]
    )
    payload = json.dumps({
        'model': chosen_model,
        'temperature': 0.2,
        'messages': [
            {'role': 'system', 'content': SYSTEM_PROMPT},
            {'role': 'user', 'content': user_prompt},
        ],
    }).encode('utf-8')
    req = urllib.request.Request(
        f'{endpoint}/chat/completions',
        data=payload,
        headers={
            'Content-Type': 'application/json',
            'Authorization': f'Bearer {key}',
        },
        method='POST',
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = json.loads(resp.read().decode('utf-8'))
        content = raw['choices'][0]['message']['content']
        parsed = parse_llm_seeds_json(content)
        result = {'benign': parsed['benign'], 'poc': parsed['poc'], 'used': True, 'model': chosen_model}
        if out_cache is not None:
            out_cache.parent.mkdir(parents=True, exist_ok=True)
            out_cache.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding='utf-8')
        return result
    except Exception as exc:
        return {'benign': [], 'poc': [], 'used': False, 'error': f'{type(exc).__name__}: {exc}'}

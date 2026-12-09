"""Pure, deterministic JSON bridge for the browser worker; no code execution from input."""
import base64
import json
from engine import analyze, Options, MAX_INPUT


def analyze_json(raw):
    p = json.loads(raw)
    if not isinstance(p, dict):
        raise ValueError('Expected JSON object.')
    kind = p.get('kind')
    data = p.get('data')
    if not isinstance(data, str):
        raise ValueError('Input must be text or Base64 bytes.')
    if kind == 'file':
        if len(data) > 4 * ((MAX_INPUT + 2) // 3):
            raise ValueError('Input exceeds 8 MiB.')
        b = base64.b64decode(data, validate=True)
        name = str(p.get('filename') or 'upload')[:256]
    elif kind == 'text':
        b = data.encode('utf-8')
        name = 'Pasted text'
    else:
        raise ValueError('Unknown input kind.')
    if len(b) > MAX_INPUT:
        raise ValueError('Input exceeds 8 MiB.')
    return json.dumps(analyze(b, Options.parse(p.get('options', {})), name), ensure_ascii=True, separators=(',', ':'))

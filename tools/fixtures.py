"""Opt-in exact-input tool fixtures; absent entries fail rather than access networks."""
import hashlib
import json
import os
from pathlib import Path


def lookup(domain, value):
    filename = os.getenv("THREAT_TOOL_FIXTURES")
    if not filename:
        return None
    data = json.loads(Path(filename).read_text(encoding="utf-8"))
    mode = data.get('mode', 'all')
    if mode not in ('all', 'ip_only'):
        raise ValueError('Fixture mode must be all or ip_only')
    if mode == 'ip_only' and domain != 'ip':
        return None
    key = hashlib.sha256(value.encode()).hexdigest()
    if key not in data.get(domain, {}):
        raise ValueError(f"Missing {domain} fixture for SHA256 {key}")
    return data[domain][key]

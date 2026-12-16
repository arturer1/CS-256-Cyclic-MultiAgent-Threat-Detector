"""Bounded source-only fingerprints; full environment pinning remains in study locks."""
import hashlib
import json
from pathlib import Path

VERSION='runtime_python_tree_v1'
ROOT=Path(__file__).resolve().parents[1]
DIRECTORIES=('agents','state','tools','cyclic_threat_detector','judge')


def fingerprint(root=ROOT):
    root=Path(root).resolve()
    paths=set(root.glob('*.py')) | set(root.glob('requirements*.txt'))
    for folder in DIRECTORIES:paths.update((root/folder).rglob('*.py'))
    for name in ('constraints-tested.txt','pyproject.toml','uv.lock','poetry.lock'):
        if (root/name).is_file():paths.add(root/name)
    files={}
    for path in sorted(paths):
        if not path.is_file():continue
        if not path.resolve().is_relative_to(root):raise ValueError('Runtime source fingerprint cannot follow external paths')
        files[path.relative_to(root).as_posix()]=hashlib.sha256(path.read_bytes()).hexdigest()
    prompt_files={p:h for p,h in files.items() if p.startswith('state/') or p in
        ('tools/prompts.py','tools/task_interface.py','tools/association_policy.py','tools/structured_llm.py')}
    digest=lambda value:hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()
    return {'analysis_hash_policy':VERSION,'runtime_source_sha256':files,
            'analysis_code_hash':digest(files),'composed_prompt_hash':digest(prompt_files),
            'composed_prompt_source_sha256':prompt_files,
            'source_hash_scope':'Python source tree and declared dependency files only; reports, data, tests and .env excluded. Actual installed dependencies/configuration require the frozen-study provenance.'}

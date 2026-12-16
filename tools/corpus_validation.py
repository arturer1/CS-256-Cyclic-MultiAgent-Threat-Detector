import hashlib
import json
import os
from pathlib import Path


class HoldoutValidationError(ValueError):
    """An evaluation preflight failure with instructions for the caller."""


def fingerprint(text):
    return hashlib.sha256(" ".join(text.split()).encode()).hexdigest()


def validate_holdout(scenarios):
    if os.getenv("THREAT_TOOL_FIXTURES"):
        fixture = json.loads(Path(os.environ['THREAT_TOOL_FIXTURES']).read_text(encoding='utf-8'))
        if fixture.get('mode', 'all') == 'all':
            return  # Full replay uses separately curated retrieval snapshots.
        if fixture.get('mode') != 'ip_only':
            raise ValueError('Fixture mode must be all or ip_only')
        # IP-only replay still uses live email retrieval and needs holdout checks.
    index = Path(os.getenv("EMAIL_INDEX_PATH", "faiss_index"))
    if not index.exists():
        return
    manifest = index / "corpus_hashes.json"
    if not manifest.exists():
        raise HoldoutValidationError(
            f"The email index at {index.resolve()} predates corpus tracking. "
            "Run `python build_faiss_index.py` once, then rerun evaluation. "
            "This rebuilds the index and its matching corpus_hashes.json together. "
            "Do not create an empty manifest: that would bypass the overlap check."
        )
    training = set(json.loads(manifest.read_text()))
    for scenario in scenarios:
        for event in scenario.get("events", []):
            if event.get("task_type") == "email_analysis" and fingerprint(event["input_data"]) in training:
                raise HoldoutValidationError("Evaluation email overlaps retrieval corpus: " + scenario["scenario_id"])

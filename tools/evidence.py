"""Source evidence, exact entity extraction and complete-record selection."""
import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit
import tiktoken

RECORD_TOKEN_BUDGET = 6000
PROPOSAL_NOTICE = ('Co-occurrence proposals are optional lexical attention leads, not task-relevant links or an exhaustive candidate set. '
    'Recheck account, path, receiver interval and resolved destination address/required port against original records, even when a proposal exists. '
    'A shared IP or nearby record timestamp is not an identity proof. No proposal does not exclude a source-supported interaction: '
    'the one-hour pair filter uses record timestamps, not mapping validity; an older capture may still be applicable at execution. '
    'Aliases, translation paths, conflicts and historical applicability require the original records and TASK POLICY. '
    'Never limit interaction enumeration to these proposals or infer a negative from their absence.')


def entities(text):
    result = set()
    # A terminal period is prose punctuation. A dot followed by a word
    # character continues a dotted token (e.g. an extra octet or hostname),
    # so do not extract a partial address from those tokens.
    for candidate in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\w)", text):
        try:
            result.add(str(ipaddress.ip_address(candidate)))
        except ValueError:
            pass
    for url in re.findall(r"https?://[^\s<>\"']+", text):
        try:
            host = urlsplit(url.rstrip('.,);]')).hostname
        except ValueError:
            continue
        if host:
            result.add(host.lower())
    return sorted(result)


def record(domain, source, text, timestamp=None, **fields):
    identity = json.dumps([domain, source, text, timestamp, fields], sort_keys=True)
    return dict(evidence_id=hashlib.sha256(identity.encode()).hexdigest()[:20],
                domain=domain, source=source, raw_entry=text, timestamp=timestamp,
                entities=entities(text), **fields)


def utc_time(value):
    if not value or value == "Unknown":
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else None
    except (ValueError, TypeError):
        return None


def select_records(records, token_budget=RECORD_TOKEN_BUDGET):
    """Never cut a record in half; disclose excluded evidence IDs."""
    encoder = tiktoken.get_encoding("cl100k_base")
    selected, omitted, used = [], [], 0
    ranked = sorted(enumerate(records), key=lambda pair: (not bool(pair[1].get("alerts")), pair[0]))
    for _, item in ranked:
        cost = len(encoder.encode(json.dumps(item, ensure_ascii=False), disallowed_special=())) + 4
        if used + cost <= token_budget:
            selected.append(item)
            used += cost
        else:
            omitted.append(item["evidence_id"])
    return {"records": selected, "omitted_evidence_ids": omitted}


def relationships(records, window_seconds=3600):
    """Cross-domain co-occurrences, never a claim of causation or attack."""
    matches = []
    for index, left in enumerate(records):
        for right in records[index + 1:]:
            if left["domain"] == right["domain"]:
                continue
            common = sorted(set(left["entities"]) & set(right["entities"]))
            if not common:
                continue
            start, end = utc_time(left.get("timestamp")), utc_time(right.get("timestamp"))
            if start and end and abs((end - start).total_seconds()) > window_seconds:
                continue
            key = "|".join(sorted([left["evidence_id"], right["evidence_id"]]))
            matches.append({"relationship_id": hashlib.sha256(key.encode()).hexdigest()[:20],
                            "entities": common, "evidence_ids": [left["evidence_id"], right["evidence_id"]],
                            "temporal_support": "within_window" if start and end else "unknown",
                            "roles": [left.get("role", "unknown"), right.get("role", "unknown")],
                            "kind": "co_occurrence"})
    return matches

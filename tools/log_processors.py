"""Local log parsing and heuristic alerts (not an ELK/Suricata engine)."""
import csv
import json
import re
import os
from pathlib import Path
from tools.evidence import record, entities

SIGNATURES = {
    "ssh_auth_failure": re.compile(r"Failed password", re.I),
    "sql_statement": re.compile(r"UNION\s+SELECT|DROP\s+TABLE", re.I),
    "segmentation_fault": re.compile(r"segmentation fault", re.I),
    "server_error": re.compile(r"500 internal server error", re.I),
}


def validate_and_normalize_log(file_path):
    path = Path(file_path)
    backend = os.getenv("LOG_BACKEND", "local")
    if backend == "elasticsearch":
        from tools.log_sources import elasticsearch_events
        rows = elasticsearch_events(file_path)
    elif backend != "local":
        raise ValueError("LOG_BACKEND must be local or elasticsearch")
    else:
        rows = _read_local_rows(path)
    return normalize_rows(rows, str(path))


def _read_local_rows(path):
    with path.open(encoding="utf-8") as stream:
        if path.suffix.lower() in (".jsonl", ".ndjson"):
            rows = [json.loads(line) for line in stream if line.strip()]
        elif path.suffix.lower() == ".json":
            rows = json.load(stream)
            if isinstance(rows, dict):
                rows = rows.get("events", [rows])
            if not isinstance(rows, list):
                raise ValueError("JSON logs must contain an event array or object")
        elif path.suffix.lower() == ".csv":
            rows = list(csv.DictReader(stream))
        elif path.suffix.lower() in (".log", ".txt"):
            rows = [line.strip() for line in stream if line.strip()]
        else:
            raise ValueError("Supported log formats: .json, .jsonl, .ndjson, .csv, .log, .txt")
    return rows


def normalize_rows(rows, source):
    normalized = []
    for index, row in enumerate(rows):
        fields = row if isinstance(row, dict) else {}
        raw = str(fields.get("raw_entry") or fields.get("message") or
                  (json.dumps(row) if fields else row))
        match = re.search(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?", raw)
        timestamp = fields.get("timestamp") or fields.get("@timestamp") or (match.group() if match else None)
        user_match = re.search(r'(?:for (?:invalid user )?|session opened for user )([\w.-]+)', raw)
        source_match = re.search(r'from ((?:\d{1,3}\.){3}\d{1,3})', raw)
        item = record("log", f"{source}:{index + 1}", raw, timestamp,
                      user_id=fields.get("user_id") or (user_match.group(1) if user_match else None),
                      source_ip=fields.get("source_ip", fields.get("src_ip")) or (source_match.group(1) if source_match else None),
                      destination_ip=fields.get("destination_ip", fields.get("dest_ip")), action=fields.get("action"),
                      outcome=fields.get("outcome"), original_fields=fields, role="event")
        item["entities"] = entities(raw + " " + json.dumps(fields))
        item["extracted_ips"] = [v for v in item["entities"] if re.fullmatch(r"[\d.]+", v)]
        item["alerts"] = [name for name, pattern in SIGNATURES.items() if pattern.search(raw)]
        # Preserve real Suricata EVE/ELK-exported alerts rather than relabeling
        # our local heuristics as the Suricata engine.
        if fields.get("alert"):
            item["ids_alert"] = fields["alert"]
            item["alerts"].append("upstream_ids_alert")
        normalized.append(item)
    return normalized


def check_suricata_signatures(log_entries):
    """Compatibility wrapper for local heuristic rules."""
    return [dict(e, suricata_alerts=e.get("alerts", [])) for e in log_entries if e.get("alerts")]


def execute_log_preprocessing(file_path):
    try:
        events = validate_and_normalize_log(file_path)
        flagged = check_suricata_signatures(events)
        return {"status": "complete", "total_lines_processed": len(events),
                "signature_alerts_found": len(flagged), "critical_events": flagged, "evidence": events}
    except (OSError, ValueError, KeyError, csv.Error) as exc:
        return {"status": "unavailable", "error": str(exc), "evidence": [],
                "total_lines_processed": 0, "signature_alerts_found": 0, "critical_events": []}

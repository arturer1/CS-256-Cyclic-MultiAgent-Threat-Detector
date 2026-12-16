"""Optional ELK ingestion; credentials stay in environment, outside model context."""
import json
import os
from pathlib import Path
import requests


def elasticsearch_events(query_path):
    """Read a query file and fetch normalized Logstash/Suricata event sources."""
    base = os.environ["ELASTICSEARCH_URL"].rstrip("/")
    index = os.environ["ELASTICSEARCH_INDEX"]
    query = json.loads(Path(query_path).read_text(encoding="utf-8"))
    # Request a bounded batch; large datasets must be evaluated as explicit windows.
    query.setdefault("size", 500)
    query["track_total_hits"] = True
    headers = {}
    if os.getenv("ELASTICSEARCH_API_KEY"):
        headers["Authorization"] = "ApiKey " + os.environ["ELASTICSEARCH_API_KEY"]
    response = requests.post(f"{base}/{index}/_search", json=query, headers=headers, timeout=30)
    response.raise_for_status()
    result = response.json()
    hits = result["hits"]["hits"]
    total = result["hits"].get("total", len(hits))
    total = total.get("value", len(hits)) if isinstance(total, dict) else total
    if result.get("timed_out") or result.get("_shards", {}).get("failed", 0) or total > len(hits):
        raise ValueError("Incomplete Elasticsearch batch; narrow the query time window")
    return [hit["_source"] for hit in hits]

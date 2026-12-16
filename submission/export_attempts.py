"""Maintainer export from private, completed study ledgers. No inference or network."""
import csv
import hashlib
import json
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PureWindowsPath

from tools.decision_metrics import decision
from tools.study import content_hash


def read(path):
    return json.loads(path.read_bytes())


def extract(item, run, plan):
    # Use the ledger filename, never its absolute workstation path.
    arm, rep, sid = item["arm"], item["repetition"], item["scenario_id"]
    path = run / f"repetition_{rep:03d}" / arm / PureWindowsPath(item["row_path"]).name
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    row = json.loads(raw)
    if (digest != item["row_sha256"] or item["state"] != "completed"
            or row["study_lock_sha256"] != plan["lock_sha256"]
            or (row["scenario_id"], row["repetition"]) != (sid, rep)
            or not row["evidence_access"]["passed"]):
        raise ValueError(f"Unverified attempt {item['id']}")
    usage = row["resource_usage"]
    # Closed set of fields: no request bodies, free text, exceptions or local paths.
    return {
        "repetition": rep, "arm": arm, "scenario_id": sid,
        "activity": decision(row, "final_detected")["state"],
        "association": decision(row, "correlated")["state"],
        "completion": row["completion_stratum"]["overall"],
        "known_tokens": usage["wire_attempts"]["known_token_totals"].get("total_tokens"),
        "tokens_complete": int(usage["wire_token_coverage_complete"]),
        "known_credits": usage["known_reported_cost"],
        "credits_complete": int(usage["reported_cost_coverage_complete"]),
        "row_sha256": digest,
    }


def export(study, destination):
    run = Path("reports") / f"workflow_{study}_final_20261213_001"
    plan = read(run.parent / "plans" / (run.name + ".json"))
    ledger = read(run / "attempts.json")
    lock = content_hash({k: v for k, v in plan.items() if k != "lock_sha256"})
    if lock != ledger["lock_sha256"] or lock != plan["lock_sha256"]:
        raise ValueError("Study lock mismatch")
    expected = Counter((int(rep), arm, entry["scenario_id"])
                       for rep, schedule in plan["schedule"].items()
                       for entry in schedule for arm in entry["arms"])
    if Counter((a["repetition"], a["arm"], a["scenario_id"])
               for a in ledger["attempts"]) != expected:
        raise ValueError("Ledger does not match the plan")
    with ThreadPoolExecutor(max_workers=6) as pool:
        rows = list(pool.map(lambda item: extract(item, run, plan), ledger["attempts"]))
    trace = read(run.parent / f"iteration_091_{study}_trace_review_001.json")
    for arm, metrics in trace["arms"].items():
        for field in ("association", "activity"):
            observed = Counter(r[field] for r in rows if r["arm"] == arm)
            if observed != metrics[field + "_all_cases"]["decision_states"]:
                raise ValueError(f"Decision totals differ for {study}/{arm}/{field}")
    destination.mkdir(exist_ok=True, parents=True)
    csv_path = destination / f"{study}.csv"
    with csv_path.open("x", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    # These are source-file checksums, not a relocated copy of the execution lock.
    manifest = {key: plan[key] for key in (
        "lock_sha256", "dataset", "dataset_files", "arms", "repetitions",
        "analysis_policy", "primary_endpoint", "design_plan_sha256", "investigation_budget",
    )}
    manifest["requested_configuration"] = {key: plan["configuration"][key] for key in (
        "provider", "model", "temperature", "token_policy", "routing", "timeout_seconds",
        "transport_retries", "schema_attempts",
    )}
    manifest["csv_sha256"] = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    with (destination / f"{study}.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(manifest, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(study, len(rows), Counter(r["completion"] for r in rows), flush=True)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    for name in ("controlled", "configuration"):
        export(name, args.destination)

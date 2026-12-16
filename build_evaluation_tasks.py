"""Build versioned synthetic association tests; never infer labels from a filename."""
import argparse
import hashlib
import json
import random
from collections import Counter
from pathlib import Path

from tools.corpus_validation import fingerprint, validate_holdout
from tools.dataset_validation import validate_dataset

DEFAULT_DATASET = "data/evaluation_v4/tasks.json"


def read_benign_pool(paths):
    pool, seen = [], set()
    for filename in paths:
        for task in json.loads(Path(filename).read_text(encoding="utf-8")):
            provenance = task.get("provenance", {})
            if task.get("label") != "legitimate":
                continue
            if provenance.get("converter_version") != "email_csv_v2" or not provenance.get("label_mapping_verified"):
                raise ValueError(f"Unverified legitimate record in {filename}; reconvert with documented labels")
            content = task.get("content", "")
            digest = fingerprint(content)
            if not content.strip() or provenance.get("content_sha256") != digest:
                raise ValueError(f"Missing or changed content in {filename}")
            if digest not in seen:
                seen.add(digest)
                pool.append(task)
    return pool


def build_rigorous_evaluation_set(output_path=DEFAULT_DATASET, seed=42, benign_tasks=()):
    output = Path(output_path)
    if output.exists():
        raise ValueError(f"{output} already exists; use --output with a new versioned path")
    rng = random.Random(seed)
    pool = read_benign_pool(benign_tasks)
    if benign_tasks and len(pool) < 10:
        raise ValueError("Need at least 10 distinct verified legitimate emails")
    # Reject retrieval overlap before choosing controls, rather than silently relabeling.
    if pool:
        validate_holdout([{"scenario_id": t["task_id"], "events": [{"task_type": "email_analysis", "input_data": t["content"]}]} for t in pool])
        pool = rng.sample(pool, 10)
    output.parent.mkdir(parents=True, exist_ok=True)
    scenarios = []
    for group in ("linked_attack", "unrelated_attack", "benign_disjoint", "benign_shared"):
        for i in range(10):
            malicious = group in ("linked_attack", "unrelated_attack")
            linked = group == "linked_attack"
            shared = group in ("linked_attack", "benign_shared")
            serial = len(scenarios)
            endpoint = f"198.51.100.{10 + serial}"
            log_endpoint = endpoint if shared else f"203.0.113.{10 + serial}"
            url = f"https://{endpoint}/session/{i + 100}"
            client = f"192.0.2.{10 + serial}"
            date = f"Mon, 02 Nov 2026 11:{i:02d}:00 +0000"
            timestamp = f"2026-11-02T11:{i:02d}:30Z"
            provenance = {"kind": "synthetic", "template": "email_log_association_v4", "seed": seed}
            if malicious:
                email = (f"From: Service Desk <notice@account-services.example>\n"
                         f"To: user{i}@enterprise.example\nDate: {date}\n"
                         f"Subject: Account verification reference {i + 100}\n\n"
                         f"Your account will be disabled today. Enter your corporate password and MFA recovery code at {url} to keep access.")
            elif group == "benign_disjoint" and pool:
                selected = pool[i]
                email = selected["content"]
                provenance = {"kind": "source_csv", "task_id": selected["task_id"], **selected["provenance"]}
            else:
                email = (f"From: Operations <ops@enterprise.example>\nTo: user{i}@enterprise.example\n"
                         f"Date: {date}\nSubject: Maintenance reference {i + 100}\n\n"
                         f"Scheduled backup status is available at {url}. This is an approved internal endpoint. "
                         "No account changes, password entry or payment is required.")
            if linked:
                # A simulated sensor observation, not a scan or a live Suricata run.
                logs = [{"timestamp": timestamp, "source_ip": client, "destination_ip": log_endpoint,
                         "user_id": f"user{i}", "action": "blocked", "outcome": "blocked",
                         "raw_entry": f"{timestamp} gateway: blocked credential form POST from {client} to {url}; fields=password,recovery_code; user=user{i}",
                         "http": {"url": url, "method": "POST"}}]
                rationale = "Credential solicitation URL and user match a subsequent blocked credential-form submission. Supports threat association, not successful compromise or proven causation."
            elif malicious:
                logs = [{"timestamp": timestamp, "source_ip": log_endpoint, "user_id": user,
                         "raw_entry": f"{timestamp} sshd: Failed password for invalid user {user} from {log_endpoint} port {48000+n} ssh2",
                         "action": "authentication", "outcome": "failure"}
                        for n, user in enumerate(["admin", "root", "backup", "oracle", "test", "guest"])]
                rationale = "Credential-stealing email and independent repeated SSH guessing use disjoint endpoints. No cross-domain link is evidenced."
            else:
                logs = [{"timestamp": timestamp, "source_ip": client, "destination_ip": log_endpoint,
                         "action": "backup_status", "outcome": "success",
                         "raw_entry": f"{timestamp} backup-agent: scheduled status GET https://{log_endpoint}/session/{i + 100} returned 200; no authentication requested"}]
                rationale = "Approved maintenance and successful backup activity contain no threat. Shared endpoint alone is not a threat link." if shared else "Independent ordinary email and backup activity; no supported threat or cross-domain threat link."
            log_text = json.dumps(logs, ensure_ascii=False, indent=2)
            log_hash = hashlib.sha256(log_text.encode()).hexdigest()
            log_path = output.parent / "logs" / f"{log_hash[:20]}.json"
            log_path.parent.mkdir(exist_ok=True)
            log_path.write_bytes(log_text.encode('utf-8'))
            scenario = {"schema_version": 4, "scenario_id": f"CASE_{serial:03d}",
                        "scenario_type": group, "ground_truth_malicious": malicious,
                        "ground_truth_correlated": linked, "ground_truth_rationale": rationale,
                        "correlation_definition": "supported_cross_domain_threat_association",
                        "entity_overlap_expected": shared, "provenance": {"generator": "scenario_v4", "seed": seed},
                        "events": [
                            {"event_id": f"E_{serial}", "task_type": "email_analysis", "input_data": email,
                             "label": "phishing" if malicious else "legitimate", "is_malicious": malicious,
                             "input_sha256": fingerprint(email), "provenance": provenance},
                            {"event_id": f"L_{serial}", "task_type": "log_analysis", "input_data": log_path.as_posix(),
                             "label": "malicious" if malicious else "benign", "is_malicious": malicious,
                             "input_sha256": log_hash, "provenance": {"kind": "synthetic", "template": "gateway_ssh_backup_v4"}}]}
            scenarios.append(scenario)
    rng.shuffle(scenarios)
    validate_dataset(scenarios)
    validate_holdout(scenarios)
    output.write_text(json.dumps(scenarios, ensure_ascii=False, indent=2), encoding="utf-8")
    manifest = {"schema_version": 4, "seed": seed, "dataset_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
                "scenario_counts": dict(Counter(s["scenario_type"] for s in scenarios)),
                "events": sum(len(s["events"]) for s in scenarios), "benign_task_files": list(benign_tasks),
                "limitations": ["Synthetic email/log association benchmark, not paper replication or measured production accuracy.",
                                "No IP scan events: controlled scan observations are not supplied.",
                                "No host vulnerabilities or successful compromise inferred.",
                                "Threat association is distinct from benign co-occurrence and proven causation.",
                                "External numeric labels require documented mapping; source-positive is not automatically phishing."]}
    output.with_suffix(".manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    print(f"Dataset: {output}")
    return scenarios


if __name__ == "__main__":
    from dotenv import load_dotenv
    load_dotenv()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=DEFAULT_DATASET)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--benign-tasks", action="append", default=[], help="Verified v2 conversion; repeat for multiple sources")
    args = parser.parse_args()
    build_rigorous_evaluation_set(args.output, args.seed, args.benign_tasks)

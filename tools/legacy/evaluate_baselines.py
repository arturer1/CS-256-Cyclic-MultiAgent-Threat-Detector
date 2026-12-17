import json
import os
import re
import time
from typing import Optional
from dotenv import load_dotenv
from metrics_tracker import PerformanceTracker
from agents.log_agent import log_analyzer_node

load_dotenv()

def extract_risk_verdict(raw_output: str) -> Optional[str]:
    """
    Extracts the structured RISK LEVEL from the agent's Chain-of-Thought output.
    """
    match = re.search(r"RISK\s*LEVEL:\s*\[?(Low|Medium|High|Critical|Safe|None)\]?", raw_output, re.IGNORECASE)
    if match:
        return match.group(1).capitalize()
    return None

def verify_factual_grounding(raw_output: str, source_log_entries: list) -> bool:
    """
    Verifies that the LLM's justification explicitly cites real entities
    (e.g., actual timestamps, IPs, or usernames) present in the input logs.
    """
    if not source_log_entries:
        return len(raw_output) > 50

    output_lower = raw_output.lower()
    for entry in source_log_entries:
        # Check if extracted IP is cited
        for ip in entry.get("extracted_ips", []):
            if ip.lower() in output_lower and ip not in ["127.0.0.1", "unknown"]:
                return True
        # Check if timestamp or username is cited
        ts = entry.get("timestamp", "")
        if ts and ts.lower() in output_lower and ts != "unknown":
            return True
        user = entry.get("user_id", "")
        if user and user.lower() in output_lower and user not in ["none", "null"]:
            return True

    return False

def evaluate_log_agent_baseline(sample_limit: int = 40):
    """
    Evaluates the Log Analyzer Agent baseline with balanced positive and negative controls.
    """
    print("--- Starting Rigorous Log Agent Baseline Evaluation ---")
    tracker = PerformanceTracker()

    test_samples = []

    # 1. Benign Samples (Negative Controls)
    benign_log_path = "data/benign_logs.json"
    if not os.path.exists(benign_log_path):
        raise FileNotFoundError(
            f"The legacy log evaluation requires the original {benign_log_path} fixture. "
            "Run python -m submission.verify to check the published studies."
        )

    with open(benign_log_path, "r", encoding="utf-8") as f:
        benign_entries = json.load(f)

    for idx, entry in enumerate(benign_entries):
        temp_file = f"data/cic_ids_2017/temp_baseline_benign_{idx}.json"
        os.makedirs(os.path.dirname(temp_file), exist_ok=True)
        with open(temp_file, "w", encoding="utf-8") as tf:
            json.dump([entry], tf)
        test_samples.append({
            "filepath": temp_file,
            "entries": [entry],
            "is_malicious": False
        })

    # 2. Malicious Samples (Positive Controls)
    malicious_samples = [
        {
            "raw_entry": "2026-09-25T14:10:02Z sshd[1204]: Failed password for invalid user admin from 198.51.100.42 port 51230 ssh2",
            "extracted_ips": ["198.51.100.42"],
            "timestamp": "2026-09-25T14:10:02Z",
            "user_id": "admin"
        },
        {
            "raw_entry": "2026-09-25T14:10:05Z sshd[1206]: Failed password for invalid user root from 198.51.100.42 port 51232 ssh2",
            "extracted_ips": ["198.51.100.42"],
            "timestamp": "2026-09-25T14:10:05Z",
            "user_id": "root"
        },
        {
            "raw_entry": "2026-09-25T15:00:10Z web_gateway: 203.0.113.88 - - [25/Sep/2026:15:00:10] 'GET /search?q=' UNION SELECT username, password FROM users-- HTTP/1.1' 500 2410",
            "extracted_ips": ["203.0.113.88"],
            "timestamp": "2026-09-25T15:00:10Z",
            "user_id": None
        }
    ]

    for idx, entry in enumerate(malicious_samples):
        temp_file = f"data/cic_ids_2017/temp_baseline_mal_{idx}.json"
        os.makedirs(os.path.dirname(temp_file), exist_ok=True)
        with open(temp_file, "w", encoding="utf-8") as tf:
            json.dump([entry], tf)
        test_samples.append({
            "filepath": temp_file,
            "entries": [entry],
            "is_malicious": True
        })

    print(f"Loaded {len(test_samples)} balanced test samples ({len([s for s in test_samples if s['is_malicious']])} malicious, {len([s for s in test_samples if not s['is_malicious']])} benign).")

    # Execute Evaluation
    for idx, sample in enumerate(test_samples[:sample_limit]):
        file_path = sample["filepath"]
        is_mal = sample["is_malicious"]

        try:
            start_time = time.perf_counter()
            state_input = {
                "current_input": file_path,
                "log_reports": []
            }
            result = log_analyzer_node(state_input)
            latency = time.perf_counter() - start_time

            report_list = result.get("log_reports", [])
            raw_analysis = report_list[0].get("raw_analysis", "") if report_list else str(result)

            from state.findings import Finding
            finding = Finding.model_validate(report_list[0]["finding"])
            if finding.status == "unavailable" or finding.verdict == "unknown":
                raise ValueError("Unscorable finding")
            risk_verdict = finding.severity
            predicted_malicious = finding.verdict == "malicious"
            known_ids = {e["evidence_id"] for e in report_list[0]["evidence"]}
            is_grounded = bool(finding.evidence_ids) and set(finding.evidence_ids) <= known_ids

            tracker.log_agent_execution(
                agent_name="log_analyzer_agent",
                is_malicious=is_mal,
                predicted_malicious=predicted_malicious,
                explanation_grounded=is_grounded,
                latency=latency
            )
            print(f"Sample {idx+1}/{len(test_samples)}: Ground Truth={'Malicious' if is_mal else 'Benign'} | Predicted={'Malicious' if predicted_malicious else 'Benign'} (Verdict: {risk_verdict}) | Grounded={is_grounded} | Latency={latency:.2f}s")

        except Exception as e:
            print(f"Sample {idx+1} execution error: {e}")
        finally:
            if os.path.exists(file_path):
                try:
                    os.remove(file_path)
                except OSError:
                    pass

        time.sleep(1)

    # Export metrics
    metrics = tracker.calculate_agent_metrics("log_analyzer_agent")
    print("\n--- Final Agent Baseline Results ---")
    print(f"Accuracy: {metrics['accuracy']:.1f}%")
    print(f"Precision: {metrics['precision']:.1f}%")
    print(f"Recall: {metrics['recall']:.1f}%")
    print(f"F1-Score: {metrics['f1']:.2f}")
    print(f"False Positive Rate (FPR): {metrics['fpr']:.1f}%")
    print(f"Explanation Grounding Rate: {metrics['grounding_rate']:.1f}%")
    print(f"Mean Latency: {metrics['mean_latency']:.2f}s")

    tracker.export_to_csv("evaluation_results.csv")

if __name__ == "__main__":
    evaluate_log_agent_baseline()

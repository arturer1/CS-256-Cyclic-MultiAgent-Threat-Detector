import csv
import os
from datetime import datetime
from typing import Dict, Any, List, Optional

class PerformanceTracker:
    """
    Tracks and aggregates metrics to reproduce the evaluation protocol from 
    the 'Multi-Agent System for Cybersecurity Threat Detection and Correlation' paper.
    Provides rigorous calculation of Accuracy, Precision, Recall, F1-Score,
    False Positive Rate (FPR), factual grounding rate, and latency.
    """
    def __init__(self):
        self.failures = []
        # Step 1: Agent-Level Baseline Metrics
        self.agent_metrics = {
            "email_verification_agent": {
                "total": 0, "tp": 0, "fp": 0, "tn": 0, "fn": 0, 
                "explanation_grounded": 0, "latencies": []
            },
            "log_analyzer_agent": {
                "total": 0, "tp": 0, "fp": 0, "tn": 0, "fn": 0, 
                "explanation_grounded": 0, "latencies": []
            },
            "ip_range_analyzer_agent": {
                "total": 0, "tp": 0, "fp": 0, "tn": 0, "fn": 0, 
                "explanation_grounded": 0, "latencies": []
            }
        }
        
        # Step 2: System Pipeline Evaluation Metrics
        self.system_metrics = {
            "total_scenarios": 0,
            # Threat detection classification metrics
            "detection_tp": 0,
            "detection_fp": 0,
            "detection_tn": 0,
            "detection_fn": 0,
            # Threat correlation metrics
            "correlation_tp": 0,
            "correlation_fp": 0,
            "correlation_tn": 0,
            "correlation_fn": 0,
            "latencies": [],
            # Token usage tracking
            "total_input_tokens": 0,
            "total_output_tokens": 0,
            "total_tokens": 0
        }

    def log_failure(self, scenario_id, reason):
        self.failures.append({"scenario_id": scenario_id, "reason": reason})

    # --- Agent Logging & Metrics ---

    def log_agent_execution(
        self, 
        agent_name: str, 
        is_malicious: bool, 
        predicted_malicious: bool, 
        explanation_grounded: bool = False,
        latency: float = 0.0
    ):
        """Logs individual agent execution for baseline calculation."""
        if agent_name not in self.agent_metrics:
            return
            
        data = self.agent_metrics[agent_name]
        data["total"] += 1
        data["latencies"].append(latency)
        
        if explanation_grounded:
            data["explanation_grounded"] += 1

        if is_malicious and predicted_malicious:
            data["tp"] += 1
        elif not is_malicious and predicted_malicious:
            data["fp"] += 1
        elif not is_malicious and not predicted_malicious:
            data["tn"] += 1
        elif is_malicious and not predicted_malicious:
            data["fn"] += 1

    def calculate_agent_metrics(self, agent_name: str) -> Dict[str, float]:
        """Calculates Accuracy, Precision, Recall, F1, FPR, and Grounding Rate for an agent."""
        d = self.agent_metrics.get(agent_name, {})
        total = d.get("total", 0)
        if total == 0:
            return {"accuracy": 0.0, "precision": 0.0, "recall": 0.0, "f1": 0.0, "fpr": 0.0, "grounding_rate": 0.0, "mean_latency": 0.0}

        tp = d["tp"]
        fp = d["fp"]
        tn = d["tn"]
        fn = d["fn"]

        acc = ((tp + tn) / total) * 100.0
        prec = (tp / (tp + fp) * 100.0) if (tp + fp) > 0 else 0.0
        rec = (tp / (tp + fn) * 100.0) if (tp + fn) > 0 else 0.0
        f1 = (2 * (prec * rec) / (prec + rec)) if (prec + rec) > 0 else 0.0
        fpr = (fp / (fp + tn) * 100.0) if (fp + tn) > 0 else 0.0
        grounding_rate = (d["explanation_grounded"] / total) * 100.0
        mean_lat = sum(d["latencies"]) / len(d["latencies"]) if d["latencies"] else 0.0

        return {
            "accuracy": acc,
            "precision": prec,
            "recall": rec,
            "f1": f1,
            "fpr": fpr,
            "grounding_rate": grounding_rate,
            "mean_latency": mean_lat
        }

    # --- System Pipeline Logging & Metrics ---
    
    def log_system_scenario(
        self, 
        is_malicious: bool, 
        predicted_malicious: bool, 
        ground_truth_correlated: bool, 
        predicted_correlated: bool, 
        latency: float = 0.0,
        token_usage: Dict[str, Any] = None
    ):
        """Logs scenario-level multi-domain pipeline execution."""
        sm = self.system_metrics
        sm["total_scenarios"] += 1
        sm["latencies"].append(latency)
        
        # Track token usage
        if token_usage:
            sm["total_input_tokens"] += token_usage.get("input_tokens", 0)
            sm["total_output_tokens"] += token_usage.get("output_tokens", 0)
            sm["total_tokens"] += token_usage.get("total_tokens", 0)

        # Detection classification
        if is_malicious and predicted_malicious:
            sm["detection_tp"] += 1
        elif not is_malicious and predicted_malicious:
            sm["detection_fp"] += 1
        elif not is_malicious and not predicted_malicious:
            sm["detection_tn"] += 1
        elif is_malicious and not predicted_malicious:
            sm["detection_fn"] += 1

        # Correlation classification
        if ground_truth_correlated and predicted_correlated:
            sm["correlation_tp"] += 1
        elif not ground_truth_correlated and predicted_correlated:
            sm["correlation_fp"] += 1
        elif not ground_truth_correlated and not predicted_correlated:
            sm["correlation_tn"] += 1
        elif ground_truth_correlated and not predicted_correlated:
            sm["correlation_fn"] += 1

    def calculate_system_metrics(self) -> Dict[str, Any]:
        """Calculates system-wide detection and correlation metrics."""
        sm = self.system_metrics
        total = sm["total_scenarios"]
        if total == 0:
            return {}

        # Detection stats
        d_tp, d_fp, d_tn, d_fn = sm["detection_tp"], sm["detection_fp"], sm["detection_tn"], sm["detection_fn"]
        det_acc = ((d_tp + d_tn) / total) * 100.0
        det_prec = (d_tp / (d_tp + d_fp) * 100.0) if (d_tp + d_fp) > 0 else 0.0
        det_rec = (d_tp / (d_tp + d_fn) * 100.0) if (d_tp + d_fn) > 0 else 0.0
        det_f1 = (2 * (det_prec * det_rec) / (det_prec + det_rec)) if (det_prec + det_rec) > 0 else 0.0
        det_fpr = (d_fp / (d_fp + d_tn) * 100.0) if (d_fp + d_tn) > 0 else 0.0

        # Correlation stats
        c_tp, c_fp, c_tn, c_fn = sm["correlation_tp"], sm["correlation_fp"], sm["correlation_tn"], sm["correlation_fn"]
        corr_acc = ((c_tp + c_tn) / total) * 100.0
        corr_prec = (c_tp / (c_tp + c_fp) * 100.0) if (c_tp + c_fp) > 0 else 0.0
        corr_rec = (c_tp / (c_tp + c_fn) * 100.0) if (c_tp + c_fn) > 0 else 0.0
        corr_f1 = (2 * (corr_prec * corr_rec) / (corr_prec + corr_rec)) if (corr_prec + corr_rec) > 0 else 0.0

        mean_lat = sum(sm["latencies"]) / len(sm["latencies"]) if sm["latencies"] else 0.0
        
        total_input_tokens = sm.get("total_input_tokens", 0)
        total_output_tokens = sm.get("total_output_tokens", 0)
        total_tokens = sm.get("total_tokens", 0)
        mean_input_tokens = total_input_tokens / total if total > 0 else 0.0
        mean_output_tokens = total_output_tokens / total if total > 0 else 0.0
        mean_total_tokens = total_tokens / total if total > 0 else 0.0

        return {
            "failed_scenarios": len(self.failures),
            "total_attempted": total + len(self.failures),
            "total_scenarios": total,
            "detection": {
                "accuracy": det_acc,
                "precision": det_prec,
                "recall": det_rec,
                "f1": det_f1,
                "fpr": det_fpr
            },
            "correlation": {
                "accuracy": corr_acc,
                "precision": corr_prec,
                "recall": corr_rec,
                "f1": corr_f1
            },
            "mean_latency": mean_lat,
            "token_usage": {
                "total_input_tokens": total_input_tokens,
                "total_output_tokens": total_output_tokens,
                "total_tokens": total_tokens,
                "mean_input_tokens": mean_input_tokens,
                "mean_output_tokens": mean_output_tokens,
                "mean_total_tokens": mean_total_tokens
            }
        }

    def export_to_csv(self, filename="evaluation_results.csv"):
        """Exports rigorous benchmark metrics to CSV."""
        import json
        with open(filename + ".failures.json", "w", encoding="utf-8") as failure_file:
            json.dump(self.failures, failure_file, indent=2)
        file_exists = os.path.isfile(filename)
        # Refuse to append a new format under an older CSV header.
        if file_exists:
            with open(filename, newline="") as existing:
                header = next(csv.reader(existing), [])
            if "Total_Tokens" not in header:
                raise ValueError("Legacy CSV schema: choose a new output filename")
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        with open(filename, mode='a', newline='') as file:
            writer = csv.writer(file)
            if not file_exists:
                writer.writerow([
                    "Timestamp", "Metric_Type", "Component", 
                    "Accuracy_Percent", "Precision_Percent", "Recall_Percent", "F1_Score", 
                    "FPR_Percent", "Explanation_Grounding_Percent", "Correlation_Accuracy_Percent",
                    "Mean_Latency_Seconds", "Sample_Count",
                    "Total_Input_Tokens", "Total_Output_Tokens", "Total_Tokens",
                    "Mean_Input_Tokens", "Mean_Output_Tokens", "Mean_Total_Tokens"
                ])

            # Export Agent Baselines
            for agent, data in self.agent_metrics.items():
                if data["total"] > 0:
                    m = self.calculate_agent_metrics(agent)
                    writer.writerow([
                        timestamp, "Agent_Baseline", agent,
                        f"{m['accuracy']:.1f}", f"{m['precision']:.1f}", f"{m['recall']:.1f}", f"{m['f1']:.2f}",
                        f"{m['fpr']:.1f}", f"{m['grounding_rate']:.1f}", "N/A",
                        f"{m['mean_latency']:.2f}", data["total"],
                        "N/A", "N/A", "N/A", "N/A", "N/A", "N/A"
                    ])

            # Export System Pipeline Benchmarks
            sys_m = self.calculate_system_metrics()
            if sys_m:
                d = sys_m["detection"]
                c = sys_m["correlation"]
                tu = sys_m.get("token_usage", {})
                writer.writerow([
                    timestamp, "System_Pipeline", "Contextual_Recommendation",
                    f"{d['accuracy']:.1f}", f"{d['precision']:.1f}", f"{d['recall']:.1f}", f"{d['f1']:.2f}",
                    f"{d['fpr']:.1f}", "N/A", f"{c['accuracy']:.1f}",
                    f"{sys_m['mean_latency']:.2f}", sys_m["total_scenarios"],
                    tu.get("total_input_tokens", 0), tu.get("total_output_tokens", 0), tu.get("total_tokens", 0),
                    f"{tu.get('mean_input_tokens', 0):.1f}", f"{tu.get('mean_output_tokens', 0):.1f}", f"{tu.get('mean_total_tokens', 0):.1f}"
                ])
                
        print(f"Metrics successfully exported to {filename}.")

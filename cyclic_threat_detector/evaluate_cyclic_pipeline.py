"""Communicating-agent evaluation using the same protocol as the baseline."""
from tools.evaluation import parse_detection_decision, parse_correlation_decision
from tools.benchmark import run_evaluation


def run_cyclic_evaluation(json_path="data/60_evaluation_tasks.json", **kwargs):
    return run_evaluation(("cyclic",), json_path=json_path, **kwargs)


if __name__ == "__main__":
    from tools.benchmark import evaluation_cli
    evaluation_cli(("cyclic",))

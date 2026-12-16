"""Paper-style independent-agent evaluation using the shared v3 protocol."""
from tools.evaluation import parse_detection_decision, parse_correlation_decision
from tools.benchmark import run_evaluation


def run_system_evaluation(json_path="data/60_evaluation_tasks.json", **kwargs):
    return run_evaluation(("baseline",), json_path=json_path, **kwargs)


if __name__ == "__main__":
    from tools.benchmark import evaluation_cli
    evaluation_cli(("baseline",))

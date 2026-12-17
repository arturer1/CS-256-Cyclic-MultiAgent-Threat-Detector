"""Legacy entry point for the cyclic-only evaluation."""
from cyclic_threat_detector.evaluate_cyclic_pipeline import run_cyclic_evaluation

if __name__ == "__main__":
    from tools.benchmark import evaluation_cli
    evaluation_cli(("cyclic",))

"""
Root evaluation runner for the Cyclic AI Swarm Threat Detector.
Evaluates the swarm architecture across benchmark scenarios.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))

from cyclic_threat_detector.evaluate_cyclic_pipeline import run_cyclic_evaluation

if __name__ == "__main__":
    from tools.benchmark import evaluation_cli
    evaluation_cli(("cyclic",))

"""Paired baseline/cyclic comparison with optional post-hoc judging."""
from tools.benchmark import evaluation_cli

if __name__ == "__main__":
    evaluation_cli(("baseline", "cyclic"))

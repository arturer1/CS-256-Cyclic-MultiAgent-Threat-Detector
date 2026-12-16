"""Reproduce the two binding endpoints from the shared decisions, offline."""

import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
from statistics import mean

from tools.repeated_analysis import paired_matrix


RESULTS = Path("submission/results")
PREDICTIONS = {
    "affirmative": True,
    "negative": False,
    "execution_error": None,
    "abstention_unknown": None,
}


def check_hash(path, expected):
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError(f"Checksum mismatch for {path}")


def read_attempts(path, cases, arms, repetitions):
    with path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    keys = [(r["arm"], int(r["repetition"]), r["scenario_id"]) for r in rows]
    if len(set(keys)) != len(keys) or set(keys) != set(product(arms, repetitions, cases)):
        raise ValueError(f"Missing, duplicate or unexpected attempts in {path}")
    return rows


def binding_scores(rows, cases, arm, repetitions, families):
    hits = defaultdict(list)
    outcomes = Counter()
    for row in rows:
        case = cases[row["scenario_id"]]
        if row["arm"] != arm or case["scenario_type"] != "binding":
            continue
        truth = case["ground_truth_correlated"]
        prediction = PREDICTIONS[row["association"]]
        if not isinstance(truth, bool):
            raise ValueError("A binding label must be binary")
        outcomes[truth, prediction] += 1
        # Unanswered attempts count against accuracy for their actual class.
        hits[int(row["repetition"]), case["family_id"], truth].append(prediction is truth)

    matrix = []
    for rep in repetitions:
        scores = []
        for family in families:
            classes = [hits[rep, family, truth] for truth in (True, False)]
            if not all(classes):
                raise ValueError(f"Missing binding class for {arm}, run {rep}, {family}")
            scores.append(mean(100 * sum(values) / len(values) for values in classes))
        matrix.append(scores)
    return matrix, outcomes


def verify(study, check_data):
    manifest = json.loads((RESULTS / f"{study}.json").read_bytes())
    saved = json.loads(Path(f"reports/iteration_091_{study}_analysis_001.json").read_bytes())
    if saved["study_lock_sha256"] != manifest["lock_sha256"]:
        raise ValueError(f"Study identity mismatch for {study}")
    path = RESULTS / f"{study}.csv"
    check_hash(path, manifest["csv_sha256"])
    check_hash(Path("docs/EVALUATION_PLAN.json"), manifest["design_plan_sha256"])
    for name, expected in manifest["dataset_files"].items():
        check_hash(Path(name), expected)
    dataset = Path(manifest["dataset"])
    if check_data:
        from tools.semantic_validation import check_dataset

        report = check_dataset(dataset)
        if not report["passed"]:
            raise ValueError(f"Semantic validation failed for {dataset}: {report['issues'][:3]}")
        print(f"{dataset} passed synthetic policy checks")

    test_cases = [case for case in json.loads(dataset.read_bytes()) if case["split"] == "test"]
    cases = {case["scenario_id"]: case for case in test_cases}
    if len(cases) != len(test_cases):
        raise ValueError(f"Duplicate test scenario in {dataset}")
    families = sorted({c["family_id"] for c in test_cases if c["scenario_type"] == "binding"})
    repetitions = range(1, manifest["repetitions"] + 1)
    rows = read_attempts(path, cases, manifest["arms"], repetitions)
    completions = Counter(r["completion"] for r in rows)
    print(f"{study}  {len(cases)} cases, {len(rows)} attempts, {dict(completions)}")

    primary = saved["endpoint_results"]["primary"]
    matrices = {}
    for arm in manifest["arms"]:
        matrix, outcomes = binding_scores(rows, cases, arm, repetitions, families)
        expected = primary["arms"][arm]
        if families != expected["family_ids"] or matrix != expected["per_run_family_scores"]:
            raise ValueError(f"Binding scores differ for {study}/{arm}")
        matrices[arm] = matrix
        negatives = sum(count for (truth, _), count in outcomes.items() if not truth)
        score = mean(mean(run) for run in matrix)
        print(f"  {arm:16} {score:5.2f}%  correct rejections {outcomes[False, False]}/{negatives}"
              f"  false links {outcomes[False, True]}/{negatives}")

    policy = manifest["analysis_policy"]
    comparison = paired_matrix(matrices["baseline_revise"], matrices["cyclic"],
                               samples=policy["samples"], seed=policy["seed"])
    expected = primary["contrasts"]["cyclic_minus_baseline_revise"]
    for key in ("cyclic_minus_comparator_points", "crossed_95_percent_interval_points"):
        if comparison[key] != expected[key]:
            raise ValueError(f"Recomputed {key} differs for {study}")
    effect = comparison["cyclic_minus_comparator_points"]
    low, high = comparison["crossed_95_percent_interval_points"]
    print(f"  Cyclic minus independent revision {effect:+.2f} points, nominal 95% [{low:.2f}, {high:.2f}]")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-data", action="store_true", help="Also check synthetic policy semantics")
    args = parser.parse_args()
    for name in ("controlled", "configuration"):
        verify(name, args.check_data)
    print("Both primary score matrices and paired comparisons match the archived analyses.")

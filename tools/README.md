# Source code guide

[Project guide](../README.md#project-guide) · [Methods](../docs/README.md) · [Datasets](../data/README.md) · [Results](../reports/README.md)

## Follow one case through the experiment

Start with [revision_control.py](revision_control.py) to see the difference between the three conditions. The baseline stops after the first specialist pass. Independent revision adds a second pass using the specialist's own evidence and findings. Cyclic adds a second pass with bounded responses from other specialists.

| Step | Where to look |
| --- | --- |
| Construct the graph and route the case | [Workflow](workflow.py) · [Investigation state](../state/investigation.py) |
| Check the original observations and define each specialist's task | [Evidence checks](evidence_policy.py) · [Task instructions](task_interface.py) |
| Analyze email, network identity and log evidence | [Specialist logic](../cyclic_threat_detector/agents/investigation.py) · [Analysis and synthesis](analysis_engine.py) · [Prompts](prompts.py) |
| Control revisions and information sharing | [Condition logic](revision_control.py) · [Communication protocol](communication_protocol.py) · [Mock tests](../tests/test_revision_control.py) |
| Record decisions and score each repetition | [Assessment schema](../state/assessment.py) · [Decision metrics](decision_metrics.py) · [Paired analysis](repeated_analysis.py) |
| Reconstruct the published scores | [Offline verifier](../submission/verify.py) · [Export format](../submission/README.md) |

The [workflow checks](../README.md#run-the-workflow-checks) use [evaluate_comparison.py](../evaluate_comparison.py) in dry-run mode. The [study runner](../freeze_study.py) and [analysis program](../analyze_study.py) support new studies. Live inference requires [provider settings](../.env.example) and can incur charges.

## Dataset builders

The [dataset timeline](../data/README.md#controlled-dataset-history) links each version to its builder and first audit. Run the [builders](builders/) as Python modules from the repository root after [installing the dependencies](../README.md#run-the-workflow-checks). Use a fresh output directory to preserve the published files.

```sh
python -m tools.builders.build_architecture_tasks --output tmp/rebuild-v1/tasks.json
python -m tools.builders.build_competition_tasks --help
python -m tools.builders.build_configuration_tasks --help
```

The first command rebuilds the original 360 scenarios. The other two show the options for controlled V7 and configuration V2. The [link builder](builders/build_link_truth.py) generates separate relationship annotations.

## Earlier scripts

Historical audit snapshots retain the paths used at the time. For a root-level `build_*.py` script listed in the dataset timeline, use `python -m tools.builders.<module_name>` without the `.py` extension.

The [earlier evaluation builder](legacy/build_evaluation_tasks.py) belongs to a separate 40-case benchmark. Its module is `tools.legacy.build_evaluation_tasks`. The [baseline-only](legacy/evaluate_pipeline.py), [cyclic-only](legacy/evaluate_cyclic_pipeline.py) and [log-only](legacy/evaluate_baselines.py) runners also live in [legacy/](legacy/). The log-only experiment requires local log files outside this release. All published results can be checked [offline](../README.md#check-the-results).

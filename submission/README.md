# Data and decision exports

| Study | Input panel | Decisions | Provenance |
| --- | --- | --- | --- |
| Controlled | [Tasks](../data/architecture_v7/tasks.json) | [2,808 rows](results/controlled.csv) | [Manifest](results/controlled.json) |
| Configuration | [Tasks](../data/architecture_configuration_v2/tasks.json) | [2,592 rows](results/configuration.csv) | [Manifest](results/configuration.json) |

Each panel includes development, validation and test data. Select `split == "test"` in the corresponding task file and join on `scenario_id`. Each test case has nine rows across three arms and three repetitions. The combination of study, repetition, arm and scenario ID identifies an attempt. The main comparison selects `scenario_type == "binding"` and uses `ground_truth_correlated`. The separate activity endpoint uses `ground_truth_malicious`. Group scores by `family_id` within each repetition.

## Reading a row

| Field | Meaning |
| --- | --- |
| `repetition`, `arm`, `scenario_id` | Run number, workflow condition and synthetic case identifier. |
| `activity` | Final activity classification. `suspicious_no_confirmed_detection` means the workflow did not confirm a detection. |
| `association` | Decision on whether the observed sources support a link. |
| `completion` | Workflow telemetry category. A complete attempt can still be wrong or abstain. A partial workflow can still have a usable final result. |
| `known_tokens`, `known_credits` | Captured token count and provider-reported cost in OpenRouter credits. Empty fields indicate no known value. |
| `tokens_complete`, `credits_complete` | Coverage flags. A zero marks incomplete reporting, so the known amount can be only a partial total. |
| `row_sha256` | SHA-256 digest of the original private result file, retained for comparison with the source archive. |

For both decisions, `affirmative` and `negative` are explicit answers. `abstention_unknown` and `execution_error` remain in the denominator. An unanswered item is incorrect for the binding score and contributes to neither false links nor correct rejections. See the [decision rules](../tools/decision_metrics.py).

## What can be reproduced

From the root, `python -m submission.verify --check-data` checks the panel files and exported CSVs against the manifests, validates synthetic policy semantics, checks the full schedule and reconstructs the binding results. It compares scores with the archived analysis using the same [paired resampling implementation](../tools/repeated_analysis.py). It does not contact a provider.

The manifests retain the study lock identifier, design and data checksums, requested model settings, investigation budget, conditions, repetition count, endpoint and analysis policy. Routing settings describe the request. Individual responses may come from different backends. Raw request and response text, exception traces, machine-specific execution locks and detailed run ledgers are kept separately. Their omission limits independent inspection of raw model behavior, original file digests and trace-level diagnostics.

The additional mechanism, renderer, uncertainty and presentation datasets are synthetic regression fixtures. The [v6 panel](../data/architecture_v6/tasks.json) is the exact parent required to rebuild the uncertainty fixture. These datasets contribute no extra attempts to either result table.

## Regenerating the exports from the original archive

[The maintainer exporter](export_attempts.py) requires the original local study directories, their plans, the iteration 091 trace reviews and the project dependencies. From that workspace, use a new output directory.

```sh
python -m submission.export_attempts tmp/reexport
```

The exporter checks each plan against its ledger and schedule, verifies the original result hashes and evidence-access status, and checks aggregate decision counts against the saved trace reviews. It writes only the listed columns and a portable manifest. It refuses to overwrite an existing output file. The public files are sufficient for score verification without this step.

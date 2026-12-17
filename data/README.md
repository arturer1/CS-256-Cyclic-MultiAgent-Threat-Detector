# Synthetic datasets

[Project guide](../README.md#project-guide) · [Results](../reports/README.md) · [Audit history](../docs/audit-history/README.md)

## Which files produced the results?

| Study | Tasks | Test cases | Exported decisions |
| --- | --- | ---: | ---: |
| Controlled comparison | [Architecture V7](architecture_v7/tasks.json) | 312 | [2,808](../submission/results/controlled.csv) |
| Supporting comparison | [Configuration V2](architecture_configuration_v2/tasks.json) | 288 | [2,592](../submission/results/configuration.csv) |

Select `split == "test"` in the matching task file and join the decisions by `scenario_id`. Each test case appears in three conditions and three repetitions. Only the 96 binding cases per repetition in the controlled study contribute to its association score. The [configuration grid](../docs/configuration_studies/configuration_grid_v2.json) contains 36 groups, all testing binding. See the [export guide](../submission/README.md) for scoring and missing outputs.

## Controlled dataset history

The seven versions reuse the same 18 synthetic narrative families. Each directory includes a task list, a manifest, source records and the inputs prepared for the agents. The first audit for each version records the SHA-256 digest of its `tasks.json`. Earlier versions preserve the original limitations and labels. Only the 312 test cases from V7 contributed to the controlled study. The supporting study used [configuration V2](architecture_configuration_v2/).

| Version | Cases | Change | First audit | Builder |
| --- | ---: | --- | --- | --- |
| [V1](architecture_v1/) | 360 | Introduced destination binding, authorization and control scenarios. | [000](../docs/audit-history/iterations/iteration_000.md) | [Source](../tools/builders/build_architecture_tasks.py) |
| [V2](architecture_v2/) | 468 | Added six authorization scope variations per family. | [007](../docs/audit-history/iterations/iteration_007.md) | [Source](../tools/builders/build_repaired_tasks.py) |
| [V3](architecture_v3/) | 468 | Added validity intervals to hostname and address mappings. | [009](../docs/audit-history/iterations/iteration_009.md) | [Source](../tools/builders/build_temporal_tasks.py) |
| [V4](architecture_v4/) | 468 | Recorded email delivery time separately from the sender's timestamp. | [010](../docs/audit-history/iterations/iteration_010.md) | [Source](../tools/builders/build_receiver_timed_tasks.py) |
| [V5](architecture_v5/) | 468 | Removed a closing sentence that appeared only in malicious emails. | [025](../docs/audit-history/iterations/iteration_025.md) | [Source](../tools/builders/build_wording_tasks.py) |
| [V6](architecture_v6/) | 468 | Replaced preclassified log entries with simulated HTTP requests. | [026](../docs/audit-history/iterations/iteration_026.md) | [Source](../tools/builders/build_raw_observation_tasks.py) |
| [V7](architecture_v7/) | 468 | Added repeated events, competing requests and historical network mappings. | [027](../docs/audit-history/iterations/iteration_027.md) | [Source](../tools/builders/build_competition_tasks.py) |

## Travel reimbursement example

In V1, both cases contain the same suspicious travel reimbursement email. The log records a blocked submission to `198.51.100.13`. Compare the network records for the hostname in the email.

| Prepared input | Address of `travel-documents.example` | Does the log match the email destination? |
| --- | --- | --- |
| [b000](architecture_v1/inputs/2614fbc35990af8a796056b64212634924c6ce4c8fa49f69c8476751d4dc58dd.json) | `198.51.100.13` | Yes |
| [b001](architecture_v1/inputs/e5119435d73c4d8cea2244727e19f7be253e19ee9e034265ea452fe5bcdf048f.json) | `198.51.100.14` | No |

The activity label stays positive in both cases. The association label changes because the logged destination matches the email hostname only in the first case. This pair illustrates the original design. The final controlled study used V7.

## Reading a version

- [tasks.json](architecture_v7/tasks.json) contains the case IDs, split assignments, expected decisions and references to the evidence. The labels are for evaluation.
- [sources/](architecture_v7/sources/) holds the source records. [inputs/](architecture_v7/inputs/) holds the prepared observations identified by each task's `frozen_inputs.file`.
- [tasks.manifest.json](architecture_v7/tasks.manifest.json) records the dataset metadata and checksum. The [builder instructions](../tools/README.md#dataset-builders) show how to regenerate a version in a separate directory.

## Other datasets

The [mechanism](architecture_mechanism_v1/), [renderer](architecture_renderer_v1/), [uncertainty](architecture_uncertainty_v1/) and [presentation](architecture_presentation_v2/) directories supply regression tests. They contribute no rows to the two studies.

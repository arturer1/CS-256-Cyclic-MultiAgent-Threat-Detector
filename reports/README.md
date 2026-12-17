# Results and supporting files

[Project guide](../README.md#project-guide) · [Datasets](../data/README.md) · [Scoring rules](../docs/README.md) · [Offline verification](../README.md#check-the-results)

Start with the [two-study results](iteration_091_two_study_results_001.md) for the comparison, failures and costs. All three conditions missed every opportunity to correctly reject a negative binding case. Both intervals for the difference between cyclic and independent revision include zero.

| Study | Analysis | Individual attempts | Settings and checksums |
| --- | --- | --- | --- |
| Controlled | [Analysis JSON](iteration_091_controlled_analysis_001.json) | [2,808 CSV rows](../submission/results/controlled.csv) | [Manifest](../submission/results/controlled.json) |
| Supporting configuration | [Analysis JSON](iteration_091_configuration_analysis_001.json) | [2,592 CSV rows](../submission/results/configuration.csv) | [Manifest](../submission/results/configuration.json) |

To trace a decision, match the CSV row's `scenario_id` to the [controlled](../data/architecture_v7/tasks.json) or [configuration](../data/architecture_configuration_v2/tasks.json) task file. The [export guide](../submission/README.md) explains the columns, including how abstentions and errors count.

## Limits on interpretation

- The [judge development check](iteration_096_judge_development_report_001.md) produced 10 valid assessments out of 24. Judge scores were excluded from the comparison.
- The [experimental closeout](../docs/audit-history/EXPERIMENTAL_CLOSEOUT.md) explains which claims the evidence supports. The [final issue register](../docs/audit-history/issue_register_096.json) tracks the remaining limitations.

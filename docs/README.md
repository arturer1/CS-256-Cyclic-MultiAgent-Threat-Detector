# Methods and audit record

[Project guide](../README.md#project-guide) · [Source code](../tools/README.md) · [Dataset history](../data/README.md) · [Results](../reports/README.md)

## Experimental design

| Question | Documentation |
| --- | --- |
| What information could each specialist request and receive? | [Bounded communication protocol](BOUNDED_COMMUNICATION_PROTOCOL.md) |
| How did the experiment check which observations reached each stage? | [Evidence access policy](EVIDENCE_ACCESS_POLICY.md) |
| How were the synthetic labels checked? | [Separate semantic checker](SEPARATE_SEMANTIC_CHECKER.md) |
| How were failures, missing answers and abstentions handled? | [Failure and denominator policy](FAILURE_AND_DENOMINATOR_POLICY.md) |
| How were scores and uncertainty intervals calculated? | [Repeated study analysis](REPEATED_STUDY_ANALYSIS.md) |
| How were tokens and costs counted? | [Resource usage](RESOURCE_USAGE.md) |

The [evaluation plan](EVALUATION_PLAN.json) includes earlier experimental designs. The [controlled](../submission/results/controlled.json) and [configuration](../submission/results/configuration.json) manifests identify the settings and files used for the reported results.

## Audit record

Read the [experimental closeout](audit-history/EXPERIMENTAL_CLOSEOUT.md) for the final assessment. The [issue register](audit-history/issue_register_096.json) preserves all 70 issue IDs. The [iteration index](audit-history/README.md) links all 97 reviews in chronological order. For the first review of each dataset version, use the [V1–V7 timeline](../data/README.md#controlled-dataset-history).

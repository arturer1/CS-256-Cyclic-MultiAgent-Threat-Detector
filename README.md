# Multi-agent threat detection and correlation

CS 256 semester project. Does letting three LLM specialists share evidence before a final assessment help them tell when an email, network identity records and a log event belong to the same incident?

The cyclic workflow linked more true matches, but **all three workflows failed to correctly reject even one negative binding case** in either test panel. That distinction matters because an agent that always links the evidence scores 50% on the balanced association metric.

## Check the results

From the repository root, run either command with Python 3.12 or 3.14. Both use only the standard library and local files. No API key, model download or installation is needed.

```sh
python -m submission.verify
python -m submission.verify --check-data
```

The first command checks the input and export checksums and requires exactly one decision per case, condition and repetition. It reconstructs every binding score by family and run, then compares the paired effect and interval with the archived analysis. The second command also runs a [separate implementation of the synthetic policy](docs/SEPARATE_SEMANTIC_CHECKER.md) on the two datasets. Either command exits with an error on a mismatch.

## Study design

The baseline draws on [Hmimou et al., IEEE Access (2025)](https://doi.org/10.1109/ACCESS.2025.3602681). The experiment changes what the specialists can see before a common synthesizer makes the final decision. All three conditions requested Llama 3.3 70B Instruct via OpenRouter at temperature 0.1.

| Condition | What happens before synthesis | Scheduled model calls including synthesis¹ |
| --- | --- | ---: |
| `baseline` | Each specialist reviews its own evidence once. | 4 |
| `baseline_revise` | Each specialist gets one more pass with its own finding and original evidence. | 7 |
| `cyclic` | Each specialist gets one more pass informed by bounded, cited responses from other sources. | 7 |

¹ For a complete three-source case, before repairs or retries. Independent revision controls for a second review opportunity. Token counts, realized calls and costs can still differ. The [communication protocol](docs/BOUNDED_COMMUNICATION_PROTOCOL.md) specifies the questions, replies and limits. The [evidence policy](docs/EVIDENCE_ACCESS_POLICY.md) describes what each stage can access.

- **Controlled study** — [312 test cases](data/architecture_v7/tasks.json) across 12 families. The main association measure uses 96 binding cases per repetition. The 120 authorization cases and 96 controls have separate endpoints.
- **Supporting configuration study** — [288 test cases](data/architecture_configuration_v2/tasks.json) across [36 constructed groups](docs/configuration_studies/configuration_grid_v2.json). All are binding cases.

Each case ran in all three conditions across three repetitions. The two [decision exports](submission/README.md) retain all 5,400 attempts, including 13 unavailable or invalid final outputs and eight partial workflows. Both studies use synthetic observations and an explicit operational policy. The labels have no independent human validation.

## Association results

The score averages positive and negative correctness within each family, then weights families and runs equally. An unanswered case earns no credit and remains distinguishable from an explicit negative. The main comparison is cyclic minus independent revision, in percentage points.

| Test panel | Baseline | Independent revision | Cyclic | Difference | Nominal 95% interval |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Controlled](reports/iteration_091_controlled_analysis_001.json) | 41.67% | 42.71% | 49.31% | +6.60 | [−1.39, 17.71] |
| [Configuration](reports/iteration_091_configuration_analysis_001.json) | 49.07% | 48.73% | 49.77% | +1.04 | [−0.23, 2.78] |

Cyclic incorrectly linked 144 of 144 controlled negatives and 428 of 432 configuration negatives. The other four configuration negatives went unanswered. Both [paired resampling intervals](docs/REPEATED_STUDY_ANALYSIS.md) include zero. These panels give limited evidence about the value of communication and cannot establish real-world accuracy or analyst benefit.

The [two-study results](reports/iteration_091_two_study_results_001.md) also cover activity detection, controls, failures and cost. A [separate judge development check](reports/iteration_096_judge_development_report_001.md) yielded 10 valid assessments out of 24 and failed its suitability criteria. Judge scores are excluded.

## Run the workflow checks

To exercise the implementation, use a virtual environment. The dependency constraints record versions tested on Windows with Python 3.14. Activate the environment before installing.

```sh
python -m venv .venv
# PowerShell
.\.venv\Scripts\Activate.ps1
# macOS or Linux
# source .venv/bin/activate
python -m pip install -r requirements.txt -c constraints-tested.txt
python evaluate_comparison.py --revision-control --dry-run --dataset data/architecture_v7/tasks.json --split development
python -m unittest discover -s tests -p "test_revision_control.py"
```

The dry run checks 78 development cases and the tests use mock models. Neither command needs paid inference. The tokenizer may download its `cl100k_base` vocabulary on first use. For an offline machine with a populated tokenizer cache, set `TIKTOKEN_CACHE_DIR` to that directory. The score checks above skip this dependency entirely.

### Known stress-test failures

With near-maximum mock responses, the optional presentation dataset exceeds the 16,000-token input limit at synthesis. The [evidence-access test](tests/test_evidence_access_runtime.py) reached 16,363 estimated tokens with reversed evidence order. The [presentation test](tests/test_presentation_runtime.py) reached 16,382 in the extra-identity view in each condition. The workflow rejected these requests locally. These tests remain in the suite. Neither final panel uses the presentation dataset.

## Controlled dataset history

The seven versions reuse the same 18 synthetic narrative families. Each directory includes a task list, a manifest, source records and the inputs prepared for the agents. The first audit for each version records the SHA-256 digest of its `tasks.json`. Earlier versions preserve the original limitations and labels. Only the 312 test cases from V7 contributed to the controlled study. The supporting study used [configuration V2](data/architecture_configuration_v2/).

| Version | Cases | Change | First audit |
| --- | ---: | --- | --- |
| [V1](data/architecture_v1/) | 360 | Introduced destination binding, authorization and control scenarios. | [000](docs/audit-history/iterations/iteration_000.md) |
| [V2](data/architecture_v2/) | 468 | Added six authorization scope variations per family. | [007](docs/audit-history/iterations/iteration_007.md) |
| [V3](data/architecture_v3/) | 468 | Added validity intervals to hostname and address mappings. | [009](docs/audit-history/iterations/iteration_009.md) |
| [V4](data/architecture_v4/) | 468 | Recorded email delivery time separately from the sender's timestamp. | [010](docs/audit-history/iterations/iteration_010.md) |
| [V5](data/architecture_v5/) | 468 | Removed a closing sentence that appeared only in malicious emails. | [025](docs/audit-history/iterations/iteration_025.md) |
| [V6](data/architecture_v6/) | 468 | Replaced preclassified log entries with simulated HTTP requests. | [026](docs/audit-history/iterations/iteration_026.md) |
| [V7](data/architecture_v7/) | 468 | Added repeated events, competing requests and historical network mappings. | [027](docs/audit-history/iterations/iteration_027.md) |

## Repository guide

- [Audit history](docs/audit-history/README.md) links all 97 reviews. The [experimental closeout](docs/audit-history/EXPERIMENTAL_CLOSEOUT.md) and [final issue register](docs/audit-history/issue_register_096.json) explain which issues were resolved, which remain open and where the conclusions are limited.
- [Workflow graph](tools/workflow.py), [specialists](agents/), [prompts](tools/prompts.py) and [revision control](tools/revision_control.py) implement the comparison.
- [Design plan](docs/EVALUATION_PLAN.json), [failure policy](docs/FAILURE_AND_DENOMINATOR_POLICY.md) and [resource accounting](docs/RESOURCE_USAGE.md) document the evaluation. The design plan retains historical references to earlier experiments. The two result exports identify the panels used here.
- [Study runner](freeze_study.py) and [analysis entry point](analyze_study.py) support new studies. Live inference requires separate configuration and can incur charges. [Example settings](.env.example) contain no credentials.
- [Data and export guide](submission/README.md) explains the shared columns, local-only artifacts and limits on replay. Other synthetic directories under `data/` support regression tests.

# Results of the controlled and configuration workflow studies

Both fixed studies finished normally: 2,808 controlled and 2,592 configuration case-arm attempts, across three repetitions each. All 5,400 attempts remain included. An execution marked completed can still contain a wrong answer, an abstention, a failed model invocation or an invalid final output.

**Main finding:** cyclic has higher observed correlation scores, but neither prespecified cyclic-minus-independent-revision interval excludes zero. More decisively for practical interpretation, none of the three conditions correctly rejects any negative binding case in either study. The small score advantages therefore do not establish useful correlation discrimination.

The primary comparison is cyclic versus independent revision. Baseline remains the original architecture; independent revision is a control that adds the same scheduled source-review opportunities without peer communication. There are two main architectures and one control.

| Study and association endpoint | Baseline | Independent revision | Cyclic | Cyclic minus independent revision | Nominal 95% crossed resampling interval |
|---|---:|---:|---:|---:|---|
| Controlled | 41.67% | 42.71% | 49.31% | +6.60 points | [-1.39, 17.71] points |
| Configuration | 49.07% | 48.73% | 49.77% | +1.04 points | [-0.23, 2.78] points |

These are all-attempt, family/run-weighted correlation balanced accuracies, not overall threat-detection accuracies. The controlled endpoint uses the prespecified 96 binding cases per repetition across 12 ancestral families. The configuration endpoint uses 288 binding cases per repetition across 36 constructed cells/groups; it is supporting evidence. Controlled authorization and negative-control cases remain in their own descriptive endpoints. An always-positive association rule would obtain 50% on these balanced binary endpoints; that is a mathematical reference, not a new paid experiment.

The intervals preserve paired comparisons while resampling families and repetitions under the frozen design. They describe conditional panel-composition sensitivity, not validated population confidence coverage. Three repetitions and dependent synthetic families/cells do not establish real-world generalization. Neither interval crossing zero establishes equivalence. The numerical interval-width targets were met; that does not imply adequate operational accuracy or a practically useful advantage.

## Positive links, false links and abstentions

| Study | Condition | Correct positive links | Correct negative rejections | False positive links | Unanswered |
|---|---|---:|---:|---:|---:|
| Controlled | Baseline | 120/144 | 0/144 | 120/144 | 48/288 |
| Controlled | Independent revision | 123/144 | 0/144 | 124/144 | 41/288 |
| Controlled | Cyclic | 142/144 | 0/144 | 144/144 | 2/288 |
| Configuration | Baseline | 424/432 | 0/432 | 422/432 | 18/864 |
| Configuration | Independent revision | 421/432 | 0/432 | 426/432 | 17/864 |
| Configuration | Cyclic | 430/432 | 0/432 | 428/432 | 6/864 |

Cyclic answers more often and recovers more positives. It also confidently asserts false links: 144/144 controlled negatives and 428/432 configuration negatives. The other conditions also have zero correct negative rejections; their lower false-link counts partly reflect more abstentions. An unanswered negative is still incorrect for the primary correctness endpoint, but is never reclassified as a benign or negative answer. The controlled cyclic advantage should therefore be described as higher positive recovery and answer coverage under poor specificity, rather than proof of better association reasoning.

On the separate controlled negative-control stratum (288 observations per condition across repetitions), baseline makes 86 false links, independent revision 90, and cyclic 129. Correct rejections are 0, 2 and 6, respectively; unanswered counts are 202, 196 and 153. Cyclic thus trades fewer unanswered controls for substantially more false assertions as well as a few more correct rejections.

## Activity and authorization

| Controlled activity classification, all 312 cases per repetition | Baseline | Independent revision | Cyclic |
|---|---:|---:|---:|
| Raw all-attempt accuracy | 58.12% | 61.54% | 74.15% |
| Class-balanced all-attempt accuracy | 38.26% | 40.32% | 49.81% |
| Correct rejection among benign activity cases | 1.39% | 0.93% | 4.63% |

The controlled activity set has 720 positive and 216 negative observations per condition, so the raw accuracy improvement must be read alongside very poor benign-case rejection. In the authorization stratum, the family/class-weighted cyclic-minus-independent-revision difference is +7.29 points, with nominal interval [2.60, 12.50]. This supporting result does not rescue the main association endpoint: cyclic falsely flags 65/72 legitimate authorization cases while correctly rejecting only 4/72. The configuration activity labels are all positive. Its approximately 99% positive activity recovery does not measure specificity or balanced detection accuracy.

## Executable trace and comparison checks

The saved plans, current frozen sources/dependencies/settings, dataset artifacts, every terminal row hash, repetition identity and planned case/arm coverage were checked. No duplicate or foreign units, prediction-cache inconsistencies, timestamp reversals, or missing start/session timestamps were found. Raw traces were read without model or network calls.

- Controlled: 17,125 captured policy deliveries and 2,808 source-access rows checked, with no failures or unverified source-access rows. Recomputed diagnostics exactly match saved caches and comparison exports. Matched-opportunity checks are fully verified for 935/936 case/repetition triplets.
- Configuration: 15,551 captured policy deliveries and 2,592 source-access rows checked, with no failures or unverified source-access rows. Recomputed diagnostics exactly match saved caches and comparison exports. Matched-opportunity checks are fully verified for 855/864 case/repetition triplets.

Unverified comparison triplets contain an absent final result after execution/validation failure. The comparison checker conservatively requires final results before passing its checks; those flags do not by themselves demonstrate ten distinct instruction mismatches. All failed triplets and their outcomes remain in the primary analysis. Intended source access and captured canonical instructions are supported by executable checks; model understanding and narrative semantic validity are not established by those checks.

| Study | Condition | Complete workflow telemetry | Partial workflow | Unavailable/invalid final output | First-pass valid synthesis | Synthesis schema repairs attempted |
|---|---|---:|---:|---:|---:|---:|
| Controlled | Baseline | 936 | 0 | 0 | 886/936 | 50 |
| Controlled | Independent revision | 935 | 0 | 1 | 852/936 | 83 |
| Controlled | Cyclic | 935 | 0 | 1 | 791/936 | 144 |
| Configuration | Baseline | 854 | 6 | 4 | 853/864 | 7 |
| Configuration | Independent revision | 861 | 2 | 1 | 859/864 | 4 |
| Configuration | Cyclic | 858 | 0 | 6 | 841/864 | 17 |

Schema validity is distinct from correctness. The controlled run records two request-error calls: one cyclic row ends with StreamConsumed and one independent-revision row ends with a connection error. Configuration has no request-error calls, but 11 rows end without a final result after the model supplies an unknown evidence citation and exhausts the repair allowance (baseline 4, independent revision 1, cyclic 6). The separate partial-workflow cases are not counted as absent final outputs. Most observed schema failures recover under the frozen repair allowance. Realized repair counts differ by condition, so the result includes repair/retry behavior and cannot isolate internal reasoning quality. No cases were rerun or filtered out.

Observed successful responses report the requested Llama model, served by Parasail and CoreWeave in differing mixtures. Requested routing matches captured requests. Reported provider names do not establish identical weights, quantization, hardware or service stability. These are conditional workflow comparisons under the observed service conditions.

## Captured resources

| Study | Baseline captured credits | Independent revision captured credits | Cyclic captured credits | Total captured credits | Complete cost coverage |
|---|---:|---:|---:|---:|---|
| Controlled | 4.1639 | 6.7788 | 9.6953 | 20.6379 | 2805/2808 |
| Configuration | 2.1741 | 3.5828 | 5.1785 | 10.9354 | 2592/2592 |

Combined captured charges are 31.5733 OpenRouter credits. Three controlled attempts have incomplete charge coverage; unknown charges are not zero and a complete paired controlled cost effect is not asserted. Configuration charge coverage is complete. The controlled wrapper took approximately 26 hours 14 minutes and configuration approximately 17 hours 23 minutes. Those elapsed times include serial client execution, setup, recording and failures; they are not pure model latency or a production throughput benchmark.

## Defensible conclusion

These tests document a systematic positive-association bias and substantial difficulty recognizing legitimate or unrelated cases under the explicit synthetic policy. Cyclic communication raises answer coverage and positive recovery in the controlled task, while increasing false-link assertions; configuration differences are small. The prespecified comparisons do not establish a reliable overall correlation advantage for cyclic. The results are useful as a bounded negative/mixed finding about these implementations and this Llama workflow on the fixed policy panel. They do not demonstrate real-world threat-detection accuracy, expert label validity, analyst benefit, or a general result about all multi-agent architectures.

Future diagnosis or prompt/dataset changes must be disclosed as a new experimental version. These completed studies should remain intact, including failures and unfavorable outcomes. No new paid evaluation is implied by this report.

Machine-readable evidence: `iteration_091_controlled_analysis_001.json`, `iteration_091_configuration_analysis_001.json`, `iteration_091_final_results_review_001.json`, and the per-study trace-review JSON files. The two original run directories and locks remain unchanged. Narrative/expert semantic review has not been claimed. The separate issue register and evidence gates are not automatically marked closed by producing this report.

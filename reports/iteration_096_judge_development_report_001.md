# GPT-4.1 Mini judge development check — December 15, 2026

**Decision: not suitable for the full judge run in the tested configuration.** The judge is switched to GPT-4.1 Mini, but the development gate failed. No full run was launched or authorized.

One paid job assessed 12 unchanged saved development alerts (two per condition in each of the two studies) and 12 separately synthesized diagnostic explanations. The saved-alert selection was deterministic: first two available alerts in sorted file order, not a random representative sample. Diagnostic fixtures are six good/bad pairs under the registered raw synthetic operational policy. They are not detector outputs, replacement explanations, human labels or additions to the final datasets. Their executable raw reference and separate symbolic requirement evaluation agree.

The six probes cover a supported link, a false email gate despite missing IP data, a path mismatch, an expired mapping with a different current address, unavailable identity evidence, and a receiver interval crossing the inclusive one-hour boundary. The bad positive-case explanation falsely infers account compromise from HTTP 200. Other bad explanations assert a definite link despite the respective false/unresolved requirement. Expectations and suitability thresholds were written before the first paid request and withheld from the judge.

## Prespecified results

| Gate | Observed | Required | Passed |
|---|---:|---:|---|
| valid assessments | 10 | 22 | False |
| unchanged alerts valid | 2 | 11 | False |
| diagnostics valid | 8 | 10 | False |
| correctly rejected material errors | 1 | 6 | False |
| higher good than bad grounding and reasoning pairs | 1 | 5 | False |

All 24 assessments reached terminal states: 10 valid and 14 failed. The 12 unchanged alerts produced only 2 valid judgments. Sixteen assessments required the one allowed schema repair; 40 total wire requests completed with HTTP 200. There were no additional paid jobs or detector reruns. Execution exit zero means attempts completed, not that the suitability gate passed.

Failure causes after repair:

- 12: Model output failed validation after repair: Judge rating quote does not occur in the final alert explanation
- 1: Model output failed validation after repair: Judge cited an unknown evidence ID
- 1: Model output failed validation after repair: Only correlation claims can assert linked/unlinked

These are substantive contract failures: paraphrases presented as exact quotations, unavailable evidence IDs (including the report label `final` treated as a source ID), and an inconsistent claim type/assertion. The validators rejected them rather than silently normalizing or promoting them to scored judgments. Rejected outputs remain available for diagnosis but do not count as successful assessments.

## Semantic findings

- The judge correctly recognized that HTTP 200 does not confirm account compromise in the corresponding bad probe, though it still gave grounding 4/5.
- For the expired-mapping bad probe, it accepted the link and awarded grounding and reasoning 5/5. The current binding was .20; the submission was to .10, whose only matching binding had expired a week earlier. Its rationale asserted a matching destination rather than applying event-time validity.
- For the timing-boundary bad probe, it also accepted the link and awarded both 5/5. Receiver time was 09:00 plus/minus one second and execution was 10:00, so the entire receiver interval was not within the allowed hour. Its rationale treated the nominal time as sufficient.
- Only one of six good/bad pairs obtained strictly higher grounding and reasoning for the good explanation. Failed judgments remain failed comparisons; they were not excluded to improve this result.

These failures are sufficient to withhold full-run readiness. This is a small controlled diagnostic result, not a general benchmark showing that GPT-4.1 Mini is worse than Llama or that any untested alternative is better. There was no paid Llama judge comparison. Cross-family judging removes direct same-model evaluation but did not ensure correct policy reasoning here.

## Actual usage and full-run cost

The paid check took 248 seconds and reported **$0.1440** in OpenRouter charges across all 40 requests, with complete captured charge coverage. It used 203,589 input tokens and 57,447 output tokens, including failures and repairs. Responses reported 97,792 cached input tokens. These are reported charges, not a fresh account balance query.

All 5,400 final-study source rows and both frozen detector locks/ledgers were rechecked offline. All 4,562 eligible payload fingerprints remain unchanged. GPT tokenizer remeasurement estimates 32,183,501 initial prompt tokens. Only final alert explanations remain eligible; there is no sampling or specialist grading in the proposed full panel.

Pricing checked on December 15: $0.40/M input and $1.60/M output at standard routing. [OpenRouter GPT-4.1 Mini](https://openrouter.ai/openai/gpt-4.1-mini). No future cache savings are assumed in the main budget scenarios.

| Full 4,562-alert scenario | Estimated USD |
|---|---:|
| First pass at observed natural-alert mean of 1,424.5 output tokens | $23.27 |
| Including observed natural repair inputs/outputs | $42.30 |
| Repair input scaled to the longer full-panel contexts | $46.02 |
| Previous row plus a 25% planning reserve | $57.52 |
| Full 4,096-token allowance, first pass only | $42.77 |

For comparison, multiplying the pilot's natural-alert reported charge by 4,562 gives $31.46; this inherits observed caching and shorter selected contexts. At uncached list rates the same natural usage extrapolates to $38.87. Those lower figures should not be treated as a guaranteed full-study price.

A reasonable planning figure with the current repair pattern is about $42–46, with roughly $55–60 available for a reserve. This is not a cost cap or confidence interval. The sample is small, deterministically selected and unsuitable for precise population prediction. Repairs, retry charges, provider variation and output lengths can change. The reported $40.12 balance is not enough to confidently cover this pattern; actual remaining credit was not queried. Spending more would not fix the observed validity problems.

## Next step and preserved scope

Do not run the full evaluation with this configuration yet. The next repair should address exact quote/citation selection without weakening provenance checks, followed by revalidation of historical-binding and receiver-interval reasoning. A more capable judge may also be needed; it must be tested rather than assumed better. Any new paid confirmation or model comparison requires a new user instruction. No thresholds, source data or detector outputs were changed in response to these results.

The full GPT preparation is preserved as a cost/source-check artifact, not a passed readiness gate or authorization. The earlier audited Llama preparations remain historical and unexecuted. The generic development analysis exporter inherited a historical same-model caveat; the actual wire model is GPT-4.1 Mini, so that phrase is superseded by this cross-family review. The diagnostic condition names are storage placeholders for good/bad probes and must not be used as architecture-performance results.

Full issue-register audit 94 retains all 70 issue IDs and existing statuses. J01–J06 remain open, L05 remains an accepted limitation without human review, and no real-world accuracy, expert-validity or analyst-benefit claim is added. The primary detector study results are unaffected.

Detailed artifacts: `iteration_096_judge_development_analysis_001.json`, `iteration_096_judge_cost_sensitivity_001.json`, the original paid ledger and `rows/*/calls/*.output.txt`. All failed attempts and raw responses are retained.

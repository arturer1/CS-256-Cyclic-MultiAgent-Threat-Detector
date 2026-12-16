# Full public-record access

Controlled comparisons now use `full_public_records_v1`. Before detector construction, the pipeline selects the complete unique public evidence union for every case in the component. If any record cannot fit the common 6,000-token selection allowance, the run stops with the case ID and omitted evidence IDs. It does not silently score a full-information label against a truncated source batch. Conflicting records with the same evidence ID are also rejected. The same selector and allowance apply to all three architectures.

The full union fitting implies every deduplicated subset fits in any order: selection costs are positive, computed per complete record, and independent of position. This covers specialist primaries, source-local reviews, peer-informed reviews and common synthesis. Public records retain their original text/native formats and source fields. The current corpus is unchanged; there is no content truncation, relabelling, larger allowance or new dataset version for this repair.

## What was checked

All 2,268 current cases passed the source-retention check. These include dependent views and must not be counted as independent incidents.

| Component | Cases | Largest complete source-union selection cost |
| --- | ---: | ---: |
| Complete primary | 468 | 5,550 |
| Partial-evidence uncertainty | 864 | 1,876 |
| Mechanism exclusions | 144 | 1,755 |
| Renderer exclusions | 144 | 1,527 |
| Paired presentation | 648 | 5,883 |

These costs use the selector's `cl100k_base` estimate and per-record overhead, not the provider's complete request usage. They are source-bound finite-corpus measurements. Future data/record-format/selector changes require the preflight again.

Actual-workflow fixtures select the largest source case in each component and run all three architectures with forward/reversed evidence order. Synthetic outputs fill the declared allowance and deliberately trigger one citation-repair request in synthesis. The checks compare every captured selected record to its frozen original and verify no omissions, appropriate complete/partial status and requests within the common prompt estimate. These are engineering checks, not empirical model accuracy or universal capacity guarantees. Intentionally incomplete observations retain their partial status.

The unchanged typed labels and independent semantic checks still define answerability. Full retention of an intrinsically insufficient source does not turn an unknown association into a binary label. Retaining every source fact preserves the existing observable target; it does not certify expert validity, causation, deployment realism or correct model reasoning.

## Runtime witnesses and scoring

Every recorded model attempt, including repair/error/local-rejection attempts, carries `evidence_selection`: exact selected IDs, omitted IDs, domain counts and a canonical source-record hash. Saved prompts remain available for inspection. The controlled runtime additionally rejects selection omissions before inference.

For controlled runs, `evidence_access` compares the captured records with the validated frozen source bundle. Each specialist request must retain its own complete source; synthesis must retain the complete public union. Every selected peer record must match a public frozen record exactly. Silent drops, changed source facts, unknown records and forged selection witnesses fail this check. Such predictions receive no binary, operational-state or correct-empty-graph credit; their output and failure remain saved. Missing/no request witnesses are explicitly unverified, not a successful access check. Engineering mocks and historical traces without requests cannot certify this property.

Summaries retain every planned attempt and report verified/invalid/unverified cases, request-witness coverage, exact omitted IDs, local context rejections and maximum request estimates. This complements completion diagnostics and all-attempt scores. It does not replace shared-instruction/review checks or semantic citation validation.

Frozen studies bind the full access policy and source-access digest, cross-check it against the actual preflight at execution, and preserve source/annotation/runtime hashes. Rehashing a manually changed policy does not bypass the actual-source check. Source/request-policy changes require a new disclosed study lock.

## Selection capacity and complete requests differ

The 6,000-token selector covers source records. A complete request also contains instructions, schema, public task metadata, prior findings and peer assessments. Its separate common request ceiling remains enforced by `structured_llm`; oversized requests are saved as local rejections and receive no correctness credit. Actual provider tokenization and backend behavior remain empirical limitations. The current full-output/repair fixtures are representative checks, not proof for every possible valid output or future source size.

The earlier `one_source_review_v2` peer compaction and `indexed_co_occurrences_v2` common synthesis format retain their lossless reconstruction tests. They remove repeated source-wide assessments and derivable relationship metadata while retaining source facts, inquiry identities/answers and original complete saved relationships. Calls and source access are not claimed to equal physical computation or realized token use.

Current controlled-source records were also checked for changes caused by trace redaction; none were found. This is a bounded compatibility check. Broader sanitization, external-data and credential-handling validity remain separately gated.

## Offline preflight

```powershell
python evaluate_comparison.py --revision-control --dry-run
python evaluate_comparison.py --dataset data/architecture_presentation_v2/tasks.json --revision-control --dry-run
```

These validate frozen sources, labels/annotations and full-record access without detector/judge calls or live sources. Inspect `evaluation_identity.evidence_policy`. User-run evaluations then add per-arm `evidence_access` summaries and per-attempt request witnesses. Keep empirical results, partial work and failures together; do not replace the all-attempt comparison with the verified-success subset.

# Usage and reported charges

`resource_usage_v1` distinguishes known values from missing usage. The previous
normalizer could fill omitted token fields with zeros. It now preserves missing
input/output/total fields, prefers raw provider usage over SDK-filled fields,
derives a total only from known input and output when total is absent, and
rejects negative, nonnumeric or contradictory totals. Raw metadata remains
available for inspection. Reported zero is retained when explicitly supplied.

There are two token scopes: logical schema-attempt responses and individual
wire attempts, including internal transport retries. They are alternative
views of overlapping work and **must not be added**. The report gives known-only
input/output/total sums and counts of attempts missing each field. First schema
attempts, schema repairs and observed transport retries are separate. A local
context rejection is explicitly marked as occurring before model dispatch;
it does not invent a provider-reported monetary charge.

Wire first-attempt and wire schema-repair partitions retain charges even when
the SDK omits cost metadata. Wire records with unknown schema phase remain a
separate partition rather than being called first attempts.

Captured `usage.cost` is retained with its provenance. OpenRouter documents
this as the [account charge in credits](https://openrouter.ai/docs/cookbook/administration/usage-accounting).
The report does not convert credits to currency, apply a guessed price table
or add `cost_details.upstream_inference_cost` to the account charge. Other
providers' units remain unverified. Mixed provider accounting units are not
silently pooled. No additional generation-metadata request is made.

SDK and wire copies of a charge are not added twice. Wire values take priority;
missing final-wire cost can fall back to logical-response metadata while the
physical coverage gap stays visible. Metadata conflicts, duplicate events,
unmatched wire/schema events, missing responses and interruptions prevent a
complete-total claim. Missing cost stays null rather than becoming zero.
These are reported charges and known usage, not independent invoice validation
or measurements of hardware computation.

The primary evaluator writes per-case traces, per-arm summaries and
`resource_usage_comparison.json`. Complete paired total differences are emitted
only when both arms have complete coverage over every planned case. Otherwise
the difference is unavailable and known-only arm sums remain visible. These
are descriptive resources over the finite test composition, not deployment
costs or proof of equal physical computation. Budget-sensitivity reports carry
the same completeness fields when present; older runs say they were not captured.

IP-property evaluation includes the same usage summaries. Judge usage and
charges are recorded separately, overall and by architecture, and are never
silently included in detector totals. The judge remains exploratory unless its
separate calibration gates pass. Resource accounting does not validate a judge.

Legacy fields such as `total_tokens_including_failures` remain for compatibility
with an explicit known-only logical-response scope note. They cannot replace
the new coverage report or be read as zero consumption for missing responses.
All paid pilot and final observations remain user-run; offline fixtures with
synthetic counts/charges are engineering checks, not measured costs.

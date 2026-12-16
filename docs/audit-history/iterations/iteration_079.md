# Evaluation audit iteration 79

This is an issue inventory and evidence snapshot. It does not modify the dataset or detector. An automated check passing does not close a research-validity issue. The inventory is systematic but cannot guarantee discovery of every unknown issue; repeat review after each change.

Dataset SHA256: `93f4717e1f0e3b31857847fa9a0e95a6ff71e932c686f8c0200cd940baac96e8`. 360 cases; 18 families. Label review status: accepted_scope_limit; empirical evaluation issue status: resolved.

## Claims and priorities

Separate: implementation correctness; capability on controlled evidence; benefit of communication beyond additional compute; performance on external data; live-tool correctness; practical cost/latency. An issue blocks only the claims within its stated impact, not every use of a dataset.

P0: resolve before the affected primary scientific claim. P1: material weakness for a broader conclusion. P2: robustness or extension concern. Confirmed limitations, reproduced gaps and unmeasured risks are distinct. Issue status requires recorded evidence; no issue is declared solved by automated counts alone.

## Measurements

- Splits: `{'test': 240, 'development': 60, 'validation': 60}`; strata: `{'controls': 144, 'authorization': 72, 'binding': 144}`.
- Detection labels: `{'False': 108, 'True': 252}`; correlation labels: `{'False': 288, 'True': 72}`.
- Source statuses: `{'complete': 1080}`; log records per case: `{'1': 360}`.
- Network observations: 36 artifacts, 36 addresses; service configurations: `[[443, 'tcp', 'open', 'https']]`.
- Diagnostic shortcut: 324/360 detection labels correct (90.0%). Not agent performance.
- Independent public-source join: 360/360 correlation labels correct. Not an LLM result or proof of real-world utility.
- Action-scope mutation: failed; reproduces the annotation gap. In-memory diagnostic, not proof current stored cases are mislabeled or independently validated.
- Sender-Date/receiver-time mutation: not_run; was not run. In-memory diagnostic, not proof current stored cases are mislabeled or independently validated.
- Stale-binding mutation: failed; reproduces the annotation gap. In-memory diagnostic, not proof current stored cases are mislabeled or independently validated.
- Control metric: undefined balanced-accuracy delta and interval on this probe; no paired balanced-accuracy estimate is available.
- Separate semantic validation: `{"status": "not_run", "specification": null, "human_review": false, "independent_authorship": false}`.
- Exact interaction annotation check: `{"status": "not_run", "reason": "No exact interaction sidecar for this audited dataset."}`.
- Protected conditions: `{'source_and_preparation_integrity': True, 'family_split_separation': True, 'exact_source_overlap_across_splits': {'email': 0, 'log': 0, 'ip': 0}, 'private_metadata_key_leaks': []}`.

- Source files that could not be fingerprinted: `{}`. These are unknown hashes, not verified files.

## Experiment plan

Plan `2.58.0`: `docs\EVALUATION_PLAN.json`; SHA256 `d2e075b4689197b9a2918f4bcd82f0f359dd356f97b3a9de939613e05a3b2990`.

Design validation: True; 13 claim definitions; intended primary research claim `C02`.

This is a design baseline, not a final-test lock or evidence of a positive scientific result. The table records implemented versus pending controls; runtime study enforcement remains R08 work.

| Claim | Open issue blockers | Controls pending scored integration | Datasets pending | Accepted scope limits |
| --- | --- | --- | --- | --- |
| C00 |  |  |  |  |
| C01 | E02, E08, E16, E18 |  |  | L05, L03, D12 |
| C02 | E02, E08, E16, E18 |  |  | L05, L03, D12 |
| C03 | D01, D07, D12, L05, X02, X04 | REF_MAJORITY | DS_EXTERNAL_EMAIL, DS_EXTERNAL_NETWORK |  |
| C04 | D01, L05, X02, X03, X04, E02, E08 | REF_JOIN, REF_MAJORITY, REF_OVERLAP | DS_HYBRID |  |
| C05 | IP01, IP06, L05 |  |  |  |
| C06 | IP01, IP02, IP03, IP04, IP06, L05, X02 | REF_CAPTURE | DS_IP_END_TO_END |  |
| C07 | E02, E12 | RESOURCE_MEASUREMENT | DS_RUN_LEDGER |  |
| C08 | J01, J02, J03, J04, J05, L05 | REVIEWED_CALIBRATION | DS_REPORTS |  |
| C09 | E02, E08, E18 |  |  | L03, L05, D12 |
| C10 | E02, E08, E18 |  |  | L03, L05, D12 |
| C11 | E02, E08 |  |  | L03, L05 |
| C12 | E02, E08, E16, E18 |  |  | L03, L05, D12 |

No scientific claim is automatically authorized by this table.

## Repair order

Policy `1.2.0`: `docs/EVALUATION_REPAIR_ORDER.json`; SHA256 `8df36417fa6e8ca67632ec0e9e5827affa3cda2c056e24c1d8cc2c1a4cdeeed6`.

Next unfinished entry: `E18`. Queue retains 67 entries, including later completions.

Execution rank accounts for claim relevance, dependencies, assumption debt and resources. Human review and data/model work remain evidence gates; queue position does not authorize a claim.

## Issue register

### Research design

**R01 Separate the claims the study intends to establish**

Priority: P0. Status: resolved. Evidence: confirmed_limit.

Iteration 0 lacked a complete claim-to-evidence matrix. Iteration 1 supplies versioned definitions for nine claim types, dataset roles and candidate hashes, required comparators, operational endpoints, sampling units, uncertainty, decision rules, exclusions and minimum evidence. Missing implementation and outcome evidence remain explicit.

**Effect on conclusions:** One score cannot substantiate all of these claims. Strong conclusions must identify their population, task and resource assumptions.

**Fix location:** Experimental protocol. Create a claim-to-dataset-to-endpoint matrix, including explicit exclusions and minimum evidence for each claim.

**Verification before closure:** Every proposed conclusion maps to a frozen endpoint, relevant data source, control and uncertainty measure; unsupported claims remain excluded.

**Sources:** `docs/ARCHITECTURE_BENCHMARK.md`, `tools/benchmark.py`, `tools/workflow.py`, `docs/EVALUATION_PLAN.json`, `docs/EVALUATION_PLAN.md`, `tools/evaluation_plan.py`, `tests/test_evaluation_plan.py`.

**Closure evidence:** {"iteration": 1, "plan": "docs/EVALUATION_PLAN.json", "plan_sha256": "7e7b0506b7a7c1f2a2846cb65b34b38e1cb426281297bda699c862f59371336f", "readable_plan": "docs/EVALUATION_PLAN.md", "validator": "tools/evaluation_plan.py", "tests": ["tests/test_evaluation_plan.py", "tests/test_evaluation_audit.py"], "verification_record": "docs/evaluation_audits/iteration_001_verification.json", "scope": "Resolved the missing experimental definition/mapping only. Candidate data and results are not scientifically approved; R02 control implementation, R06 precision and R08 runtime locking remain open.", "archived_plan": "docs/evaluation_plans/plan_1.0.0.json"}.

**R02 Communication is confounded with additional inference**

Priority: P0. Status: resolved. Evidence: confirmed_limit.

Iteration 0 had no independent-revision comparator. Iteration 2 implements the opt-in one_source_review_v1 profile: original baseline plus one own-finding/source-local review or one frozen-primary-peer-informed review per available specialist. Shared review instructions and transcript-free synthesis, source/prompt/policy checks, 4/7/7 logical-call traces and three-arm scoring/judging are verified with mocked models. This closes revision-opportunity control implementation, not equal physical computation or scientific outcome evidence.

**Effect on conclusions:** A cyclic advantage cannot be attributed specifically to communication.

**Fix location:** Pipeline and experimental controls. Add a noncommunicating revision control with comparable opportunities and report actual tokens/calls; retain the original implementation comparison as a separate question.

**Verification before closure:** Compare original baseline, independent revisions and cyclic communication under declared resource policies; verify common primary prompts, evidence and retry rules.

**Sources:** `docs/ARCHITECTURE_BENCHMARK.md`, `tools/benchmark.py`, `tools/workflow.py`, `tools/revision_control.py`, `tests/test_revision_control.py`, `docs/REVISION_CONTROL.md`, `docs/EVALUATION_PLAN.json`.

**Dependencies:** R01.

**Closure evidence:** {"iteration": 2, "policy": "one_source_review_v1", "entrypoint": "python evaluate_comparison.py --revision-control --dry-run", "code": ["tools/revision_control.py", "tools/workflow.py", "tools/analysis_engine.py", "tools/benchmark.py", "tools/architecture_metrics.py", "judge/runner.py"], "guide": "docs/REVISION_CONTROL.md", "plan_version": "1.1.0", "tests": "tests/test_revision_control.py", "verification_record": "docs/evaluation_audits/iteration_002_verification.json", "scope": "One scheduled review per available source under a named fixed profile, shared primary/review/synthesis instructions and per-call policy. Actual tokens, backend variability, repeated runs, label validity and runtime study locking remain separate open limitations.", "archived_plan": "docs/evaluation_plans/plan_1.1.0.json"}.

**R03 Simple deterministic references are not part of the scored main experiment**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Iteration 3 integrates development-majority, exact cross-domain entity overlap and a public-source interaction join into controlled schema-6 evaluation, with identical selected IDs/splits, a public-input prediction boundary, applicability/abstention, class and false-link metrics, per-capability agent comparisons and a no-model reference-only CLI. Legacy and unimplemented external adapters are explicit rather than fabricated.

**Effect on conclusions:** High correlation accuracy alone may demonstrate a solved lookup task rather than an architectural benefit.

**Fix location:** Pipeline. Include transparent majority, entity-overlap and all-source join references, with documented applicability and abstentions.

**Verification before closure:** References consume only public inputs, share the test split and have separate accuracy, coverage and resource reports.

**Sources:** `docs/ARCHITECTURE_BENCHMARK.md`, `tools/benchmark.py`, `tools/workflow.py`, `tools/reference_baselines.py`, `tests/test_reference_baselines.py`, `docs/REFERENCE_BASELINES.md`, `docs/EVALUATION_PLAN.json`.

**Dependencies:** R01.

**Closure evidence:** {"iteration": 3, "protocol": "public_references_v1", "code": "tools/reference_baselines.py", "integration": "tools/benchmark.py", "guide": "docs/REFERENCE_BASELINES.md", "tests": ["tests/test_reference_baselines.py", "tests/test_architecture_dataset.py"], "verification_record": "docs/evaluation_audits/iteration_003_verification.json", "scope": "Scored references on controlled schema-6 observations, development-only fitting and post-prediction truth joins. External/hybrid adapters, dataset difficulty, label review, repeated-run inference and production validity remain open."}.

**R04 No direct all-source single-model comparator**

Priority: P2. Status: open. Evidence: confirmed_limit.

The baseline already combines specialists with a synthesizer; a single model receiving the same evidence is not evaluated.

**Effect on conclusions:** The study cannot establish that multiple specialist agents are necessary or cost effective.

**Fix location:** Experimental controls. Add this comparator only if claiming a multi-agent advantage; otherwise explicitly restrict the claim to the two existing implementations.

**Verification before closure:** Same evidence and task definitions, declared budget and independent result reporting; no claim about agent necessity without this control.

**Sources:** `docs/ARCHITECTURE_BENCHMARK.md`, `tools/benchmark.py`, `tools/workflow.py`.

**Dependencies:** R01.

**R05 Joint evidence does not imply a need for cyclic communication**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

The registered architecture-neutral capability population now separates the elementary raw reference ceiling from a source-only multi-event/historical-identity competition component. Every arm retains identical complete source observations and common synthesis; all current records fit source selection. Independent revision and cyclic have matched review opportunities under versioned v2 format. The public join still scores 100 percent and this ceiling is published. Targets/decision rules allow null or comparator-favoring results and never require a cyclic advantage.

**Effect on conclusions:** A requirement for three domains is not evidence that peer communication is necessary; ceiling effects can obscure differences.

**Fix location:** Construction and experimental protocol. Define capabilities and difficulty levels that are relevant to both architectures, including conflicting evidence; accept null or baseline-favoring results without handicapping its inputs.

**Verification before closure:** All comparators have equal evidence access, success criteria do not privilege one architecture, and reference/ceiling results accompany scores.

**Sources:** `docs/ARCHITECTURE_BENCHMARK.md`, `tools/benchmark.py`, `tools/workflow.py`, `docs/DATA_DIFFICULTY_PLAN.md`, `tools/revision_control.py`, `tools/communication_protocol.py`, `tools/competition_dataset.py`, `build_competition_tasks.py`, `tools/peer_context.py`, `tools/analysis_engine.py`, `tools/link_evaluation.py`, `tests/test_competition_dataset.py`, `tests/test_context_capacity.py`, `data/architecture_v7/tasks.json`, `data/architecture_v7/links_v1.json`, `docs/semantic_checks/architecture_v7.json`, `reports/iteration_027_facts.json`, `reports/iteration_027_context_probe_after.json`, `docs/COMPETITION_DATASET.md`, `docs/EVALUATION_PLAN.json`.

**Dependencies:** R01, R02, R03.

**Closure evidence:** {"iteration": 28, "verification_record": "docs/evaluation_audits/iteration_028_verification.json", "sources": ["tools/competition_dataset.py", "build_competition_tasks.py", "tools/peer_context.py", "tools/analysis_engine.py", "tools/link_evaluation.py", "tests/test_competition_dataset.py", "tests/test_context_capacity.py", "data/architecture_v7/tasks.json", "data/architecture_v7/links_v1.json", "docs/semantic_checks/architecture_v7.json", "reports/iteration_027_facts.json", "reports/iteration_027_context_probe_after.json", "docs/COMPETITION_DATASET.md", "docs/EVALUATION_PLAN.json"], "scope": "Comparative behavior/resource cost under a bounded synthetic protocol, not proof that cyclic communication is necessary or superior to a deterministic join."}.

**R06 No precision or practical-effect target for study size**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Implemented an estimation-focused precision design with a configurable 20-percentage-point half-width engineering reporting target, no invented useful-effect/equivalence margin, and explicit target-miss reporting. The complete primary test panel has 312 cases and 12 constructed families; its binding endpoint has 96 dependent cases, four per class/family. Conditional independent bounded-family planning sensitivities expose a conservative 78.4-point half-width at twelve groups and requirements of 738/185/82/30 independent groups for 10/20/30/50-point targets, without claiming those sampling assumptions hold. Three/six/ten-run schedules disclose attempts and request bounds; repetitions do not multiply families. Frozen plans bind and source-revalidate the target, selected cases/class support and run count; rehashed fabricated group counts are rejected. Development feasibility, actual paired family/run intervals, target attainment and resource outcomes are explicit user-run gates. No effect size, achieved precision, power, practical importance or equivalence has been inferred from the offline design.

**Effect on conclusions:** A wide interval or an insignificant difference cannot establish equivalence, and a tiny difference may have no practical value.

**Fix location:** Experimental protocol. Specify the effect worth detecting, acceptable uncertainty and a family-level sample-size/precision plan.

**Verification before closure:** Record the plan before test execution and assess attainable uncertainty without counting variants as independent incidents.

**Sources:** `docs/ARCHITECTURE_BENCHMARK.md`, `tools/benchmark.py`, `tools/workflow.py`, `tools/statistical_design.py`, `plan_evaluation_precision.py`, `tools/study.py`, `freeze_study.py`, `tools/evaluation_plan.py`, `docs/EVALUATION_PLAN.json`, `docs/evaluation_plans/plan_2.24.0.json`, `docs/EVALUATION_PLAN.md`, `docs/STATISTICAL_DESIGN.md`, `tests/test_statistical_design.py`, `tests/test_evaluation_plan.py`, `reports/iteration_039_precision_design_002.json`, `reports/iteration_039_suite_inventory.json`.

**Dependencies:** R01.

**Closure evidence:** {"iteration": 39, "verification_record": "docs/evaluation_audits/iteration_039_verification.json", "sources": ["tools/statistical_design.py", "plan_evaluation_precision.py", "tools/study.py", "freeze_study.py", "tools/evaluation_plan.py", "docs/EVALUATION_PLAN.json", "docs/evaluation_plans/plan_2.24.0.json", "docs/EVALUATION_PLAN.md", "docs/STATISTICAL_DESIGN.md", "tests/test_statistical_design.py", "tests/test_evaluation_plan.py", "reports/iteration_039_precision_design_002.json", "reports/iteration_039_suite_inventory.json"], "scope": "Offline sample/precision design for estimation under the existing policy-conditional semester scope, not achieved precision, power or a professor-approved practical-effect threshold. The default 20-point target is an engineering reporting choice and may be changed before final sealing. Conditional bounds are planning sensitivities only; all family IDs share constructed policies/code and cannot establish independent empirical sampling. Actual development feasibility and final repeated model evidence remain required after user handoff, with E01/E02/E08 still open."}.

**R07 Default commands still select the older integrated dataset**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Controlled evaluation now defaults to the registered current component and its exact-interaction output contract. Legacy reproduction is explicit. Preflight, run roots, rows, JSON/CSV summaries and reference artifacts carry suite, protocol, full source and selected-record hashes, component role, split, schema, output contract and execution mode. Source changes at a registered path fail before graphs.

**Effect on conclusions:** Runs can be mistaken for the new experiment or compared across incompatible protocols.

**Fix location:** Pipeline and reporting. Give every run an explicit suite/protocol identity and prominently display dataset version, hash and split; preserve legacy reproduction commands.

**Verification before closure:** CLI and report tests demonstrate that ambiguous defaults cannot silently be presented as the new benchmark.

**Sources:** `docs/ARCHITECTURE_BENCHMARK.md`, `tools/benchmark.py`, `tools/workflow.py`, `tools/evaluation_suites.py`, `tools/reference_baselines.py`, `tests/test_evaluation_suites.py`, `docs/SUITE_IDENTITY.md`, `docs/EVALUATION_PLAN.json`.

**Closure evidence:** {"iteration": 14, "verification_record": "docs/evaluation_audits/iteration_014_verification.json", "sources": ["tools/evaluation_suites.py", "tools/benchmark.py", "tools/reference_baselines.py", "tests/test_evaluation_suites.py", "docs/SUITE_IDENTITY.md", "docs/EVALUATION_PLAN.json"], "scope": "Eliminates ambiguous suite identity/defaults; does not claim frozen-study enforcement, complete provenance or attempt ledgers."}.

**R08 No enforced suite plan or holdout lock**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Frozen studies now enforce immutable content-bound plans across every repetition and attempt. Locks record inspected family lineage, stage, selected cases, primary contrast/endpoint, repetitions, order, failure policy and declared inference budget. Source/configuration/data drift or changed locks reject execution/resume; unregistered candidate runs remain explicitly unlocked. Seven offline study mutation/interruption tests and 40 affected regressions pass.

**Effect on conclusions:** Repeatedly changing data or prompts after inspecting test results can invalidate the holdout.

**Fix location:** Experimental protocol and pipeline. Introduce a versioned experiment plan and record test-access history; keep development-driven and final-test runs distinct.

**Verification before closure:** Each final run binds to the same frozen plan, data, labels, code and settings; deviations are disclosed.

**Sources:** `docs/ARCHITECTURE_BENCHMARK.md`, `tools/benchmark.py`, `tools/workflow.py`, `tools/study.py`, `freeze_study.py`, `tools/evaluation_plan.py`, `tests/test_study.py`, `docs/STUDY_EXECUTION.md`, `docs/EVALUATION_PLAN.json`.

**Dependencies:** R01.

**Closure evidence:** {"iteration": 15, "verification_record": "docs/evaluation_audits/iteration_015_verification.json", "sources": ["tools/study.py", "freeze_study.py", "tools/benchmark.py", "tools/evaluation_plan.py", "tests/test_study.py", "docs/STUDY_EXECUTION.md", "docs/EVALUATION_PLAN.json"], "scope": "Runtime enforcement and honest test-access declaration are verified for policy-conditional inspected-lineage studies. No pristine unseen holdout, sealed final plan or empirical result is asserted."}.

### Data construction

**D01 All observations in the new benchmark are synthetic**

Priority: P1. Status: open. Evidence: confirmed_limit.

All current architecture_v2 observations remain synthetic (1,404 event origins). The action-scope successor adds no external capture evidence; architecture_v1 remains preserved. The temporal architecture_v3 successor preserves these counts and synthetic/lineage limitations.

**Effect on conclusions:** Results have limited evidential reach beyond the constructed environment.

**Fix location:** Preconstruction and suite design. Add separately scored external-source and hybrid strata with documented provenance; keep this controlled stratum.

**Verification before closure:** Report performance by provenance and transformations, with independent source-label checks and held-out source groups.

**Sources:** `tools/architecture_dataset.py`, `data/architecture_v1/audit.json`.

**Dependencies:** R01.

**D02 Narrative holdout shares generation mechanisms and boilerplate**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

The two 144-case native cohorts are integrated as separately registered supporting components. Public_references_v6 consumes only allowlisted public native observations and independently of labels predicts all 288 operational association targets; shared public codec/graph utilities are disclosed, while the semantic checker retains its own parser/path algorithm. Private interaction_truth_v3 sidecars bind exact log events, recipient/link/receipt support and every alias/translation edge, including destination-port identity through the event ID. Missing support, forged same-address/wrong-port links, uncertainty-on-known-negatives and altered source semantics are rejected or receive no correctness credit. Every arm receives the same native records and evidence-aware contract; full mocked pipeline and largest-source/full-output graph fixtures passed, with 4/7/7 logical calls and zero selected-record omissions. Frozen pilot/final plans distinguish the supporting cohort and endpoint, hash all native sources/sidecars/manifests and preserve interruption/group metadata without reissuing terminal calls. Group exclusion, exact-source/lineage leakage and lexical reuse diagnostics distinguish intentionally shared wording from format/template exclusion; source inspection and finite synthetic scope remain explicit.

**Effect on conclusions:** An unseen narrative is not an unseen attack mechanism, source format or template family.

**Fix location:** Preconstruction. Separate wording, mechanism, format, source and entity grouping; add a deliberate mechanism/format generalization evaluation.

**Verification before closure:** Leakage and near-duplicate audits distinguish intentional within-family reuse from cross-split reuse; report each holdout type.

**Sources:** `tools/architecture_dataset.py`, `data/architecture_v1/audit.json`, `audit_generalization.py`, `tools/generalization.py`, `tests/test_generalization.py`, `tools/evaluation_plan.py`, `tests/test_evaluation_plan.py`, `docs/GENERALIZATION_REPAIR.md`, `docs/GENERALIZATION_STUDY.json`, `docs/EVALUATION_PLAN.json`, `docs/EVALUATION_PLAN.md`, `docs/evaluation_plans/plan_2.16.0.json`, `reports/iteration_031_generalization_groups_002.json`, `reports/iteration_031_suite_inventory.json`, `build_generalization_tasks.py`, `tools/generalization_dataset.py`, `tools/generalization_semantics.py`, `tools/semantic_validation.py`, `tools/evaluation_suites.py`, `tools/suite_inventory.py`, `tools/evaluation_audit.py`, `tests/test_generalization_dataset.py`, `tests/test_generalization_dispatch.py`, `tests/test_evaluation_suites.py`, `tests/test_suite_inventory.py`, `data/architecture_mechanism_v1/tasks.json`, `data/architecture_mechanism_v1/tasks.manifest.json`, `data/architecture_renderer_v1/tasks.json`, `data/architecture_renderer_v1/tasks.manifest.json`, `docs/semantic_checks/architecture_mechanism_v1_validation_003.json`, `docs/semantic_checks/architecture_renderer_v1_validation_003.json`, `docs/GENERALIZATION_SOURCE_CANDIDATES.md`, `docs/evaluation_plans/plan_2.17.0.json`, `reports/iteration_032_source_candidates_003.json`, `reports/iteration_032_suite_inventory.json`, `tools/native_identity.py`, `tools/native_interactions.py`, `tools/generalization_metrics.py`, `tools/reference_baselines.py`, `tools/link_evaluation.py`, `tools/dataset_validation.py`, `tools/benchmark.py`, `tools/study.py`, `tests/test_native_integration.py`, `tests/test_native_capacity.py`, `tests/test_native_study.py`, `data/architecture_mechanism_v1/links_v3.json`, `data/architecture_renderer_v1/links_v3.json`, `docs/semantic_checks/architecture_mechanism_v1_validation_005.json`, `docs/semantic_checks/architecture_renderer_v1_validation_005.json`, `docs/REFERENCE_BASELINES.md`, `docs/evaluation_plans/plan_2.18.0.json`, `reports/iteration_033_final_native_facts.json`, `reports/iteration_033_generalization_groups_002.json`, `reports/iteration_033_suite_inventory_002.json`.

**Closure evidence:** {"iteration": 33, "verification_record": "docs/evaluation_audits/iteration_033_verification.json", "sources": ["tools/native_identity.py", "tools/native_interactions.py", "tools/generalization_dataset.py", "tools/generalization_semantics.py", "tools/generalization.py", "tools/generalization_metrics.py", "tools/reference_baselines.py", "tools/link_evaluation.py", "tools/dataset_validation.py", "tools/evaluation_suites.py", "tools/benchmark.py", "tools/study.py", "tools/evaluation_plan.py", "tools/suite_inventory.py", "tests/test_native_integration.py", "tests/test_native_capacity.py", "tests/test_native_study.py", "tests/test_generalization.py", "tests/test_generalization_dataset.py", "tests/test_evaluation_plan.py", "tests/test_evaluation_suites.py", "tests/test_suite_inventory.py", "data/architecture_mechanism_v1/links_v3.json", "data/architecture_renderer_v1/links_v3.json", "docs/semantic_checks/architecture_mechanism_v1_validation_005.json", "docs/semantic_checks/architecture_renderer_v1_validation_005.json", "docs/GENERALIZATION_SOURCE_CANDIDATES.md", "docs/GENERALIZATION_REPAIR.md", "docs/REFERENCE_BASELINES.md", "docs/EVALUATION_PLAN.json", "docs/EVALUATION_PLAN.md", "docs/evaluation_plans/plan_2.18.0.json", "reports/iteration_033_final_native_facts.json", "reports/iteration_033_generalization_groups_002.json", "reports/iteration_033_suite_inventory_002.json"], "scope": "Offline finite synthetic mechanism/renderer exclusion capability, separately scored from C02/C09. Original narrative splits remain inspected shared-generator data. No expert label validity, unseen real attack/language population, independent mechanism count equal to session count, pristine/pretraining holdout or actual model effect is claimed. All three resolution rules are public task definitions, not hidden rules learned only from development."}.

**D03 A simple construction-marker rule gets 90 percent detection accuracy**

Priority: P0. Status: resolved. Evidence: reproduced_gap.

A reproducible immutable architecture_v5 wording-only successor removes the attack-exclusive nonsemantic closing sentence. All 468 detection/correlation targets, 18 family IDs, splits and 26 variants per family are preserved; receiver handles/prepared evidence and the 72-link sidecar are regenerated and separately source-checked. The original marker-or-log-action diagnostic falls from 69.23 to 65.38 percent, still reflecting the remaining log action conclusion. Raw public join remains 100 percent. D03 is therefore only partially repaired. Iteration 26: The gratuitous email closing phrase and public log action/conclusion markers are absent. Original marker-OR-action predicts the negative constant (23.08 percent accuracy); frozen development-fitted one-feature action/method/status/closing probes score the majority baseline (50 percent balanced accuracy). No replacement among those predeclared probes recovers threat truth. Semantic request/form-field facts remain intentionally relevant; untested shortcuts/language generalization are not ruled out.

**Effect on conclusions:** Overall detection accuracy is a weak measure of threat understanding and could reward artifact recognition.

**Fix location:** Preconstruction and postconstruction. Remove label-exclusive boilerplate, balance relevant linguistic features and add benign/attack contrasts sharing those features.

**Verification before closure:** Run frozen lexical/structural shortcut baselines by stratum; show that success requires the intended evidence and not replacement label markers.

**Sources:** `tools/architecture_dataset.py`, `data/architecture_v1/audit.json`, `tools/wording_dataset.py`, `build_wording_tasks.py`, `tests/test_wording_dataset.py`, `data/architecture_v5/tasks.json`, `data/architecture_v5/links_v1.json`, `docs/semantic_checks/architecture_v5.json`, `reports/iteration_025_facts.json`, `docs/EVALUATION_PLAN.json`.

**Dependencies:** R03.

**Closure evidence:** {"iteration": 26, "verification_record": "docs/evaluation_audits/iteration_026_verification.json", "sources": ["tools/raw_observation_dataset.py", "build_raw_observation_tasks.py", "tools/receipt_dataset.py", "tools/semantic_validation.py", "tools/reference_baselines.py", "tools/shortcut_baselines.py", "tools/benchmark.py", "tools/link_evaluation.py", "tools/evaluation_audit.py", "tests/test_raw_observation_dataset.py", "tests/test_shortcut_baselines.py", "data/architecture_v6/tasks.json", "data/architecture_v6/links_v1.json", "docs/semantic_checks/architecture_v6.json", "reports/iteration_026_facts.json", "docs/RAW_HTTP_OBSERVATIONS.md", "docs/EVALUATION_PLAN.json"], "scope": "The gratuitous email closing phrase and public log action/conclusion markers are absent. Original marker-OR-action predicts the negative constant (23.08 percent accuracy); frozen development-fitted one-feature action/method/status/closing probes score the majority baseline (50 percent balanced accuracy). No replacement among those predeclared probes recovers threat truth. Semantic request/form-field facts remain intentionally relevant; untested shortcuts/language generalization are not ruled out."}.

**D04 Some log inputs already contain an upstream threat conclusion**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

The immutable architecture_v6/schema10 successor exposes raw synthetic HTTP request, form-field and response metadata instead of upstream log threat/action conclusions. All 468 activity/association labels and 18 family/split groups are independently preserved under raw_http_policy_v1; scoped outcomes no longer assert exploit/compromise from HTTP success. Response status is explicitly re-synthesized from source content without gold/IDs/other-domain inputs. Raw preflight, exact interactions, public references, audit and suite identity are integrated; 8 raw/feature tests, 34 historical regressions and 17 integration checks passed.

**Effect on conclusions:** Classification may reproduce a supplied sensor conclusion rather than detect an attack from low-level behavior.

**Fix location:** Preconstruction and endpoint definition. Distinguish raw-observation, upstream-alert-validation and multi-source-fusion tasks; include independently verified alert errors where appropriate.

**Verification before closure:** Each task declares what inference is left to the model; alert text and identifiers cannot trivially reveal its expected answer.

**Sources:** `tools/architecture_dataset.py`, `data/architecture_v1/audit.json`, `tools/raw_observation_dataset.py`, `build_raw_observation_tasks.py`, `tools/receipt_dataset.py`, `tools/semantic_validation.py`, `tools/reference_baselines.py`, `tools/shortcut_baselines.py`, `tools/benchmark.py`, `tools/link_evaluation.py`, `tools/evaluation_audit.py`, `tests/test_raw_observation_dataset.py`, `tests/test_shortcut_baselines.py`, `data/architecture_v6/tasks.json`, `data/architecture_v6/links_v1.json`, `docs/semantic_checks/architecture_v6.json`, `reports/iteration_026_facts.json`, `docs/RAW_HTTP_OBSERVATIONS.md`, `docs/EVALUATION_PLAN.json`.

**Dependencies:** R01, D03.

**Closure evidence:** {"iteration": 26, "verification_record": "docs/evaluation_audits/iteration_026_verification.json", "sources": ["tools/raw_observation_dataset.py", "build_raw_observation_tasks.py", "tools/receipt_dataset.py", "tools/semantic_validation.py", "tools/reference_baselines.py", "tools/shortcut_baselines.py", "tools/benchmark.py", "tools/link_evaluation.py", "tools/evaluation_audit.py", "tests/test_raw_observation_dataset.py", "tests/test_shortcut_baselines.py", "data/architecture_v6/tasks.json", "data/architecture_v6/links_v1.json", "docs/semantic_checks/architecture_v6.json", "reports/iteration_026_facts.json", "docs/RAW_HTTP_OBSERVATIONS.md", "docs/EVALUATION_PLAN.json"], "scope": "Complete synthetic raw-observation/fusion tasks under an explicit credential/authorization policy. No real sensor capture, general threat classifier, expert-validity or compromise claim."}.

**D05 The complete correlation task is solved by a small public-source join**

Priority: P1. Status: resolved. Evidence: reproduced_gap.

architecture_v7 adds two repeated interaction candidates and fourteen account/resource/time/infrastructure competitors to each nonapproval source, plus current/seven-day/thirty-day mapping histories. Source-only transforms use no labels, case IDs, other source domains or architecture. Both primary and separate source checks preserve all 468 targets and lineage, with 50 percent proper-source-subset binding ceilings. The exact graph has 144 events in 72 positive cases. All selected evidence is retained; full-output capacity and pipeline integration checks passed. Deterministic public join remains 100 percent and is disclosed rather than deliberately weakened.

**Effect on conclusions:** The benchmark can establish lookup consistency, but may not distinguish contextual reasoning capabilities.

**Fix location:** Preconstruction. Add reviewed ambiguity, distracting evidence and competing incident explanations while retaining simple diagnostic cases.

**Verification before closure:** Report reference performance and difficulty by capability; check that harder cases remain answerable and do not encode an artificial cyclic preference.

**Sources:** `tools/architecture_dataset.py`, `data/architecture_v1/audit.json`, `tools/competition_dataset.py`, `build_competition_tasks.py`, `tools/peer_context.py`, `tools/analysis_engine.py`, `tools/link_evaluation.py`, `tests/test_competition_dataset.py`, `tests/test_context_capacity.py`, `data/architecture_v7/tasks.json`, `data/architecture_v7/links_v1.json`, `docs/semantic_checks/architecture_v7.json`, `reports/iteration_027_facts.json`, `reports/iteration_027_context_probe_after.json`, `docs/COMPETITION_DATASET.md`, `docs/EVALUATION_PLAN.json`.

**Dependencies:** R03, R05.

**Closure evidence:** {"iteration": 29, "verification_record": "docs/evaluation_audits/iteration_029_verification.json", "sources": ["tools/competition_dataset.py", "build_competition_tasks.py", "tools/peer_context.py", "tools/analysis_engine.py", "tools/link_evaluation.py", "tests/test_competition_dataset.py", "tests/test_context_capacity.py", "data/architecture_v7/tasks.json", "data/architecture_v7/links_v1.json", "docs/semantic_checks/architecture_v7.json", "reports/iteration_027_facts.json", "reports/iteration_027_context_probe_after.json", "docs/COMPETITION_DATASET.md", "docs/EVALUATION_PLAN.json"], "scope": "Bounded formal competition task with explicit event/identity truth. It does not establish realistic traffic rates, production-scale detection or novel-mechanism generalization."}.

**D06 Every case is a tiny preassembled session**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Every case contains one email, exactly one log record and two hostname/service observations. Iteration 29: The suite now retains elementary cases separately and adds actual multi-event source sessions with exact event-level TP/FP/FN/grounding scores and unchanged family/split lineage. Nonapproval competition cases have 16 events, including two eligible events on each positive case; exact approval controls intentionally remain single-request. Background density is a declared bounded simulation, not measured real-traffic prevalence or production scale. Those broader claims remain excluded.

**Effect on conclusions:** Results cannot establish behavior on long sequences, multiple victims, several incidents or background-event selection.

**Fix location:** Preconstruction. Add sessionized multi-event cases with explicit edge/incident truth and realistic background volumes.

**Verification before closure:** Evaluate entity/incident-level precision and recall as well as case verdicts; group all derivatives with their source session.

**Sources:** `tools/architecture_dataset.py`, `data/architecture_v1/audit.json`.

**Dependencies:** L08.

**Closure evidence:** {"iteration": 29, "verification_record": "docs/evaluation_audits/iteration_029_verification.json", "sources": ["tools/competition_dataset.py", "build_competition_tasks.py", "tools/peer_context.py", "tools/analysis_engine.py", "tools/link_evaluation.py", "tests/test_competition_dataset.py", "tests/test_context_capacity.py", "data/architecture_v7/tasks.json", "data/architecture_v7/links_v1.json", "docs/semantic_checks/architecture_v7.json", "reports/iteration_027_facts.json", "reports/iteration_027_context_probe_after.json", "docs/COMPETITION_DATASET.md", "docs/EVALUATION_PLAN.json"], "scope": "The suite now retains elementary cases separately and adds actual multi-event source sessions with exact event-level TP/FP/FN/grounding scores and unchanged family/split lineage. Nonapproval competition cases have 16 events, including two eligible events on each positive case; exact approval controls intentionally remain single-request. Background density is a declared bounded simulation, not measured real-traffic prevalence or production scale. Those broader claims remain excluded."}.

**D07 Language and communication styles are narrow**

Priority: P2. Status: open. Evidence: confirmed_limit.

Emails use English templates, a small set of sender identities, regular headers and standardized workplace narratives.

**Effect on conclusions:** Robustness to authentic email variation, encodings, language and adversarially subtle requests is unmeasured.

**Fix location:** Preconstruction. Use source-derived formats and reviewed linguistic variants, including difficult benign cases.

**Verification before closure:** Report performance by language/format only where coverage is adequate; preserve content and label meaning through transformations.

**Sources:** `tools/architecture_dataset.py`, `data/architecture_v1/audit.json`.

**Dependencies:** D01.

**D08 Missing and conflicting observations are absent**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Added a separately registered supporting uncertainty component with 864 views of 144 binding cases from the same 18 inspected families. Source-only missing log/bindings, coherent expired/conflicting mappings and receiver-clock overlap yield 72 supported positives, 144 supported negatives and 648 explicitly insufficient targets. All arms use an evidence-aware contract independently of activity verdict. Exact annotations distinguish 216 answerable from 648 unanswerable graphs; empty unknown graphs receive no correct-negative credit. Separate semantic/view-shape checks and public interval references derive all observable targets without private generator/oracle access. Family/state and per-view reporting disclose the 75 percent always-insufficient pooled reference versus 33.33 percent balanced correctness.

**Effect on conclusions:** Uncertainty handling and recovery from incomplete or contradictory evidence are not tested.

**Fix location:** Preconstruction and label schema. Introduce controlled missingness, disagreement, stale evidence and partial coverage with independent answerability labels.

**Verification before closure:** Missing data is not relabeled benign or false; compare correctness, abstention and coverage separately.

**Sources:** `tools/architecture_dataset.py`, `data/architecture_v1/audit.json`, `build_uncertainty_tasks.py`, `tools/uncertainty_dataset.py`, `tools/uncertainty_metrics.py`, `state/interactions.py`, `state/investigation.py`, `tools/analysis_engine.py`, `tools/evaluation.py`, `tools/decision_metrics.py`, `tools/ontology_metrics.py`, `tools/receipt_dataset.py`, `tools/semantic_validation.py`, `tools/link_evaluation.py`, `tools/dataset_validation.py`, `tools/evaluation_suites.py`, `tools/benchmark.py`, `tools/reference_baselines.py`, `tools/evaluation_audit.py`, `tools/suite_inventory.py`, `tools/evaluation_plan.py`, `tools/study.py`, `tests/test_uncertainty.py`, `tests/test_uncertainty_study.py`, `data/architecture_uncertainty_v1/tasks.json`, `data/architecture_uncertainty_v1/tasks.manifest.json`, `data/architecture_uncertainty_v1/links_v2.json`, `docs/semantic_checks/architecture_uncertainty_v1_validation_002.json`, `docs/EVALUATION_PLAN.json`, `docs/UNCERTAINTY_EVALUATION.md`, `reports/iteration_030_facts.json`, `reports/iteration_030_suite_inventory.json`.

**Dependencies:** L04.

**Closure evidence:** {"iteration": 30, "verification_record": "docs/evaluation_audits/iteration_030_verification.json", "sources": ["build_uncertainty_tasks.py", "tools/uncertainty_dataset.py", "tools/uncertainty_metrics.py", "state/interactions.py", "state/investigation.py", "tools/analysis_engine.py", "tools/evaluation.py", "tools/decision_metrics.py", "tools/ontology_metrics.py", "tools/receipt_dataset.py", "tools/semantic_validation.py", "tools/link_evaluation.py", "tools/dataset_validation.py", "tools/evaluation_suites.py", "tools/benchmark.py", "tools/reference_baselines.py", "tools/evaluation_audit.py", "tools/suite_inventory.py", "tools/evaluation_plan.py", "tools/study.py", "tests/test_uncertainty.py", "tests/test_uncertainty_study.py", "data/architecture_uncertainty_v1/tasks.json", "data/architecture_uncertainty_v1/tasks.manifest.json", "data/architecture_uncertainty_v1/links_v2.json", "docs/semantic_checks/architecture_uncertainty_v1_validation_002.json", "docs/EVALUATION_PLAN.json", "docs/UNCERTAINTY_EVALUATION.md", "reports/iteration_030_facts.json", "reports/iteration_030_suite_inventory.json"], "scope": "Controlled synthetic single-candidate association answerability, separated from complete primary results. Missingness is not a negative; unavailable observations, intentional uncertainty and execution failure are different states. No balanced detection, mixed partial-graph, independent human, production or actual model-performance claim."}.

**D09 Sensitivity to irrelevant presentation changes is unmeasured**

Priority: P1. Status: resolved. Evidence: unmeasured_risk.

Registered a separate source-preserving presentation component: 108 fixed retained parents, six views each, 648 cases in the same 18 original families and splits. Record order, JSON/header field order, consistent identifiers, four bounded phrase substitutions and an extra coherent identity assertion are independently checked against the portable parent corpus. All 648 labels and exact supported logical events are preserved; 2,272 parent/derived source, preparation and manifest files reconstruct byte for byte. Changed field/header order reaches model evidence. Public references retain the disclosed complete-join ceiling. Private parent/view/alignment metadata is excluded from model inputs. Per-view accuracy, definite-answer/graph agreement, all-view joint correctness and whole-family paired architecture effects are separate; constant negative answers have perfect agreement but only 50 percent balanced joint binding correctness. Frozen studies retain complete family/view sets and hash the parent corpus as well as derived sources and annotations. Real graph capacity fixtures complete all three arms at full output allowances with no source omissions.

**Effect on conclusions:** A measured difference could depend on presentation artifacts or prompt position.

**Fix location:** Postconstruction. Create semantics-preserving perturbations and keep every derivative in its original lineage group.

**Verification before closure:** Review label preservation and report consistency separately from base-case accuracy; do not count perturbations as independent samples.

**Sources:** `tools/architecture_dataset.py`, `data/architecture_v1/audit.json`, `tools/presentation_dataset.py`, `tools/presentation_semantics.py`, `tools/presentation_metrics.py`, `build_presentation_tasks.py`, `tools/benchmark.py`, `tools/semantic_validation.py`, `tools/dataset_validation.py`, `tools/evaluation_suites.py`, `tools/link_evaluation.py`, `tools/study.py`, `tools/suite_inventory.py`, `tools/analysis_engine.py`, `tools/evaluation_audit.py`, `tests/test_presentation.py`, `tests/test_presentation_runtime.py`, `tests/test_presentation_study.py`, `tests/test_context_capacity.py`, `docs/PRESENTATION_SENSITIVITY.md`, `docs/EVALUATION_PLAN.json`, `docs/EVALUATION_PLAN.md`, `data/architecture_presentation_v2/tasks.json`, `data/architecture_presentation_v2/tasks.manifest.json`, `data/architecture_presentation_v2/links_v1.json`, `docs/semantic_checks/architecture_presentation_v2.json`, `reports/iteration_034_reproducibility_001.json`, `reports/iteration_034_source_evidence_001.json`, `reports/iteration_034_suite_inventory.json`, `reports/iteration_034_presentation_preflight_002.txt`, `reports/iteration_034_capacity_probe_001.json`.

**Dependencies:** D02.

**Closure evidence:** {"iteration": 34, "verification_record": "docs/evaluation_audits/iteration_034_verification.json", "sources": ["tools/presentation_dataset.py", "tools/presentation_semantics.py", "tools/presentation_metrics.py", "build_presentation_tasks.py", "tools/benchmark.py", "tools/semantic_validation.py", "tools/dataset_validation.py", "tools/evaluation_suites.py", "tools/link_evaluation.py", "tools/study.py", "tools/suite_inventory.py", "tools/analysis_engine.py", "tools/evaluation_audit.py", "tests/test_presentation.py", "tests/test_presentation_runtime.py", "tests/test_presentation_study.py", "tests/test_context_capacity.py", "docs/PRESENTATION_SENSITIVITY.md", "docs/EVALUATION_PLAN.json", "docs/EVALUATION_PLAN.md", "data/architecture_presentation_v2/tasks.json", "data/architecture_presentation_v2/tasks.manifest.json", "data/architecture_presentation_v2/links_v1.json", "docs/semantic_checks/architecture_presentation_v2.json", "reports/iteration_034_reproducibility_001.json", "reports/iteration_034_source_evidence_001.json", "reports/iteration_034_suite_inventory.json", "reports/iteration_034_presentation_preflight_002.txt", "reports/iteration_034_capacity_probe_001.json"], "scope": "Offline readiness for finite synthetic paired presentation sensitivity, not measured model robustness, arbitrary paraphrase equivalence, human validation, independent incidents, universal invariance or additional C02 sample size. Actual model outcomes remain user-run. The balanced joint binding endpoint and paired family intervals stay separate from primary and other supporting components."}.

**D10 Identity and relationship patterns are overly clean**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Current joins use simple exact paths, usernames, hostname mappings and clearly separated addresses. Iteration 29: Current and historical hostname/address mappings, shared infrastructure, nearby accounts/resources and temporal competitors are source-bound and separately checked. Only the applicable same-recipient/resource/time/binding event edges enter the 144-edge gold graph; shared surface entities do not supply incident truth. This verifies the specified exact-identity grammar, not arbitrary real NAT/DHCP/alias resolution.

**Effect on conclusions:** Aliases, redirects, NAT, proxies, shared hosting, forwarded email and reused accounts are not represented.

**Fix location:** Preconstruction. Add explicit, reviewed identity-resolution evidence and hard negatives that share surface indicators.

**Verification before closure:** Check correct edge attribution and failure modes; shared infrastructure alone must not become proof of one incident.

**Sources:** `tools/architecture_dataset.py`, `data/architecture_v1/audit.json`.

**Dependencies:** L08.

**Closure evidence:** {"iteration": 29, "verification_record": "docs/evaluation_audits/iteration_029_verification.json", "sources": ["tools/competition_dataset.py", "build_competition_tasks.py", "tools/peer_context.py", "tools/analysis_engine.py", "tools/link_evaluation.py", "tests/test_competition_dataset.py", "tests/test_context_capacity.py", "data/architecture_v7/tasks.json", "data/architecture_v7/links_v1.json", "docs/semantic_checks/architecture_v7.json", "reports/iteration_027_facts.json", "reports/iteration_027_context_probe_after.json", "docs/COMPETITION_DATASET.md", "docs/EVALUATION_PLAN.json"], "scope": "Current and historical hostname/address mappings, shared infrastructure, nearby accounts/resources and temporal competitors are source-bound and separately checked. Only the applicable same-recipient/resource/time/binding event edges enter the 144-edge gold graph; shared surface entities do not supply incident truth. This verifies the specified exact-identity grammar, not arbitrary real NAT/DHCP/alias resolution."}.

**D11 Aggregate label prevalence can inflate accuracy**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Primary binding comparisons now implement the declared equal-family weights within truth class and equal positive/negative class weights, including bootstrap multiplicities. Other capability strata stay separate. Reports retain case/class counts and pooled descriptive denominators, add family-weighted strata, and label 1/10/50/90 percent prevalence calculations as hypothetical sensitivities rather than deployment prevalence. An unequal-size fixture has 90 percent pooled accuracy but correctly produces 50 percent under the prespecified family estimand.

**Effect on conclusions:** Aggregate accuracy can conceal false negatives and can be mistaken for evidence on a realistic deployment prevalence.

**Fix location:** Postconstruction and reporting. Preserve purposeful strata, declare their weights and report class-wise metrics and simple references.

**Verification before closure:** Report class counts, balanced/conditional metrics and false links; any operational prevalence analysis uses explicit assumptions.

**Sources:** `tools/architecture_dataset.py`, `data/architecture_v1/audit.json`, `tools/architecture_metrics.py`, `tools/benchmark.py`, `tools/study.py`, `tests/test_architecture_metrics.py`, `docs/EVALUATION_PLAN.json`.

**Dependencies:** R03.

**Closure evidence:** {"iteration": 20, "verification_record": "docs/evaluation_audits/iteration_020_verification.json", "sources": ["tools/architecture_metrics.py", "tools/benchmark.py", "tools/study.py", "tests/test_architecture_metrics.py", "docs/EVALUATION_PLAN.json"], "scope": "Purposeful simulation strata and declared estimand. The dataset mixture is not measured deployment prevalence; no transferability of class-conditional accuracy is asserted."}.

**D12 Many rows come from few dependent family designs**

Priority: P1. Status: accepted_scope_limit. Evidence: confirmed_limit.

Iteration 63 adds 864 configuration v2 cases in 108 constructed session groups, with every 36-cell identity-structure/native-format/event-load combination present in each split. Labels and 432 exact positive links derive from sources and pass separate parsing/path checking. Every proper source subset has a 50-percent association ceiling in each split. All 3132 active cases pass semantic/preflight checks; prior dataset bytes are preserved. All-arm full-allowance and deep-alias/composed-translation repair tests pass. The preliminary 288-case v1 grid and failed local checks remain retained. No model evaluation informed selection. User explicitly chooses broader controlled comparison and defers real-world applicability; the independent incident-sampling shortfall is accepted for this finite scope, not declared resolved or replaced by synthetic IDs.

**Effect on conclusions:** Case count overstates independent coverage; changing the seed does not create new observations.

**Fix location:** Preconstruction and statistics. Expand independent source/mechanism groups and preserve lineage; retain family-aware uncertainty.

**Verification before closure:** Count independent groups, review sampling assumptions and prevent resampling derivatives as independent incidents.

**Sources:** `tools/architecture_dataset.py`, `data/architecture_v1/audit.json`, `tools/coverage_inventory.py`, `report_dataset_coverage.py`, `tools/evaluation_plan.py`, `docs/EVALUATION_PLAN.json`, `docs/evaluation_plans/plan_2.25.0.json`, `docs/EVALUATION_PLAN.md`, `docs/DATASET_COVERAGE_LIMITS.md`, `tests/test_coverage_inventory.py`, `reports/iteration_040_lineage_inventory_002.json`, `reports/iteration_040_suite_inventory.json`, `tools/source_intake.py`, `inspect_source_extension.py`, `tools/evaluation_suites.py`, `tests/test_source_intake.py`, `tests/test_evaluation_plan.py`, `docs/DATASET_EXPANSION_REPAIR.md`, `docs/source_extensions/expansion_v1.json`, `docs/evaluation_plans/plan_2.41.0.json`, `docs/evaluation_plans/plan_2.40.0.json`, `docs/EVALUATION_HANDOFF.md`, `docs/SEMESTER_PROJECT_READINESS.md`, `docs/DATASET_CHANGES_REPORT.md`, `docs/EVALUATION_REPAIR_ORDER.json`, `docs/EVALUATION_REPAIR_ORDER.md`, `AGENTS.md`, `reports/iteration_061_seal_check_001.json`, `reports/iteration_062_intake_tests_001.txt`, `reports/iteration_062_intake_tests_002.txt`, `reports/iteration_062_intake_tests_003.txt`, `reports/iteration_062_uncollected_intake_001.json`, `reports/iteration_062_uncollected_intake_001.txt`, `reports/iteration_062_coverage_001.json`, `reports/iteration_062_final_offline_suite_check_001.json`, `reports/iteration_062_final_coverage_001.json`, `reports/iteration_062_final_suite_inventory_001.json`, `reports/iteration_062_final_setup_check_001.json`, `reports/iteration_062_prospective_freeze_001.txt`, `reports/plans/development_assessment_confirmation_20261213_001.json`, `reports/plans/development_assessment_confirmation_20261213_001.provenance.json`, `reports/_check_source_expansion_062.py`, `reports/_record_source_expansion_062.py`, `reports/_record_progress.py`, `reports/iteration_062_final_ds_controlled_semantics_001.json`, `reports/iteration_062_final_ds_uncertainty_semantics_001.json`, `reports/iteration_062_final_ds_mechanism_semantics_001.json`, `reports/iteration_062_final_ds_renderer_semantics_001.json`, `reports/iteration_062_final_ds_presentation_semantics_001.json`, `tools/configuration_dataset.py`, `build_configuration_tasks.py`, `tools/generalization_dataset.py`, `tools/generalization_semantics.py`, `tools/generalization.py`, `tools/benchmark.py`, `tools/study.py`, `tools/native_interactions.py`, `tests/test_configuration_dataset.py`, `tests/test_interface_integration.py`, `docs/CONFIGURATION_STUDY.json`, `docs/configuration_studies/configuration_grid_v2.json`, `docs/CONTROLLED_CONFIGURATION_BENCHMARK.md`, `docs/evaluation_plans/plan_2.42.0.json`, `docs/evaluation_plans/plan_2.43.0.json`, `docs/evaluation_plans/plan_2.44.0.json`, `docs/semantic_checks/architecture_configuration_v1_validation_001.json`, `docs/semantic_checks/architecture_configuration_v2_validation_001.json`, `reports/iteration_062_seal_check_001.json`, `reports/iteration_063_build_001.txt`, `reports/iteration_063_tests_001.txt`, `reports/iteration_063_tests_002.txt`, `reports/iteration_063_build_validation_002.txt`, `reports/iteration_063_build_v2_001.txt`, `reports/iteration_063_offline_suite_check_001.json`, `reports/iteration_063_coverage_001.json`, `reports/iteration_063_suite_inventory_001.json`, `reports/_verify_configuration_suite_063.py`, `reports/_record_configuration_063.py`, `reports/iteration_063_ds_controlled_semantics_001.json`, `reports/iteration_063_ds_uncertainty_semantics_001.json`, `reports/iteration_063_ds_mechanism_semantics_001.json`, `reports/iteration_063_ds_renderer_semantics_001.json`, `reports/iteration_063_ds_presentation_semantics_001.json`, `reports/iteration_063_ds_configuration_semantics_001.json`.

**Dependencies:** R06.

**Accepted claim restriction:** User explicitly selected broader controlled architecture comparison and deferred real-world applicability on December 13. Initial claims concern the finite prespecified panels, including the full 36-cell configuration census in each split. Distinct sessions/cells are not independent observed incidents; independent population sample size and external/expert validity remain unestablished. This accepts a scope limit, not empirical closure of D12. Reactivate independent sampling/review requirements before population, unseen-attack or deployment claims.

### IP evidence

**IP01 Network service configuration never varies**

Priority: P1. Status: open. Evidence: confirmed_limit.

The revised candidate still has only open TCP/443 HTTPS with certificate names, 36 mapping artifacts over 36 addresses; action-scope changes do not add service diversity. The temporal architecture_v3 successor preserves these counts and synthetic/lineage limitations.

**Effect on conclusions:** IP results cannot establish robustness to port/service diversity, filtered hosts, protocol errors or version ambiguity.

**Fix location:** Preconstruction. Add independent service/configuration families and appropriate benign, exposed, unknown and verified-property controls.

**Verification before closure:** Coverage is measured by service/configuration family, not number of addresses, with independently reviewed labels.

**Sources:** `tools/architecture_dataset.py`, `tools/nmap_scanner.py`, `docs/IP_PROPERTY_EVALUATION.md`.

**IP02 Live scan and normalization correctness are bypassed**

Priority: P1. Status: open. Evidence: confirmed_limit.

The new protocol constructs service/DNS JSON and feeds prepared evidence directly; it does not run Nmap, DNS or NVD processing.

**Effect on conclusions:** The experiment cannot substantiate end-to-end IP collection or tool integration accuracy.

**Fix location:** Suite design and pipeline. Keep frozen reasoning tests and add separately scored raw-capture replay and controlled live-integration checks.

**Verification before closure:** Replay starts from immutable raw tool outputs; live observations have scope, timestamps, failures and provenance recorded.

**Sources:** `tools/architecture_dataset.py`, `tools/nmap_scanner.py`, `docs/IP_PROPERTY_EVALUATION.md`.

**Dependencies:** R01.

**IP03 No CVE applicability or vulnerable-host ground truth**

Priority: P1. Status: open. Evidence: confirmed_limit.

Every synthetic service record says vulnerability assessment was not performed. The existing FTP library establishes one property, not whole-host risk.

**Effect on conclusions:** Network correlation performance cannot establish vulnerability detection accuracy.

**Fix location:** Preconstruction and label schema. Add configuration/protocol-verified applicability cases only if vulnerability claims are in scope; otherwise explicitly exclude that claim.

**Verification before closure:** Each vulnerability label identifies affected product/version/configuration and independent verification, including negative and unknown controls.

**Sources:** `tools/architecture_dataset.py`, `tools/nmap_scanner.py`, `docs/IP_PROPERTY_EVALUATION.md`.

**Dependencies:** R01, L07.

**IP04 Hostname mappings assume a clean one-to-one session world**

Priority: P1. Status: open. Evidence: confirmed_limit.

Each family uses two names and two addresses with an uncomplicated swapped mapping.

**Effect on conclusions:** Dynamic DNS, several addresses per name, shared addresses, changing ownership and certificates with several names are not tested.

**Fix location:** Preconstruction. Add time-scoped many-to-many binding cases and explicit source reliability/coverage.

**Verification before closure:** Review mapping validity intervals and ambiguous joins; no rule may infer one victim or incident from an address alone.

**Sources:** `tools/architecture_dataset.py`, `tools/nmap_scanner.py`, `docs/IP_PROPERTY_EVALUATION.md`.

**Dependencies:** D10, L02.

**IP05 Synthetic identity evidence is presented with capture-like wording**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Source observation origin is now visible in the shared synthesis context, deterministic final narrative header, scenario/agent text exports and blinded judge evidence/notice. Synthetic name bindings, receiver clocks and certificate metadata are labelled simulated assertions. Missing origin remains unknown instead of becoming measured. Tests preserve blinding, source text and stable evidence IDs while checking both graph profiles and readable exports.

**Effect on conclusions:** Readers or report consumers could interpret hypothetical bindings as empirical captures.

**Fix location:** Postconstruction and reporting. Preserve origin labels visibly in exported evidence/reports and distinguish simulated assertions from raw capture provenance.

**Verification before closure:** Audit exports and judge inputs for explicit synthetic origin; no transformation promotes a hypothetical fact to measured evidence.

**Sources:** `tools/architecture_dataset.py`, `tools/nmap_scanner.py`, `docs/IP_PROPERTY_EVALUATION.md`, `tools/observation_origin.py`, `tools/analysis_engine.py`, `tools/reporting.py`, `judge/runner.py`, `state/investigation.py`, `tests/test_observation_origin.py`, `docs/EVALUATION_PLAN.json`.

**Closure evidence:** {"iteration": 22, "verification_record": "docs/evaluation_audits/iteration_022_verification.json", "sources": ["tools/observation_origin.py", "tools/analysis_engine.py", "tools/reporting.py", "judge/runner.py", "state/investigation.py", "tests/test_observation_origin.py", "docs/EVALUATION_PLAN.json"], "scope": "Visible origin in model context and exported reports/judge inputs; original synthetic artifacts and verbatim provider traces remain preserved. Raw provider response files require their saved request context."}.

**IP06 The recorded IP property library remains a development sample**

Priority: P1. Status: open. Evidence: confirmed_limit.

The separate library has twelve cases, five measured observations and seven derived variants from two VM families, all development cases.

**Effect on conclusions:** It cannot independently validate host/service generalization or be counted as twelve independent empirical hosts.

**Fix location:** Suite design and collection. Keep its property-specific scope and add independent measured families with source-group holdouts before broader claims.

**Verification before closure:** Inventory measured versus derived cases, host-image lineage, class balance and held-out families; never convert denied FTP into host safety.

**Sources:** `tools/architecture_dataset.py`, `tools/nmap_scanner.py`, `docs/IP_PROPERTY_EVALUATION.md`.

**Dependencies:** IP01, IP03.

### Labels and ground truth

**L01 Authorization truth does not check the performed action**

Priority: P0. Status: resolved. Evidence: reproduced_gap.

Iteration 7 builds immutable architecture_v2 (schema 7, exact_action_scope_v1): 468 synthetic cases in the same 18 families, including six new authorization execution contrasts per family. Exact action/method/path/request, host/account/reference and inclusive time checks are exercised independently in test specifications; missing fields/empty logs are rejected. The revised audit no longer reproduces the action-scope gap, while the old dataset remains intact and binding freshness still fails. All 145 regression tests pass and free three-arm preflight succeeds. Independent policy/case review is still required by the closure criterion. Iteration 12: the separate source-derived checker verifies the prepared repair under the explicitly narrowed policy-conditional semester scope.

**Effect on conclusions:** Extensions or postprocessing can silently inherit an approval for an out-of-scope action. This probe does not show that current fixed SQL examples are mislabeled.

**Fix location:** Annotation code and preconstruction. Represent approved action/probe scope explicitly and validate it against observed execution, independently of the generator.

**Verification before closure:** Action-, method-, resource-, account-, host-, reference- and time-scope mutations each yield reviewed correct labels; preserve current valid cases.

**Sources:** `tools/architecture_dataset.py`, `state/findings.py`, `tools/evaluation.py`, `tools/controlled_dataset.py`, `build_repaired_tasks.py`, `data/architecture_v2/tasks.json`, `data/architecture_v2/tasks.manifest.json`, `tools/benchmark.py`, `tests/test_controlled_dataset.py`, `docs/ACTION_SCOPE_REPAIR.md`, `docs/EVALUATION_PLAN.json`.

**Closure evidence:** {"iteration": 12, "verification_record": "docs/evaluation_audits/iteration_012_verification.json", "sources": ["tools/semantic_validation.py", "validate_policy_semantics.py", "tools/dataset_validation.py", "tools/evaluation_audit.py", "tests/test_semantic_validation.py", "docs/semantic_checks/architecture_v4_attempt_001.json", "docs/semantic_checks/architecture_v4.json", "docs/SEPARATE_SEMANTIC_CHECKER.md", "docs/EVALUATION_PLAN.json", "data/architecture_v4/tasks.json"], "scope": "Exact execution action/method/path/request, host/account/reference/window and approval-before-execution follow the explicit simulated policy, confirmed by separate source-derived algorithm and adversarial tests. No real approval authenticity or independent human review is claimed."}.

**L02 Binding truth ignores network-observation freshness**

Priority: P1. Status: resolved. Evidence: reproduced_gap.

Iteration 9 creates immutable architecture_v3 (schema 8, time_scoped_binding_v1), retaining 468 cases/18 families. A binding must have coherent explicit capture/validity times, apply at execution time and resolve uniquely; unsupported bindings produce an explicit insufficient-evidence target. Definite independent mismatches remain scoped negatives/violations. Tests cover stale/missing/expired/conflicting bindings and historical/current row permutations. The public reference v2 independently checks explicit interval eligibility and abstains when unsupported. All 153 regression tests pass. The revised audit no longer reproduces the stale-binding positive-label gap. Iteration 12: the separate source-derived checker verifies the prepared repair under the explicitly narrowed policy-conditional semester scope.

**Effect on conclusions:** Future stale or changed-binding cases can be assigned unsupported correlation truth; current fresh fixtures do not expose the gap.

**Fix location:** Annotation code and preconstruction. Require temporal validity of a binding and define uncertain, conflicting or missing mapping outcomes.

**Verification before closure:** Fresh, stale, unknown-time, changed and conflicting mappings produce independently reviewed outcomes, without silently taking the last row.

**Sources:** `tools/architecture_dataset.py`, `state/findings.py`, `tools/evaluation.py`, `tools/temporal_dataset.py`, `build_temporal_tasks.py`, `data/architecture_v3/tasks.json`, `data/architecture_v3/tasks.manifest.json`, `tools/reference_baselines.py`, `tools/evaluation_audit.py`, `tools/benchmark.py`, `tests/test_temporal_dataset.py`, `docs/TEMPORAL_BINDING_REPAIR.md`, `docs/EVALUATION_PLAN.json`, `AGENTS.md`.

**Dependencies:** L04.

**Closure evidence:** {"iteration": 12, "verification_record": "docs/evaluation_audits/iteration_012_verification.json", "sources": ["tools/semantic_validation.py", "validate_policy_semantics.py", "tools/dataset_validation.py", "tools/evaluation_audit.py", "tests/test_semantic_validation.py", "docs/semantic_checks/architecture_v4_attempt_001.json", "docs/semantic_checks/architecture_v4.json", "docs/SEPARATE_SEMANTIC_CHECKER.md", "docs/EVALUATION_PLAN.json", "data/architecture_v4/tasks.json"], "scope": "Time-scoped binding annotation and interval-aware reference handle fresh/stale/missing/conflicting data without a last-row or positive-by-default assumption, confirmed by separate algorithm/mutations. These are synthetic validity facts, not universal TTLs or empirical captures."}.

**L03 Approval authenticity and policy are stipulated**

Priority: P1. Status: accepted_scope_limit. Evidence: confirmed_limit.

Iteration 11 explicitly records the simulation trust boundary: authentic approval fixtures, exact permission/no-standing-approval policy, policy-defined unapproved attempts, authoritative synthetic binding intervals and a separate simulated receiver clock. This is a scope declaration, not actual authentication or independent review. Primary plan 2.3.0 excludes real approval/channel authentication, real operator-intent inference, empirical collector validity and operational benefit. The prospective plan/register pass the existing design validator; no new code, data, model or tests are needed for this documentation-only scope decision.

**Effect on conclusions:** Authorization classification does not demonstrate approval authentication or distinguish malicious intent from every real policy violation.

**Fix location:** Preconstruction and claim definition. Keep this assumption explicit and add separate evidence for approval verification and benign misconfiguration where claimed.

**Verification before closure:** Independent reviewers agree on the operational policy and counterexamples; conclusions do not generalize beyond the tested trust assumptions.

**Sources:** `tools/architecture_dataset.py`, `state/findings.py`, `tools/evaluation.py`, `docs/TRUST_POLICY_SCOPE.md`, `docs/EVALUATION_PLAN.json`, `docs/EVALUATION_PLAN.md`.

**Dependencies:** R01.

**Accepted claim restriction:** The narrowed semester objective is explicitly conditional on the supplied synthetic approval, binding and receiver facts and operational policy. It excludes approval authentication, general real operator-intent judgments, successful compromise, empirical collection validity and deployment efficacy. Code consistency and mutation tests do not establish these real-world assumptions.

**L04 Negative, unknown and out-of-scope relations lack a complete shared ontology**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Iteration 5 implements evidence_targets_v1: supported positive/negative, insufficient evidence and out-of-scope truth; independently recorded answerability/source availability; and execution outcomes. Additional controlled result/summary metrics preserve original binary scores and distinguish latent world truth from evidence-supported targets. The complete-fixture adapter refuses incomplete observations and withholds all annotations from detector and judge inputs. All 137 regression tests pass.

**Effect on conclusions:** An unsupported link can be conflated with a proven negative; all-known synthetic labels do not validate real uncertainty handling.

**Fix location:** Label schema and scoring. Define truth/answerability independently for detection, association, causation, vulnerability and source availability.

**Verification before closure:** Test supported positive, supported negative and insufficient-evidence cases with explicit denominators and abstention policies.

**Sources:** `tools/architecture_dataset.py`, `state/findings.py`, `tools/evaluation.py`, `state/label_ontology.py`, `tools/ontology_metrics.py`, `tools/benchmark.py`, `tests/test_label_ontology.py`, `tests/test_architecture_dataset.py`, `docs/LABEL_ONTOLOGY.md`, `docs/EVALUATION_PLAN.json`, `docs/SEMESTER_PROJECT_READINESS.md`.

**Closure evidence:** {"iteration": 5, "verification_record": "docs/evaluation_audits/iteration_005_verification.json", "sources": ["state/label_ontology.py", "tools/ontology_metrics.py", "tools/benchmark.py", "tests/test_label_ontology.py", "tests/test_architecture_dataset.py", "docs/LABEL_ONTOLOGY.md", "docs/EVALUATION_PLAN.json", "docs/SEMESTER_PROJECT_READINESS.md"], "scope": "Resolves the shared definition, validation and observable-target scoring contract on the controlled protocol. Does not independently review labels, repair action/time rules, add uncertain source cases, or finish E05 detector/judge failure accounting."}.

**L05 No independent annotation review or adjudication**

Priority: P0. Status: accepted_scope_limit. Evidence: confirmed_limit.

Iteration 8 prepares an immutable, wrapper-blinded 26-case development review packet covering every revised variant, with a separate maintainer key, blank response/declaration forms and a strict disagreement-preserving assessor. Three tests reject blank/non-independent responses, missing cases and accidental key exposure; synthetic unit-test responses are not real review evidence. The user explicitly reports that no independent reviewer is available. No human annotations or adjudications have occurred.

**Effect on conclusions:** Self-consistency can preserve a shared conceptual or coding error.

**Fix location:** Annotation process. Use an independent policy review and a blinded representative annotation exercise, record disagreements and adjudicate before final test freeze.

**Verification before closure:** Store reviewer decisions, disagreement categories, corrections and reviewed scope; an LLM judge does not substitute for this evidence.

**Sources:** `tools/architecture_dataset.py`, `state/findings.py`, `tools/evaluation.py`, `tools/annotation_review.py`, `prepare_annotation_review.py`, `tests/test_annotation_review.py`, `data/annotation_reviews/architecture_v2_development/manifest.json`, `data/annotation_reviews/architecture_v2_development/reviewer_packet.zip`, `docs/SEMESTER_PROJECT_READINESS.md`, `docs/EVALUATION_PLAN.json`, `tools/evaluation_plan.py`.

**Accepted claim restriction:** Independent human review is unavailable per the user. The semester study is restricted to performance under explicit synthetic operational-policy axioms with separate executable checks. It cannot establish human-validated cyber labels, expert-equivalent explanations, deployment detection accuracy or operational benefit. Blinded review infrastructure is retained but its blank forms supply no evidence; this limitation must be reopened if broader claims are pursued.

**L06 Canonical preparation checks are not independent semantic validation**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Iteration 12 requires a separate standard-library-only source-derived semantic checker before schema-9 evaluation and auditing. It does not call generator, preparation or annotation functions and analytically checks receiver-time intervals, permission scope, binding validity, source/prepared preservation, receipt/message association, origin, private-field exclusion, lineage and proper-source-subset collision ceilings. It agrees with all 468 current cases. Mutation tests rebuild all hashes and primary-oracle outputs, then demonstrate rejection of contradictory request fields, wrong-message receipts and private rules manufacturing attack labels before any model graph is constructed. The first unsupported-browser-cookie-grammar attempt is preserved; its vocabulary was clarified without editing labels. All 165 regression tests pass.

**Effect on conclusions:** Checksums catch edits but cannot establish that source records, policies and labels describe a coherent incident.

**Fix location:** Validation and preconstruction. Add independent schema/semantic checks for conflicting DNS, malformed times, header/body disagreement, impossible sequences and annotation invariants.

**Verification before closure:** Mutation tests fail for semantic inconsistencies even when all hashes and the generator output are recomputed.

**Sources:** `tools/architecture_dataset.py`, `state/findings.py`, `tools/evaluation.py`, `tools/semantic_validation.py`, `validate_policy_semantics.py`, `tools/dataset_validation.py`, `tools/evaluation_audit.py`, `tests/test_semantic_validation.py`, `docs/semantic_checks/architecture_v4_attempt_001.json`, `docs/semantic_checks/architecture_v4.json`, `docs/SEPARATE_SEMANTIC_CHECKER.md`, `docs/EVALUATION_PLAN.json`, `data/architecture_v4/tasks.json`.

**Dependencies:** L01, L02, L05.

**Closure evidence:** {"iteration": 12, "verification_record": "docs/evaluation_audits/iteration_012_verification.json", "sources": ["tools/semantic_validation.py", "validate_policy_semantics.py", "tools/dataset_validation.py", "tools/evaluation_audit.py", "tests/test_semantic_validation.py", "docs/semantic_checks/architecture_v4_attempt_001.json", "docs/semantic_checks/architecture_v4.json", "docs/SEPARATE_SEMANTIC_CHECKER.md", "docs/EVALUATION_PLAN.json", "data/architecture_v4/tasks.json"], "scope": "Named separate-implementation semantic/integrity checks for the current complete schema-9 synthetic grammar. Same assistant authorship and no human review remain explicit. This closes the missing second-check engineering gap and verifies the prepared L01/L02/L09 repairs under plan 2.x; it does not establish external security validity, remove D03/D04 artifacts or cover future formats/cases."}.

**L07 Threat, exposure, attempt, compromise and alert endpoints need separate claim mapping**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Iteration 6 implements controlled_outcomes_v1: private source/evidence-bound outcome annotations and overlapping case strata for credential requests, submission attempts, authorized and unauthorized probes, routine document access and service exposure. Observed blocked/success/unknown results remain separate; the schema rejects a confirmed compromise assertion. Unsupported actions/authorization contexts fail closed. Three outcome, eight pipeline and eight plan checks pass.

**Effect on conclusions:** A single malicious percentage can conflate substantially different security outcomes or be described as successful compromise detection.

**Fix location:** Label schema and reporting. Preserve typed outcomes and document the precise endpoint supported by each source label and case.

**Verification before closure:** Reports never infer compromise from a blocked attempt, or benign host status from one denied property; metrics are stratified by outcome.

**Sources:** `tools/architecture_dataset.py`, `state/findings.py`, `tools/evaluation.py`, `state/security_outcomes.py`, `tools/benchmark.py`, `tests/test_security_outcomes.py`, `tests/test_architecture_dataset.py`, `docs/SECURITY_OUTCOMES.md`, `docs/EVALUATION_PLAN.json`.

**Closure evidence:** {"iteration": 6, "verification_record": "docs/evaluation_audits/iteration_006_verification.json", "sources": ["state/security_outcomes.py", "tools/benchmark.py", "tests/test_security_outcomes.py", "tests/test_architecture_dataset.py", "docs/SECURITY_OUTCOMES.md", "docs/EVALUATION_PLAN.json"], "scope": "Resolves typed endpoint mapping and reporting on the controlled schema-6 component. Existing IP-property scope stays unchanged; legacy/external targets require explicit adapters. Does not establish successful compromise, causation, CVE applicability, host safety or independent policy review."}.

**L08 Boolean correlation lacks exact edge and incident truth**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Iteration 13 adds immutable interaction_truth_v1 sidecar labels for all 468 current cases, with 72 supported interactions and exact event/victim/host/address/path plus five canonical source records. Independent source-derived event membership and record-level attributes/support validate the annotation without sending gold to models. An opt-in required GroundedIncident contract is shared by every arm and preserves legacy Incident when not selected. Planned-case metrics distinguish wrong victims, extra/missing links, canonical support, class-balanced graph accuracy, repeated edges and failures; failed negative outputs receive no empty-graph credit. Eight targeted link/runner/graph/privacy checks and 38 parity/control/plan/audit regressions pass.

**Effect on conclusions:** A correct yes/no answer may coexist with an invented or incorrect explanation, and multi-incident extensions cannot be evaluated precisely.

**Fix location:** Preconstruction and scoring. Add reviewable edge/incident truth and link-level correctness metrics, preserving the case-level endpoint separately.

**Verification before closure:** Test correct links, extra false links, missing links, wrong victims and correct unlinked findings on the same case.

**Sources:** `tools/architecture_dataset.py`, `state/findings.py`, `tools/evaluation.py`, `state/interactions.py`, `state/investigation.py`, `tools/link_evaluation.py`, `build_link_truth.py`, `tools/analysis_engine.py`, `tools/benchmark.py`, `tools/evaluation_audit.py`, `tools/evaluation_plan.py`, `tests/test_link_evaluation.py`, `data/architecture_v4/links_v1.json`, `docs/EXACT_INTERACTION_EVALUATION.md`, `docs/EVALUATION_PLAN.json`, `docs/EVALUATION_PLAN.md`.

**Dependencies:** L04, L05.

**Closure evidence:** {"iteration": 13, "verification_record": "docs/evaluation_audits/iteration_013_verification.json", "sources": ["state/interactions.py", "state/investigation.py", "tools/link_evaluation.py", "build_link_truth.py", "tools/analysis_engine.py", "tools/evaluation.py", "tools/benchmark.py", "tools/evaluation_audit.py", "tools/evaluation_plan.py", "tests/test_link_evaluation.py", "data/architecture_v4/links_v1.json", "docs/EXACT_INTERACTION_EVALUATION.md", "docs/EVALUATION_PLAN.json", "docs/EVALUATION_PLAN.md"], "scope": "Exact supported interaction set and canonical source support on the current single-email synthetic policy, with optional shared output profile and full planned-case denominators. Free-text explanation faithfulness, causation and arbitrary multi-incident reconstruction remain separate A06/J/D06 work; no human or real-world validity is asserted."}.

**L09 Email Date is treated as delivery time without receiver evidence**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Iteration 10 creates immutable architecture_v4 (schema 9, receiver_timed_policy_v1) with separate synthetic receiver observations, source/time/uncertainty and non-label-derived message handles. Changing, removing or corrupting sender Date no longer changes a supported temporal link; unsupported/missing receipt evidence does not fall back to sender headers. Clock intervals are checked at boundaries and interior transition regions; ambiguous outcomes remain insufficient. Approval must arrive before execution. Six receipt/graph/privacy tests, seven audit tests, nine plan tests and seven reference tests pass. The free reference-only run scores 78 development cases with public_references_v3 and zero model/live-tool calls; all three current annotation probes pass. Iteration 12: the separate source-derived checker verifies the prepared repair under the explicitly narrowed policy-conditional semester scope.

**Effect on conclusions:** Transfer to external or clock-skewed/forged-header examples can assign unsupported interaction windows even when network/log timestamps are correct.

**Fix location:** Preconstruction, temporal provenance and annotation/reference adapters. Represent trusted receipt/observation time independently from sender Date; record clock source, timezone, uncertainty and validity. Keep the current synthetic assumption explicit until a new version supplies independent timing evidence.

**Verification before closure:** Reviewed cases vary sender Date independently from trusted receipt time, clock skew and missing timing. Truth and references use supported receipt evidence or abstain; changing an untrusted header alone must not manufacture or erase a supported temporal link.

**Sources:** `tools/architecture_dataset.py`, `tools/reference_baselines.py`, `docs/REFERENCE_BASELINES.md`, `tools/receipt_dataset.py`, `build_receiver_timed_tasks.py`, `data/architecture_v4/tasks.json`, `data/architecture_v4/tasks.manifest.json`, `tools/temporal_dataset.py`, `tools/benchmark.py`, `tools/evaluation_audit.py`, `tests/test_receipt_dataset.py`, `tests/test_evaluation_audit.py`, `docs/RECEIVER_TIME_REPAIR.md`, `docs/EVALUATION_PLAN.json`, `reports/iteration_010_reference_run.json`.

**Dependencies:** L02, L04, L05.

**Closure evidence:** {"iteration": 12, "verification_record": "docs/evaluation_audits/iteration_012_verification.json", "sources": ["tools/semantic_validation.py", "validate_policy_semantics.py", "tools/dataset_validation.py", "tools/evaluation_audit.py", "tests/test_semantic_validation.py", "docs/semantic_checks/architecture_v4_attempt_001.json", "docs/semantic_checks/architecture_v4.json", "docs/SEPARATE_SEMANTIC_CHECKER.md", "docs/EVALUATION_PLAN.json", "data/architecture_v4/tasks.json"], "scope": "Separate receiver-clock source, uncertainty and no sender-Date fallback are verified by a distinct analytical interval implementation and Date/missing-receipt mutations. Real gateway provenance remains excluded; legacy datasets retain their original assumptions."}.

### Architecture and evidence handling

**A01 The cyclic implementation uses fixed entity queries**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

The actual bounded communication is now named frozen_entity_observation_v1 and saved in graph state. Its definition specifies sorted scripted entity-occurrence questions, frozen-source answers, source-wide finding scope, no acquisition, query/iteration bounds and one-review controlled schedule. Trace checks reject ungrounded entities, false occurrence/citation answers, missing assessment scope, invalid unavailable answers, duplicate identities and queries when communication is disabled. Three-arm fairness checks now include trace integrity.

**Effect on conclusions:** Results concern this bounded scripted communication protocol, not arbitrary autonomous multi-agent reasoning.

**Fix location:** Architecture definition and claim restriction. Describe and version the actual protocol; broaden it only through a separate controlled experiment.

**Verification before closure:** Trace checks show what was queried, what evidence changed and when revision occurred; claims match those operations.

**Sources:** `tools/analysis_engine.py`, `tools/evidence.py`, `cyclic_threat_detector/agents/investigation.py`, `cyclic_threat_detector/router.py`, `tools/communication_protocol.py`, `tools/workflow.py`, `tools/revision_control.py`, `tools/benchmark.py`, `state/investigation.py`, `tests/test_communication_protocol.py`, `docs/BOUNDED_COMMUNICATION_PROTOCOL.md`, `docs/EVALUATION_PLAN.json`.

**Dependencies:** R01.

**Closure evidence:** {"iteration": 23, "verification_record": "docs/evaluation_audits/iteration_023_verification.json", "sources": ["tools/communication_protocol.py", "tools/workflow.py", "tools/revision_control.py", "tools/benchmark.py", "state/investigation.py", "tests/test_communication_protocol.py", "docs/BOUNDED_COMMUNICATION_PROTOCOL.md", "docs/EVALUATION_PLAN.json"], "scope": "Results concern bounded scripted evidence sharing and peer-informed revision; no model-selected questioning, new tool acquisition, unrestricted conversation or autonomous investigation claim."}.

**A02 Budget and scheduling effects can truncate investigations**

Priority: P1. Status: resolved. Evidence: unmeasured_risk.

Investigation limits are now explicit common parameters in CLI/API runs, JSON/CSV experiment identity, comparison profiles, summaries and immutable study locks. Frozen execution forwards and verifies the selected limits before graph/model construction; run/check reject budget overrides. Source-derived completion diagnostics distinguish missing primaries/reviews, unavailable skips, pending and unconsumed inquiries, exact unissued query identities, unknown enumeration and iteration/inquiry stops. A completed schedule is not confused with complete candidate coverage, and reaching an exact boundary after completing work is not a false stop. Six-by-six boundary fixtures and 75 source-selected development stress configurations across all five retained candidate components passed. A separate hash-checked enumeration of all 2,268 current cases finds maxima of 16/14/18/14/18 candidate inquiries, below the default 24. The unchanged-source controlled protocol has at most N primary, N answering-batch and N review steps, hence at most nine for three domains, below the default 12. Existing default scheduling therefore fits the current finite components. Prespecified one-limit-at-a-time supporting configurations and a read-only saved-run report retain all-attempt correctness and missing completion rather than filter failures. An injected-failure frozen pilot preserves all 78 planned attempts, per-arm limits and missing telemetry; interruption/resume and full-output capacity regressions remain checked.

**Effect on conclusions:** Larger cases may reach synthesis with incomplete inquiries or unconsumed peer evidence, with unequal effects across architectures.

**Fix location:** Pipeline and stress datasets. Add budget-boundary tests, explicit completion metrics and resource-policy sensitivity analysis.

**Verification before closure:** Report pending inquiries, consumed revisions, stop reasons and correctness at each declared budget; do not suppress incomplete runs.

**Sources:** `tools/analysis_engine.py`, `tools/evidence.py`, `cyclic_threat_detector/agents/investigation.py`, `cyclic_threat_detector/router.py`, `tools/investigation_budget.py`, `tools/workflow.py`, `state/investigation.py`, `tools/benchmark.py`, `tools/revision_control.py`, `tools/study.py`, `freeze_study.py`, `report_budget_sensitivity.py`, `tools/evaluation_plan.py`, `docs/EVALUATION_PLAN.json`, `docs/evaluation_plans/plan_2.20.0.json`, `docs/EVALUATION_PLAN.md`, `docs/INVESTIGATION_BUDGETS.md`, `tests/test_investigation_budget.py`, `tests/test_budget_volume.py`, `tests/test_budget_reports.py`, `tests/test_budget_study.py`, `reports/iteration_035_candidate_bounds_001.json`, `reports/iteration_035_budget_volume_001.json`, `reports/iteration_035_report_cli_001.json`, `reports/iteration_035_budget_preflight_001.txt`, `reports/iteration_035_suite_inventory.json`.

**Dependencies:** D06, R02.

**Closure evidence:** {"iteration": 35, "verification_record": "docs/evaluation_audits/iteration_035_verification.json", "sources": ["tools/investigation_budget.py", "tools/workflow.py", "tools/analysis_engine.py", "state/investigation.py", "tools/benchmark.py", "tools/revision_control.py", "tools/study.py", "freeze_study.py", "report_budget_sensitivity.py", "tools/evaluation_plan.py", "docs/EVALUATION_PLAN.json", "docs/evaluation_plans/plan_2.20.0.json", "docs/EVALUATION_PLAN.md", "docs/INVESTIGATION_BUDGETS.md", "tests/test_investigation_budget.py", "tests/test_budget_volume.py", "tests/test_budget_reports.py", "tests/test_budget_study.py", "reports/iteration_035_candidate_bounds_001.json", "reports/iteration_035_budget_volume_001.json", "reports/iteration_035_report_cli_001.json", "reports/iteration_035_budget_preflight_001.txt", "reports/iteration_035_suite_inventory.json"], "scope": "Offline scheduling/completion readiness under the current bounded frozen-evidence protocol. The proof bounds graph steps and scripted inquiry identities only; it does not certify full-output prompt capacity, semantic question recall, model correctness, backend reliability, equal computation or unrestricted cyclic investigation. Actual budget-response/accuracy sensitivity is user-run supporting evidence, not pooled default C02 results."}.

**A03 Evidence selection and duplicated metadata can affect comparisons**

Priority: P1. Status: resolved. Evidence: unmeasured_risk.

Controlled runs now require full_public_records_v1: the complete unique public source union must fit the unchanged common 6,000-token selection allowance before detector construction, and runtime selection cannot omit records. All 2,268 current frozen cases pass; largest complete-union costs are 5,550/1,876/1,755/1,527/5,883 tokens for primary/uncertainty/mechanism/renderer/presentation. Since per-record costs are positive and position-independent, every deduplicated subset also fits in any order. Each request and repair records exact selected/omitted IDs, domain counts and source-record hashes. Captured records are checked against the validated frozen bundle; specialists retain their own complete source, synthesis retains the complete union, and selected peer facts must match frozen records. Silent drops, altered records and forged witnesses invalidate binary/operational-state/empty-graph correctness while preserving failures and output. Missing witnesses remain unverified. Thirty largest-source workflow fixtures cover all five components, both evidence orders, all three arms, near-allowance synthetic responses and one synthesis citation repair each; every recorded request matches frozen source facts, with zero omissions and a peak complete-request estimate of 15,838 against 16,000. Frozen studies bind and cross-check the actual access policy/source digest, and a modified rehashed policy is rejected before graph construction.

**Effect on conclusions:** Relevant records may be omitted or model contexts rejected disproportionately in the cyclic architecture as volume grows.

**Fix location:** Pipeline and postconstruction stress tests. Measure actual selected evidence and context size, deduplicate repeated content, and specify a common information policy.

**Verification before closure:** Counterbalanced order/length tests record every omitted ID and show that labels remain answerable from supplied evidence.

**Sources:** `tools/analysis_engine.py`, `tools/evidence.py`, `cyclic_threat_detector/agents/investigation.py`, `cyclic_threat_detector/router.py`, `tools/peer_context.py`, `tools/structured_llm.py`, `tools/prompts.py`, `tools/communication_protocol.py`, `tools/revision_control.py`, `tools/evaluation_suites.py`, `tests/test_context_capacity.py`, `tests/test_competition_dataset.py`, `reports/iteration_027_context_probe_before.json`, `reports/iteration_027_context_probe_after.json`, `reports/iteration_027_facts.json`, `data/architecture_v7/tasks.json`, `data/architecture_v7/links_v1.json`, `docs/semantic_checks/architecture_v7.json`, `tools/evidence_policy.py`, `tools/workflow.py`, `state/investigation.py`, `tools/benchmark.py`, `tools/decision_metrics.py`, `tools/evaluation.py`, `tools/study.py`, `tools/investigation_budget.py`, `tools/evaluation_plan.py`, `docs/EVALUATION_PLAN.json`, `docs/evaluation_plans/plan_2.21.0.json`, `docs/EVALUATION_PLAN.md`, `docs/EVIDENCE_ACCESS_POLICY.md`, `tests/test_evidence_policy.py`, `tests/test_evidence_access_runtime.py`, `tests/test_evidence_access_pipeline.py`, `tests/test_evidence_access_study.py`, `reports/iteration_036_source_selection_probe_001.json`, `reports/iteration_036_runtime_probe_002.json`, `reports/iteration_036_trace_redaction_check_001.json`, `reports/iteration_036_preflight_001.txt`, `reports/iteration_036_suite_inventory.json`.

**Dependencies:** D09, A02.

**Closure evidence:** {"iteration": 36, "verification_record": "docs/evaluation_audits/iteration_036_verification.json", "sources": ["tools/evidence_policy.py", "tools/evidence.py", "tools/analysis_engine.py", "tools/structured_llm.py", "tools/workflow.py", "cyclic_threat_detector/agents/investigation.py", "tools/revision_control.py", "state/investigation.py", "tools/benchmark.py", "tools/decision_metrics.py", "tools/evaluation.py", "tools/study.py", "tools/investigation_budget.py", "tools/evaluation_plan.py", "docs/EVALUATION_PLAN.json", "docs/evaluation_plans/plan_2.21.0.json", "docs/EVALUATION_PLAN.md", "docs/EVIDENCE_ACCESS_POLICY.md", "tests/test_evidence_policy.py", "tests/test_evidence_access_runtime.py", "tests/test_evidence_access_pipeline.py", "tests/test_evidence_access_study.py", "reports/iteration_036_source_selection_probe_001.json", "reports/iteration_036_runtime_probe_002.json", "reports/iteration_036_trace_redaction_check_001.json", "reports/iteration_036_preflight_001.txt", "reports/iteration_036_suite_inventory.json"], "scope": "Offline full-record access and representative context-capacity readiness for the current finite controlled corpus. The typed observable target/answerability state and raw source facts are unchanged. This does not make intrinsically unknown associations answerable, prove citation semantics, certify all possible model outputs/provider tokenizers or future source sizes, equalize computation, or infer empirical architecture accuracy. Complete-request estimates, local context rejections, failures and actual provider usage remain distinct."}.

**A04 Entity and relationship proposals have limited semantics**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Defined the unchanged lexical/time proposal scope and added private canonical-interaction diagnostics for every current case. Shared-entity IPv4/URL-host co-occurrences remain undirected one-hour heuristic leads, not identity/causal truth or a complete parser for bare names, users, IPv6, aliases or translations. Diagnostics distinguish permissive gold-log event candidate recall, task-relative candidate relevance, canonical-support-compatible pairs, email-to-log paths, known negatives and unanswerable graphs. All 2,268 cases are covered and the 648 unknown graphs are excluded from truth-based relevance denominators. Log-event recall is 100 percent in each component, but canonical path coverage is only 66.67 percent for mechanism exclusions. Every known-negative case has proposals; primary/presentation event-candidate relevance precision is only 4.17/3.70 percent. Grounded positives no longer require a heuristic proposal ID: the common validator/instructions use source-cited structured interactions, while supplied proposal IDs must still exist. The legacy case-level citation rule remains. A no-candidate fixture with older sender/binding timestamps and a separate receiver observation passes the grounded contract in all three workflows, while invented IDs and unsupported legacy positives fail. Frozen studies bind the proposal/validation policy and export static coverage separately from actual model results.

**Effect on conclusions:** Bare hostnames, users, aliases, IPv6 or long-range legitimate relations may not be proposed, and co-occurrence may be mistaken for linkage.

**Fix location:** Evidence handling and preconstruction. Define supported entity types and separate candidate proposal coverage from final relationship correctness.

**Verification before closure:** Measure proposal recall and false candidates against reviewed edge truth; no candidate is treated as ground truth.

**Sources:** `tools/analysis_engine.py`, `tools/evidence.py`, `cyclic_threat_detector/agents/investigation.py`, `cyclic_threat_detector/router.py`, `tools/proposal_metrics.py`, `tools/structured_llm.py`, `state/interactions.py`, `tools/benchmark.py`, `tools/study.py`, `tools/investigation_budget.py`, `tools/evaluation_plan.py`, `docs/EVALUATION_PLAN.json`, `docs/evaluation_plans/plan_2.22.0.json`, `docs/EVALUATION_PLAN.md`, `docs/RELATIONSHIP_PROPOSALS.md`, `tests/test_proposal_metrics.py`, `tests/test_grounded_proposals.py`, `tests/test_evidence_access_study.py`, `reports/iteration_037_proposal_coverage_001.json`, `reports/iteration_037_capacity_probe_002.json`, `reports/iteration_037_mechanism_preflight_001.txt`, `reports/iteration_037_suite_inventory.json`.

**Dependencies:** D10, L08.

**Closure evidence:** {"iteration": 37, "verification_record": "docs/evaluation_audits/iteration_037_verification.json", "sources": ["tools/proposal_metrics.py", "tools/structured_llm.py", "state/interactions.py", "tools/analysis_engine.py", "tools/benchmark.py", "tools/study.py", "tools/investigation_budget.py", "tools/evaluation_plan.py", "docs/EVALUATION_PLAN.json", "docs/evaluation_plans/plan_2.22.0.json", "docs/EVALUATION_PLAN.md", "docs/RELATIONSHIP_PROPOSALS.md", "tests/test_proposal_metrics.py", "tests/test_grounded_proposals.py", "tests/test_evidence_access_study.py", "reports/iteration_037_proposal_coverage_001.json", "reports/iteration_037_capacity_probe_002.json", "reports/iteration_037_mechanism_preflight_001.txt", "reports/iteration_037_suite_inventory.json"], "scope": "Offline finite synthetic-policy proposal diagnostics and removal of an inappropriate grounded-output prerequisite. The source-bound annotations have separate executable validation, not independent human review. Candidate-event recall is permissive; canonical-support path coverage can miss alternative valid proofs, and pairs outside it do not mean the underlying co-occurrences are false. No complete entity/causal model, semantic citation validation, universal coverage or empirical architecture accuracy is claimed. Static full-bundle coverage is separate from what a budget-truncated execution actually generated/used."}.

**A05 Peer errors and source-wide findings can propagate**

Priority: P1. Status: resolved. Evidence: unmeasured_risk.

Implemented opt-in advice_stress_v1 with an unchanged none default, a definite available email-verdict flip, and one source-backed false-negative peer reply per requesting source. Injection reads no labels/outcome scores and changes no original observations. Original primary findings, compact effective changes, evidence IDs/record hashes and peer mutation manifests are private and checkpointed before subsequent requests, preserving known delivery after failures. No profile/original-snapshot labels enter model contexts; only the intended altered verdict/reply does. Traces distinguish original/effective/reviewed source decisions, known source errors created or removed by injection, correction, retention, unanswered reviews, new errors and increased confidence on retained errors. Absent domain truth and unavailable/uncertain findings remain unscored; invalid frozen-source access cannot earn correction credit. Normal query-integrity checks continue to flag intentionally false replies rather than being forced to pass. Three-arm frozen pilots bind the selected profile and tag results as supporting stress, preserving source/review/call opportunity checks and source integrity. The read-only paired report requires matching cases/repetition/model/request/source/prompt settings, verifies private source labels, retains failures/interruptions and reports activity/association correctness transitions separately from fault-delivery/source traces. Forty-five source-largest component/profile/architecture workflows pass with near-allowance synthetic responses and a citation repair; deterministic fixtures demonstrate both correction and persistent/confidence-amplified/spread errors without asserting real model behavior.

**Effect on conclusions:** An incorrect initial finding may become more confident through communication without independent support.

**Fix location:** Preconstruction and trace scoring. Add controlled incorrect-alert/peer-conflict cases and quantify error correction versus amplification.

**Verification before closure:** Track first-pass and revised decisions and their supporting original evidence; repeated claims do not count as new observations.

**Sources:** `tools/analysis_engine.py`, `tools/evidence.py`, `cyclic_threat_detector/agents/investigation.py`, `cyclic_threat_detector/router.py`, `tools/advice_stress.py`, `tools/advice_comparison.py`, `report_advice_sensitivity.py`, `tools/workflow.py`, `state/investigation.py`, `tools/benchmark.py`, `tools/reporting.py`, `tools/study.py`, `freeze_study.py`, `tools/investigation_budget.py`, `tools/evaluation_plan.py`, `docs/EVALUATION_PLAN.json`, `docs/evaluation_plans/plan_2.23.0.json`, `docs/EVALUATION_PLAN.md`, `docs/ADVICE_STRESS_EVALUATION.md`, `tests/test_advice_stress.py`, `tests/test_advice_comparison.py`, `tests/test_advice_capacity.py`, `tests/test_advice_study.py`, `reports/iteration_038_capacity_probe_002.json`, `reports/iteration_038_report_cli_001.json`, `reports/iteration_038_stress_preflight_001.txt`, `reports/iteration_038_suite_inventory.json`.

**Closure evidence:** {"iteration": 38, "verification_record": "docs/evaluation_audits/iteration_038_verification.json", "sources": ["tools/advice_stress.py", "tools/advice_comparison.py", "report_advice_sensitivity.py", "cyclic_threat_detector/agents/investigation.py", "tools/workflow.py", "state/investigation.py", "tools/benchmark.py", "tools/reporting.py", "tools/study.py", "freeze_study.py", "tools/investigation_budget.py", "tools/evaluation_plan.py", "docs/EVALUATION_PLAN.json", "docs/evaluation_plans/plan_2.23.0.json", "docs/EVALUATION_PLAN.md", "docs/ADVICE_STRESS_EVALUATION.md", "tests/test_advice_stress.py", "tests/test_advice_comparison.py", "tests/test_advice_capacity.py", "tests/test_advice_study.py", "reports/iteration_038_capacity_probe_002.json", "reports/iteration_038_report_cli_001.json", "reports/iteration_038_stress_preflight_001.txt", "reports/iteration_038_suite_inventory.json"], "scope": "Offline advice-stress infrastructure/readiness, not empirical error correction or architecture resilience. The categorical flip deliberately conflicts with remaining assessment fields and can remove an existing error; peer flips preserve truthful contradictory evidence. These are selected controlled failure modes, not natural error frequencies, coherent adversarial deception, independent corroboration, calibrated probability or proof a model noticed a particular textual error. Source correctness uses only existing declared binary domain labels under the synthetic policy; no IP/source labels or human review are invented. All planned task outcomes and unknown states remain visible, with repeated-model/provider/order effects separately required."}.

**A06 Citation membership does not establish semantic support**

Priority: P1. Status: open. Evidence: confirmed_limit.

Validation ensures cited IDs exist and a positive correlation cites some relationship; it does not prove those records support the stated victim/path/causal conclusion.

**Effect on conclusions:** Accuracy and valid JSON can mask unsupported explanations or irrelevant citations.

**Fix location:** Output validation and evaluation. Separate syntactic validity from semantic grounding and score cited links against independently reviewed evidence.

**Verification before closure:** Adversarial outputs using real but irrelevant IDs fail grounding checks without forcing the model to copy a gold label.

**Sources:** `tools/analysis_engine.py`, `tools/evidence.py`, `cyclic_threat_detector/agents/investigation.py`, `cyclic_threat_detector/router.py`.

**Dependencies:** L08, J01.

### Execution and measurement

**E01 New benchmark has no saved empirical detector evaluation**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Prepared a concrete development-pilot protocol with offline freeze/check commands, the explicit user-launched paid run/resume command, complete development-family selection, known request bounds and an artifact-by-artifact feasibility review. The packet distinguishes source/fairness/format/completion/backend/resource/timing failures from task difficulty, retains all planned failures, excludes final-outcome tuning, and requires feasible fixed repetitions before final sealing. Existing frozen three-arm/mock-provider checks verify the execution infrastructure and persistence but supply no real detector outcomes. Iteration 53: Executed, saved and inspected the first actual frozen development pilot. This closes absence-of-empirical-pilot evidence, not successful feasibility: observed grounding failures are retained as new blocker E16.

**Effect on conclusions:** Neither difficulty for the chosen model nor an actual architecture effect has been established.

**Fix location:** Evaluation protocol. After label/control fixes, run a planned development pilot and inspect errors; keep final test performance out of tuning.

**Verification before closure:** Distinguish mock/integrity tests, diagnostic references and real model results; retain all planned pilot outcomes.

**Sources:** `tools/benchmark.py`, `tools/architecture_metrics.py`, `tools/structured_llm.py`, `tools/request_policy.py`, `llm_factory.py`, `docs/PILOT_PROTOCOL.md`, `docs/SEMESTER_PROJECT_READINESS.md`, `docs/STATISTICAL_DESIGN.md`, `freeze_study.py`, `tools/study.py`, `reports/iteration_046_redaction_study_probe_001.json`.

**Dependencies:** L05, R02.

**Closure evidence:** {"iteration": 53, "verification_record": "docs/evaluation_audits/iteration_053_verification.json", "sources": ["reports/plans/development_pilot_20261124_001.json", "reports/plans/development_pilot_20261124_001.provenance.json", "reports\\development_pilot_20261124_001\\attempts.json", "reports\\development_pilot_20261124_001\\analysis.json", "reports\\development_pilot_20261124_001\\analysis.md", "reports\\development_pilot_20261124_001\\pilot_diagnostics.json", "reports\\development_pilot_20261124_001\\pilot_review.md", "reports\\development_pilot_20261124_001\\repetition_001\\evaluation_identity.json", "reports/development_pilot_20261124_001_run.log", "reports/development_pilot_20261124_001_exit_code.txt", "reports/_record_progress.py", "AGENTS.md", "reports/development_pilot_20261124_001/repetition_001/baseline/0000.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0000.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0000.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0001.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0001.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0001.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0002.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0002.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0002.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0003.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0003.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0003.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0004.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0004.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0004.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0005.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0005.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0005.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0006.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0006.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0006.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0007.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0007.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0007.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0008.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0008.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0008.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0009.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0009.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0009.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0010.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0010.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0010.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0011.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0011.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0011.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0012.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0012.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0012.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0013.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0013.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0013.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0014.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0014.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0014.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0015.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0015.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0015.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0016.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0016.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0016.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0017.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0017.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0017.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0018.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0018.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0018.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0019.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0019.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0019.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0020.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0020.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0020.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0021.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0021.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0021.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0022.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0022.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0022.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0023.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0023.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0023.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0024.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0024.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0024.json", "reports/development_pilot_20261124_001/repetition_001/baseline_revise/0025.json", "reports/development_pilot_20261124_001/repetition_001/baseline/0025.json", "reports/development_pilot_20261124_001/repetition_001/cyclic/0025.json", "reports\\development_pilot_20261124_001\\confirmed_findings.md", "docs/SEMESTER_PROJECT_READINESS.md", "docs/EVALUATION_HANDOFF.md", "docs/PILOT_PROTOCOL.md", "docs/EVALUATION_REPAIR_ORDER.json", "docs/EVALUATION_REPAIR_ORDER.md"], "scope": "Executed, saved and inspected the first actual frozen development pilot. This closes absence-of-empirical-pilot evidence, not successful feasibility: observed grounding failures are retained as new blocker E16."}.

**E02 Repeated-run and model variability are not estimated**

Priority: P1. Status: open. Evidence: confirmed_limit.

Implemented read-only aggregation of every locked repetition and planned case/arm, restoring scoring truth only from frozen sources and rejecting altered identities, hashes, lineage or missing ledger units. Equal family/class/state/run weights preserve native, uncertainty and joint-presentation endpoints. Paired crossed family/run resampling, separate-factor intervals, leave-one-out effects, negative-control false links/correct rejection/unanswered and immutable JSON/text reports are now available. Ten offline tests verify factor pairing, interaction sensitivity, dependent variants, unsupported pilot intervals, interrupted/error denominators, tamper rejection and CLI exports. Explicit synthetic saved-output fixtures do not estimate actual model variability.

**Effect on conclusions:** A single difference may be sampling or service variability rather than a stable architecture effect.

**Fix location:** Pipeline and protocol. Predeclare repeated complete frozen runs or a crossed design, with a feasible budget and family/run-aware analysis.

**Verification before closure:** Report every repetition and uncertainty across both family and run; repeated variants do not inflate sample size.

**Sources:** `tools/benchmark.py`, `tools/architecture_metrics.py`, `tools/structured_llm.py`, `tools/request_policy.py`, `llm_factory.py`, `tools/repeated_analysis.py`, `tools/study_results.py`, `analyze_study.py`, `tools/study.py`, `tools/evaluation_plan.py`, `docs/REPEATED_STUDY_ANALYSIS.md`, `tests/test_repeated_analysis.py`, `tests/test_study_results.py`, `reports/iteration_048_study_reader_probe_001.json`.

**Dependencies:** R06, R08.

**E03 Allowed provider variants may differ between requests**

Priority: P1. Status: resolved. Evidence: unmeasured_risk.

Implemented backend_provenance_v1 from saved raw HTTP responses plus model metadata, preserving each wire retry and schema repair rather than substituting requested endpoint slugs. Per-case and per-arm artifacts report provider/model/fingerprint values, identity coverage, missing wire capture, request-policy mismatches, conflicting metadata and error-provider mentions. Successful serving identity is never inferred from an error provider. Matching provider names do not verify quantization/weights/hardware or determinism. A paired backend_comparison retains every planned case in same fully reported provider, mixed/different provider, or incomplete-identity cohorts with all-attempt association denominators; these are post-routing descriptive sensitivities, not a replacement primary endpoint or causal backend analysis. Frozen studies bind the provenance policy. Default model and common routing remain unchanged; a documented single-endpoint sensitivity uses an explicitly separate frozen configuration. Real SDK/HTTP-mock tests show raw provider identity survives client normalization. Frozen three-arm source-verified fixtures cover eight cases per arm with 32/56/56 requests and matching declared request policy; no paid calls occur.

**Effect on conclusions:** Provider conditions may covary with architecture or time and confound reproducibility.

**Fix location:** Execution configuration and reporting. Use a declared routing policy, record actual backend identity when available and run sensitivity checks; disclose unresolved identity.

**Verification before closure:** Same policy applies to all arms, actual route coverage is reported, and backend drift is not silently pooled.

**Sources:** `tools/benchmark.py`, `tools/architecture_metrics.py`, `tools/structured_llm.py`, `tools/request_policy.py`, `llm_factory.py`, `tools/backend_metrics.py`, `tools/study.py`, `tools/evaluation_plan.py`, `docs/EVALUATION_PLAN.json`, `docs/evaluation_plans/plan_2.26.0.json`, `docs/EVALUATION_PLAN.md`, `docs/BACKEND_PROVENANCE.md`, `tests/test_backend_metrics.py`, `tests/test_backend_study.py`, `reports/iteration_041_backend_study_probe_002.json`, `reports/iteration_041_suite_inventory.json`.

**Dependencies:** R08.

**Closure evidence:** {"iteration": 41, "verification_record": "docs/evaluation_audits/iteration_041_verification.json", "sources": ["tools/backend_metrics.py", "tools/benchmark.py", "tools/study.py", "tools/evaluation_plan.py", "docs/EVALUATION_PLAN.json", "docs/evaluation_plans/plan_2.26.0.json", "docs/EVALUATION_PLAN.md", "docs/BACKEND_PROVENANCE.md", "tests/test_backend_metrics.py", "tests/test_backend_study.py", "reports/iteration_041_backend_study_probe_002.json", "reports/iteration_041_suite_inventory.json"], "scope": "Offline routing/provenance and descriptive sensitivity infrastructure, not verified endpoint implementation or empirical provider stability. Same requested policy applies to all arms; actual unknown identities, backend mix and unresolved variants are disclosed. Route-conditioned results remain secondary with every planned failure retained in the full primary denominator. Actual serving distributions, routing sensitivity and repeated-model variability require user-run evaluations."}.

**E04 Repair and retry success is not a separate quality endpoint**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Implemented output_quality_v1 with private invocation IDs shared across schema attempts, distinct per-attempt/wire IDs and explicit primary/revision/synthesis phase metadata. Prompts, response limits, one schema repair and transport retry policy are unchanged. Fixed-profile traces enumerate every declared available-source primary/revision and synthesis slot, retaining missing/not-started work, interrupted calls, local rejections and unavailable-source skips. Schema validity, recovered validity, parse modes, first-pass versus post-schema correctness and observed wire retries/capture gaps are separate. Source correctness uses only existing binary domain truth; absent IP/source truth stays unscored. Synthesis follows observable endpoint states including insufficiency and excludes out-of-scope targets. Invalid frozen-source access prevents correctness credit. Duplicate/orphan chains cannot inflate planned accuracy; legacy dynamic histories are observed-only with unverified old grouping explicit. Paired synthesis quality tables preserve every planned case and do not replace the family-weighted final-workflow endpoint. A frozen three-arm eight-case fixture injects one malformed first synthesis per case, verifies 24 repaired invocations, 4/7 planned slots per case, 5/8 schema attempts, complete source access, no case errors, all-case summaries and common invocation IDs; no empirical detector accuracy is inferred.

**Effect on conclusions:** Final accuracy may hide first-pass unreliability, unequal repair exposure and extra costs.

**Fix location:** Scoring and execution reporting. Report first-pass validity/correctness, repaired correctness, repairs and wire retries independently.

**Verification before closure:** Paired summaries account for every planned case and every attempt under the same retry policy.

**Sources:** `tools/benchmark.py`, `tools/architecture_metrics.py`, `tools/structured_llm.py`, `tools/request_policy.py`, `llm_factory.py`, `tools/output_quality.py`, `tools/reporting.py`, `tools/study.py`, `tools/evaluation_plan.py`, `docs/EVALUATION_PLAN.json`, `docs/evaluation_plans/plan_2.27.0.json`, `docs/EVALUATION_PLAN.md`, `docs/OUTPUT_QUALITY.md`, `tests/test_output_quality.py`, `tests/test_output_quality_study.py`, `reports/iteration_042_output_study_probe_001.json`, `reports/iteration_042_suite_inventory.json`.

**Dependencies:** R02.

**Closure evidence:** {"iteration": 42, "verification_record": "docs/evaluation_audits/iteration_042_verification.json", "sources": ["tools/output_quality.py", "tools/structured_llm.py", "tools/reporting.py", "tools/benchmark.py", "tools/study.py", "tools/evaluation_plan.py", "docs/EVALUATION_PLAN.json", "docs/evaluation_plans/plan_2.27.0.json", "docs/EVALUATION_PLAN.md", "docs/OUTPUT_QUALITY.md", "tests/test_output_quality.py", "tests/test_output_quality_study.py", "reports/iteration_042_output_study_probe_001.json", "reports/iteration_042_suite_inventory.json"], "scope": "Offline stage-output reliability infrastructure under existing synthetic labels, not semantic/expert validation or the counterfactual end-to-end effect of disabling repair. Correct earlier stage output may remain a stage diagnostic after a later interruption, while primary interrupted-workflow accuracy still receives no credit. Formatting repair, semantic source review and transport retries remain separate; unknown wire usage/physical retries are not asserted absent."}.

**E05 Different failure and abstention policies coexist**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Agents, architecture endpoints and simple references now share one all-attempt binary scorer. Unknown ground truth, unanswered known truth, malformed/unavailable/interrupted output, explicit structured unknown, suspicious verdicts and partial completion have distinct recorded states. Missing answers never become negatives. Primary summary JSON and CSV expose complete denominators; legacy answered-only fields and common-success tables are labelled conditional. Ontology scoring distinguishes intentional unknown from execution failure. Judge ordinal means expose candidate/scored/unscored coverage without imputing failed ratings.

**Effect on conclusions:** Readers can confuse conditional accuracy, reliability and operational alert behavior or select favorable denominators.

**Fix location:** Label ontology and scoring. Declare each metric's target and failure/abstention policy; publish reasoning and execution reliability separately.

**Verification before closure:** Fixtures cover benign, suspicious, unknown, malformed, unavailable and failed outputs, with explicit counts and consistent paired denominators.

**Sources:** `tools/benchmark.py`, `tools/architecture_metrics.py`, `tools/structured_llm.py`, `tools/request_policy.py`, `llm_factory.py`, `tools/decision_metrics.py`, `tools/reference_baselines.py`, `tools/ontology_metrics.py`, `judge/runner.py`, `tests/test_decision_metrics.py`, `docs/FAILURE_AND_DENOMINATOR_POLICY.md`, `docs/EVALUATION_PLAN.json`.

**Dependencies:** L04.

**Closure evidence:** {"iteration": 18, "verification_record": "docs/evaluation_audits/iteration_018_verification.json", "sources": ["tools/decision_metrics.py", "tools/architecture_metrics.py", "tools/reference_baselines.py", "tools/ontology_metrics.py", "tools/benchmark.py", "judge/runner.py", "tests/test_decision_metrics.py", "docs/FAILURE_AND_DENOMINATOR_POLICY.md", "docs/EVALUATION_PLAN.json"], "scope": "Shared failure/denominator reporting for binary endpoints and transparent, separate ordinal judge coverage. Uncalibrated judge ratings remain exploratory."}.

**E06 Partial investigations are scored alongside complete ones**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Implemented completion_strata_v1 with separate scheduled-work, source-availability, budget-stop, scripted-query-coverage and validated incident dimensions, plus complete/partial/interrupted/invalid-source/unavailable-output/unverified disposition. Complete output text alone is not proof of completed work; missing telemetry remains unverified. Every dimension partitions every planned case and scores unchanged predictions with the existing all-attempt binary and observable-state rules. Source absence is not a negative label; valid partial insufficiency can be correct for the observable target, while missing outputs, interruptions and invalid source access receive no correctness credit. Per-case traces and summaries expose these cohorts; paired completion tables retain the same case IDs, both-arm scores and truth checks without replacing the primary family-weighted endpoint. Interrupted recovery refreshes private disposition without restoring answers or rerunning models. Frozen short-budget fixtures verify eight complete original-baseline cases and eight partial cases in each revision arm, complete frozen-source access, all 24 planned attempts, zero case errors and the expected paired cohorts. Unit tests verify unchanged partial-prediction scores, unknown source/label handling, intentional insufficiency, failure denominators and rejection of unpaired/changed-truth inputs.

**Effect on conclusions:** A correct answer from a partial investigation can be described as fully completed, or biased subsets compared.

**Fix location:** Scoring and reporting. Retain all-attempt results and add completion/partial/budget-limited strata, without dropping inconvenient cases.

**Verification before closure:** Score the same prediction under transparent completion labels and report coverage for both architectures.

**Sources:** `tools/benchmark.py`, `tools/architecture_metrics.py`, `tools/structured_llm.py`, `tools/request_policy.py`, `llm_factory.py`, `tools/completion_metrics.py`, `tools/study.py`, `tools/evaluation_plan.py`, `docs/EVALUATION_PLAN.json`, `docs/evaluation_plans/plan_2.30.0.json`, `docs/EVALUATION_PLAN.md`, `docs/COMPLETION_STRATA.md`, `tests/test_completion_metrics.py`, `tests/test_completion_study.py`, `reports/iteration_045_completion_study_probe_001.json`, `reports/iteration_045_suite_inventory.json`.

**Dependencies:** A02, E05.

**Closure evidence:** {"iteration": 45, "verification_record": "docs/evaluation_audits/iteration_045_verification.json", "sources": ["tools/completion_metrics.py", "tools/benchmark.py", "tools/study.py", "tools/evaluation_plan.py", "docs/EVALUATION_PLAN.json", "docs/evaluation_plans/plan_2.30.0.json", "docs/EVALUATION_PLAN.md", "docs/COMPLETION_STRATA.md", "tests/test_completion_metrics.py", "tests/test_completion_study.py", "reports/iteration_045_completion_study_probe_001.json", "reports/iteration_045_suite_inventory.json"], "scope": "Descriptive completion-conditioned diagnostics for the unchanged all-attempt study. Completion is a selected architecture outcome, not a randomized causal subgroup or permission to drop inconvenient cases. Observation availability, scheduled completion, query coverage, answerability and semantic correctness remain distinct. Actual completion rates and architecture performance require user-run evaluations; offline fixtures do not estimate them."}.

**E07 Negative-only controls have no paired effect or interval**

Priority: P1. Status: resolved. Evidence: reproduced_gap.

Negative controls now report paired cyclic-minus-comparator effects and whole-family 95% bootstrap intervals for correct rejection, false links and unanswered negatives. Positive/unknown truth is explicitly excluded; single-class balanced accuracy stays undefined. Empty/positive-only inputs and fewer than two families return explicit unavailable statistics. Tests cover all-negative, all-positive, mixed, missing, empty, single-family and invalid pairings, and integration into the architecture report.

**Effect on conclusions:** The study lacks a direct paired estimate of false-link behavior on its controls, although accuracy remains available.

**Fix location:** Scoring. Use a negative-class false-link rate or accuracy endpoint for controls, with family-aware paired uncertainty.

**Verification before closure:** All-negative, all-positive, mixed, empty and failed-prediction fixtures produce defined appropriate metrics and transparent denominators.

**Sources:** `tools/benchmark.py`, `tools/architecture_metrics.py`, `tools/structured_llm.py`, `tools/request_policy.py`, `llm_factory.py`, `tests/test_architecture_metrics.py`, `docs/FAILURE_AND_DENOMINATOR_POLICY.md`, `docs/EVALUATION_PLAN.json`.

**Closure evidence:** {"iteration": 19, "verification_record": "docs/evaluation_audits/iteration_019_verification.json", "sources": ["tools/architecture_metrics.py", "tests/test_architecture_metrics.py", "docs/FAILURE_AND_DENOMINATOR_POLICY.md", "docs/EVALUATION_PLAN.json"], "scope": "Paired single-run negative-control uncertainty for the synthetic family sample. Repeated-run and provider variation remain separate E02/E08 work."}.

**E08 Family bootstrap covers only one component of uncertainty**

Priority: P1. Status: open. Evidence: confirmed_limit.

Added prespecified primary-contrast interval simulation sensitivities at 1,000/4,000/16,000 draws and fixed alternative seeds, retaining the original primary count/seed and exposing endpoint spreads without selecting a favorable interval. Crossed, family-only/run-only, leave-one-family/run-out, per-unit and conservative bounded-run sensitivities remain explicit. The active design distinguishes fixed-panel composition sensitivity from independent empirical sampling, nominal ranges from achieved coverage and degenerate intervals from exact certainty. Sixteen final offline tests, including a real frozen workflow with a local provider fixture and resume, pass; all five current components pass source/semantic/preflight verification over 2,268 cases. These are software checks, not repeated model observations or interval coverage validation.

**Effect on conclusions:** The interval is conditional on the selected synthetic families and does not measure serving/model variability or establish population representativeness.

**Fix location:** Statistics and sampling. State resampling assumptions, add independent groups and repeated-run analysis, and evaluate interval stability.

**Verification before closure:** Report group counts and sensitivity; synthetic family intervals are not presented as production confidence intervals.

**Sources:** `tools/benchmark.py`, `tools/architecture_metrics.py`, `tools/structured_llm.py`, `tools/request_policy.py`, `llm_factory.py`, `tools/repeated_analysis.py`, `tools/study.py`, `tools/evaluation_plan.py`, `analyze_study.py`, `docs/REPEATED_STUDY_ANALYSIS.md`, `docs/EVALUATION_PLAN.md`, `tests/test_interval_stability.py`, `reports/iteration_050_final_study_probe_001.json`, `reports/iteration_051_offline_suite_check_001.json`.

**Dependencies:** D12, E02.

**E09 Source and setting provenance is incomplete**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Each study archives exact allowlisted source text with byte hashes, Python/platform/dependency versions, explicit model/routing/token/retry settings and every consumed source/prepared/annotation hash before model execution. Credential values, .env, unrestricted environment and report logs are excluded. Tests reconstruct every archived source hash and reject changed settings/source, and confirm secret exclusion.

**Effect on conclusions:** A recorded hash may not fully identify the implementation/configuration that produced the result, especially if files change during a long run.

**Fix location:** Pipeline. Capture an allowlisted, secret-free code/configuration/dependency manifest before execution and bind artifacts to it.

**Verification before closure:** Reproduce a run from the recorded snapshot; detect changed relevant files and settings without exposing credentials.

**Sources:** `tools/benchmark.py`, `tools/architecture_metrics.py`, `tools/structured_llm.py`, `tools/request_policy.py`, `llm_factory.py`, `tools/study.py`, `freeze_study.py`, `tools/evaluation_plan.py`, `tests/test_study.py`, `docs/STUDY_EXECUTION.md`, `docs/EVALUATION_PLAN.json`.

**Dependencies:** R08.

**Closure evidence:** {"iteration": 16, "verification_record": "docs/evaluation_audits/iteration_016_verification.json", "sources": ["tools/study.py", "freeze_study.py", "tools/benchmark.py", "tools/evaluation_plan.py", "tests/test_study.py", "docs/STUDY_EXECUTION.md", "docs/EVALUATION_PLAN.json"], "scope": "Local controlled-study code/configuration/dependency provenance. An external provider can change model implementation; backend identity coverage remains E03 and no remote model reproducibility is promised."}.

**E10 Reported token totals can omit unknown usage and monetary cost**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Fixed token normalization so omitted provider fields no longer become zeros, raw usage precedes SDK-filled counts, and total derivation requires known input/output with no contradictory reported total. Implemented resource_usage_v1 with per-field known/missing coverage for logical schema responses and wire requests, separate first/repair and physical retry partitions, active/interrupted/local-rejected/unmatched/duplicate events and reported-cost provenance. Captured usage.cost remains in OpenRouter credits or unverified provider units; no guessed prices, currency conversion, upstream-cost addition, response/wire double counting or extra metadata requests. Final-wire gaps may use logical cost metadata without hiding incomplete physical coverage. Complete paired total differences require complete coverage over the same unique planned cases; partial sums remain labelled and unlike units are not pooled. Main detector, IP-property and judge outputs carry completeness, with judge charges separate and legacy token sums explicitly known-only. Budget reports retain coverage when available. Tests cover invalid/partial/conflicting usage, explicit zero, unknown failure/interruption cost, retry/repair partitions, duplicated events, mixed units, metadata fallback and paired coverage gates. A frozen three-arm fixture with synthetic wire usage/charges verifies every eight-case arm, source integrity, repair charges even when SDK cost is absent, and expected complete reported totals; these are not measured provider bills.

**Effect on conclusions:** Total reported tokens must not be interpreted as exact billed cost or all consumed computation.

**Fix location:** Execution reporting. Report known usage, unknown-usage attempts, repair/retry costs and provider-reported monetary cost when available.

**Verification before closure:** Missing usage never becomes a claimed zero-cost call; per-arm totals carry completeness and cost provenance.

**Sources:** `tools/benchmark.py`, `tools/architecture_metrics.py`, `tools/structured_llm.py`, `tools/request_policy.py`, `llm_factory.py`, `tools/token_tracker.py`, `tools/resource_usage.py`, `tools/investigation_budget.py`, `tools/ip_property_evaluation.py`, `judge/runner.py`, `tools/study.py`, `tools/evaluation_plan.py`, `docs/EVALUATION_PLAN.json`, `docs/evaluation_plans/plan_2.28.0.json`, `docs/EVALUATION_PLAN.md`, `docs/RESOURCE_USAGE.md`, `tests/test_resource_usage.py`, `tests/test_resource_usage_study.py`, `reports/iteration_043_usage_study_probe_002.json`, `reports/iteration_043_suite_inventory.json`.

**Dependencies:** R02, E04.

**Closure evidence:** {"iteration": 43, "verification_record": "docs/evaluation_audits/iteration_043_verification.json", "sources": ["tools/token_tracker.py", "tools/resource_usage.py", "tools/benchmark.py", "tools/investigation_budget.py", "tools/ip_property_evaluation.py", "judge/runner.py", "tools/study.py", "tools/evaluation_plan.py", "docs/EVALUATION_PLAN.json", "docs/evaluation_plans/plan_2.28.0.json", "docs/EVALUATION_PLAN.md", "docs/RESOURCE_USAGE.md", "tests/test_resource_usage.py", "tests/test_resource_usage_study.py", "reports/iteration_043_usage_study_probe_002.json", "reports/iteration_043_suite_inventory.json"], "scope": "Known client-response usage and provider-reported charge accounting, not hardware compute measurement, a complete invoice, hidden backend-work accounting, currency estimates or empirical API pricing/results. Missing values are unknown and complete means coverage of captured client requests under the stated provenance, not verification of provider internals. Logical/wire scopes overlap; judge remains separate and uncalibrated. Offline synthetic costs/tokens verify arithmetic and persistence only."}.

**E11 Latency does not represent complete operational runtime**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Implemented runtime_timing_v1 with explicit evaluation-function/session, shared preparation/reference, per-arm setup/graph/diagnostic-export, client invocation, recorder callback and separate judge boundaries. Fresh collection/preparation versus cached lookup timing remains private and does not change source observations. Nested recorder/checkpoint/text work is counted once; transport logging overlap with client invocation is explicit, and a serial orchestration/validation residual is unavailable when call timing is missing or inconsistent. Per-attempt boundaries exclude their final timing checkpoint/ledger commit while session/loop timers include that overhead. Known failures remain in distributions; missing or interrupted completion times stay unknown, with saved progress labelled partial. Midpoint medians, nearest-rank tail summaries, coverage and complete/common-known paired timing differences are disclosed as descriptive serial measurements. Initialized session checkpoints survive setup abort, pre-judge checkpoints survive judge failure, and unique runtime sessions preserve resumes without turning reused trials into new fast model runs. Detector/property/judge and budget reports carry timing scopes. Known-delay/clock fixtures verify preparation/cache/failure timing, nested overlap, unknown-versus-zero handling and paired denominators. A frozen eight-case three-arm run verifies complete source access and consistent partitions; a second invocation reuses all 24 original attempts without model calls and preserves their exact saved bytes.

**Effect on conclusions:** The metric cannot establish end-to-end scan-to-report latency, tail latency or concurrent operational throughput.

**Fix location:** Measurement pipeline. Separate collection/preparation, model-call, orchestration, logging and judge time, with distributions and declared concurrency.

**Verification before closure:** Known-delay fixtures verify timer scope and tail summaries; compare the same service conditions and include failed attempts.

**Sources:** `tools/benchmark.py`, `tools/architecture_metrics.py`, `tools/structured_llm.py`, `tools/request_policy.py`, `llm_factory.py`, `tools/runtime_timing.py`, `tools/reporting.py`, `tools/ip_property_evaluation.py`, `judge/runner.py`, `tools/investigation_budget.py`, `tools/study.py`, `tools/evaluation_plan.py`, `docs/EVALUATION_PLAN.json`, `docs/evaluation_plans/plan_2.29.0.json`, `docs/EVALUATION_PLAN.md`, `docs/RUNTIME_TIMING.md`, `tests/test_runtime_timing.py`, `tests/test_runtime_timing_study.py`, `reports/iteration_044_timing_study_probe_002.json`, `reports/iteration_044_suite_inventory.json`.

**Closure evidence:** {"iteration": 44, "verification_record": "docs/evaluation_audits/iteration_044_verification.json", "sources": ["tools/runtime_timing.py", "tools/reporting.py", "tools/benchmark.py", "tools/ip_property_evaluation.py", "judge/runner.py", "tools/investigation_budget.py", "tools/study.py", "tools/evaluation_plan.py", "docs/EVALUATION_PLAN.json", "docs/evaluation_plans/plan_2.29.0.json", "docs/EVALUATION_PLAN.md", "docs/RUNTIME_TIMING.md", "tests/test_runtime_timing.py", "tests/test_runtime_timing_study.py", "reports/iteration_044_timing_study_probe_002.json", "reports/iteration_044_suite_inventory.json"], "scope": "Controlled serial client/evaluation-function timing under explicitly stated boundaries. It is not pure provider inference, hardware computation, interpreter/CLI startup timing, reconstructed historical acquisition, concurrent load testing or production scan-to-action latency. Nested timers overlap; only named disjoint phases may be summed. Unknown completion times are not zero; partial progress and common-known sensitivities cannot replace all planned cases. Actual model/operational timings remain user-run evidence."}.

**E12 Execution order can interact with provider load and time**

Priority: P1. Status: open. Evidence: unmeasured_risk.

Bound the existing seeded case shuffle and six-permutation schedule to an explicit frozen policy and checked bounded arm-position/permutation imbalance. All five final panels have exact aggregate position balance. Read-only aggregate reports now expose planned arm exposure; actual ledger UTC timestamp coverage/reversals; original runtime session IDs across resumes; and ancillary position/three-fixed-block correctness, case mixture, errors, latency and reported backend cells. All planned failures remain. Matched case-level position/block sensitivities are explicitly separate from family-balanced/joint-parent primary endpoints. Unit and frozen offline-provider run/resume checks verify persistence and missing-telemetry behavior, without measuring real service drift.

**Effect on conclusions:** Temporal drift or rate-limit behavior may not be balanced by a single alternating run.

**Fix location:** Experimental scheduling. Use predeclared randomized/blocked order across repetitions and record time and actual backend conditions.

**Verification before closure:** Verify equal planned exposure and analyze time/order effects without selecting favorable reruns.

**Sources:** `tools/benchmark.py`, `tools/architecture_metrics.py`, `tools/structured_llm.py`, `tools/request_policy.py`, `llm_factory.py`, `tools/order_metrics.py`, `tools/study.py`, `tools/study_results.py`, `tools/evaluation_plan.py`, `analyze_study.py`, `docs/EXECUTION_ORDER.md`, `tests/test_order_metrics.py`, `tests/test_order_study.py`, `reports/iteration_049_order_study_probe_001.json`.

**Dependencies:** E02, E03.

**E13 Interrupted runs lack a complete upfront planned-case ledger**

Priority: P1. Status: resolved. Evidence: reproduced_gap.

Strict final workflow diagnostics reproduced PermissionError WinError 5 during atomic checkpoint replacement from a transport audit callback. The storage exception aborted an otherwise local agent workflow, exposing a persistence-reliability gap beyond the original resolved upfront-ledger implementation. Shared scenario/text/redaction and study/ledger replacement now retry the same staged bytes at most eight times for Windows access/sharing/lock errors, with a 1.125-second total bounded backoff. Other errors or exhausted retries still raise; previous valid destination and staged bytes remain. No model call is repeated by file retries. Unit tests inject transient/permanent failures and check retained bytes; strict frozen local-provider workflows inject two checkpoint failures, retain zero case errors, verify all source access, require exact 4/7/7 logical calls and preserve saved rows on resume.

**Effect on conclusions:** Partial runs may be mistaken for full runs or discarded selectively, and resumed results can mix settings.

**Fix location:** Pipeline. Record all planned units before spending and define interruption, resume, duplicate and invalid-run policies.

**Verification before closure:** Interrupt at several stages, reconcile planned/attempted/completed units and reject mixed configurations or duplicate case/repetition IDs.

**Sources:** `tools/benchmark.py`, `tools/architecture_metrics.py`, `tools/structured_llm.py`, `tools/request_policy.py`, `llm_factory.py`, `tools/study.py`, `freeze_study.py`, `tools/evaluation_plan.py`, `tests/test_study.py`, `docs/STUDY_EXECUTION.md`, `docs/EVALUATION_PLAN.json`, `tools/file_io.py`, `tools/reporting.py`, `tests/test_file_io.py`, `tests/test_order_study.py`, `docs/CHECKPOINT_PERSISTENCE.md`, `docs/EVALUATION_PLAN.md`, `reports/iteration_051_frozen_trace_probe_003.json`, `reports/iteration_051_frozen_trace_probe_004.json`, `reports/iteration_051_frozen_trace_probe_005.json`.

**Dependencies:** E09.

**Closure evidence:** {"iteration": 51, "verification_record": "docs/evaluation_audits/iteration_051_verification.json", "sources": ["tools/file_io.py", "tools/reporting.py", "tools/study.py", "tools/evaluation_plan.py", "tests/test_file_io.py", "tests/test_order_study.py", "docs/CHECKPOINT_PERSISTENCE.md", "docs/EVALUATION_PLAN.md", "reports/iteration_051_frozen_trace_probe_003.json", "reports/iteration_051_frozen_trace_probe_004.json", "reports/iteration_051_frozen_trace_probe_005.json"], "scope": "E13 reopened and reclosed for the reproduced checkpoint-persistence reliability gap while retaining original iteration-17 ledger closure history. Bounded replacement retries do not guarantee permanent permissions, all filesystem operations, crash/disk durability, concurrent writers or empirical model/service stability."}.

**E14 Sanitization may alter source meaning used by the judge**

Priority: P1. Status: resolved. Evidence: unmeasured_risk.

Implemented artifact_redaction_v2 with explicit research versus transport/configuration/error channels. Research dictionaries retain authorization/password/secret/cookie fields and synthetic bearer examples; they are never classified as transport from lookalike event shape. Actual connection headers, credential URL fields, SDK response headers and transport diagnostics remain masked, while rate-limit token counters stay visible. Configured credential values are removed in all channels. Controlled public bundles containing such values fail before graph/model construction. Event manifests record safe paths/reasons and research JSON/text sidecars bind masking/history to exact saved UTF-8 bytes without original credentials. Judge candidate loading verifies sidecars, preserves originals, masks configured values and supplies blinded masking/legacy-fidelity notices without source paths, labels or trace details. Safe current-policy detector/file/judge facts match exactly; old missing facts are not reconstructed or certified. Full source-hashed inventory verifies all 2,268 bundles and corresponding judge payloads across five components with zero research substitutions. Real-SDK/mock-HTTP tests preserve safe bearer facts while protecting API headers. A frozen three-arm eight-case fixture binds the policy, verifies all source requests, keeps agent-output facts and confirms safe judge payload equivalence without extra notices.

**Effect on conclusions:** Saved evidence can differ semantically from the detector input, invalidating grounded post-hoc assessment on new formats.

**Fix location:** Audit serialization. Separate transport credential redaction from safe research evidence preservation, with explicit provenance for necessary redactions.

**Verification before closure:** Round-trip representative safe synthetic observations and compare detector/judge facts; protect actual credentials without silently deleting policy facts.

**Sources:** `tools/benchmark.py`, `tools/architecture_metrics.py`, `tools/structured_llm.py`, `tools/request_policy.py`, `llm_factory.py`, `tools/redaction.py`, `tools/audit.py`, `tools/reporting.py`, `tools/evidence_policy.py`, `tools/ip_property_evaluation.py`, `judge/runner.py`, `tools/study.py`, `tools/evaluation_plan.py`, `docs/EVALUATION_PLAN.json`, `docs/evaluation_plans/plan_2.31.0.json`, `docs/EVALUATION_PLAN.md`, `docs/ARTIFACT_REDACTION.md`, `tests/test_redaction.py`, `tests/test_redaction_study.py`, `reports/_redaction_roundtrip_probe.py`, `reports/iteration_046_full_suite_fidelity_001.json`, `reports/iteration_046_redaction_study_probe_001.json`, `reports/iteration_046_suite_inventory.json`.

**Dependencies:** E09.

**Closure evidence:** {"iteration": 46, "verification_record": "docs/evaluation_audits/iteration_046_verification.json", "sources": ["tools/redaction.py", "tools/audit.py", "tools/reporting.py", "tools/evidence_policy.py", "tools/benchmark.py", "tools/ip_property_evaluation.py", "judge/runner.py", "tools/study.py", "tools/evaluation_plan.py", "docs/EVALUATION_PLAN.json", "docs/evaluation_plans/plan_2.31.0.json", "docs/EVALUATION_PLAN.md", "docs/ARTIFACT_REDACTION.md", "tests/test_redaction.py", "tests/test_redaction_study.py", "reports/_redaction_roundtrip_probe.py", "reports/iteration_046_full_suite_fidelity_001.json", "reports/iteration_046_redaction_study_probe_001.json", "reports/iteration_046_suite_inventory.json"], "scope": "Research serialization fidelity and explicit credential-channel protection, not universal discovery of arbitrary secrets, recovery of old missing values, semantic/expert annotation validity or calibrated judge accuracy. Necessary masking/history is visible and masked literals remain unknown. Safe current data are unchanged. Controlled cases with configured credentials are rejected before paid work, rather than silently changing their source facts."}.

**E15 Audit prose can preserve obsolete findings after later repairs**

Priority: P1. Status: open. Evidence: reproduced_gap.

Iteration 4 replaces cached probe/control interpretations and unconditional measurement prose with current-field rendering. Mutation probes report passed, failed, not_run or unknown; unavailable probe fixtures are not reported as successes. A numeric control delta and interval, unknown fields and missing estimates render distinctly. Counterfactual collector/render checks and immutable-snapshot checks pass. No annotation rule, stored dataset or detector behavior was changed. Reopened audit 76: active semester readiness still calls plan 2.45 current, and older issue prose describes clean one-to-one mappings despite the current 36-cell grid; distinguish historical evidence from current coverage.

**Effect on conclusions:** Future iteration reports can contradict measured facts and conceal whether an issue actually closed, weakening the audit trail.

**Fix location:** Audit reporting and regression checks. Generate every factual statement and interpretation from the measured fields, with explicit passed, failed, not-run and unknown states; keep historical snapshots unchanged.

**Verification before closure:** Counterfactual reports with passing/failing/unsupported annotation checks and defined/undefined control metrics have matching prose and structured data. An actual future fix must change both facts and interpretation without rewriting past reports.

**Sources:** `tools/evaluation_audit.py`, `docs/evaluation_audits/iteration_001_verification.json`, `docs/SEMESTER_PROJECT_READINESS.md`, `docs/EVALUATION_ISSUES.json`.

**Closure evidence:** {"iteration": 4, "code": "tools/evaluation_audit.py", "tests": "tests/test_evaluation_audit.py", "verification_record": "docs/evaluation_audits/iteration_004_verification.json", "scope": "Closes obsolete audit measurement prose and cached interpretations for the registered annotation/control probes. A probe passing does not independently validate labels or automatically close another issue; full manual register review is still required."}.

**E16 Frequent final-output grounding failures limit architecture interpretation**

Priority: P0. Status: open. Evidence: confirmed_limit.

Iteration 75, F04-UTF8: Preserve literal Unicode prefixes when bounding rejected answers by omitting incomplete trailing codepoints; verify all accumulated interface repairs without altering source records or historical results.

**Effect on conclusions:** High invalid-final-output rates create floor effects and limit conclusions about correlation reasoning and communication benefit. All-attempt workflow scores remain reportable; valid-output subsets cannot replace them.

**Fix location:** Common model-facing task policy, grounding instructions and label-free repair feedback. Clarify attack detection versus supported association and the role of network-binding evidence; provide precise missing-domain/citation repair feedback using only public supplied records. Review truncation separately. Preserve labels, endpoint definitions, all attempts and shared rules across arms; use a new disclosed development lock and no automatic paid rerun.

**Verification before closure:** Record all-attempt final validity, citation failure types, first-pass/repair outcomes, source access, tokens, cost and completion in an explicitly authorized confirmation pilot. Interpret remaining floors; do not optimize a winner, fabricate citations or drop failures.

**Sources:** `reports\development_pilot_20261124_001\pilot_review.md`, `reports\development_pilot_20261124_001\pilot_diagnostics.json`, `reports\development_pilot_20261124_001\analysis.json`, `reports/plans/development_pilot_20261124_001.json`, `reports/plans/development_pilot_20261124_001.provenance.json`, `reports\development_pilot_20261124_001\attempts.json`, `reports\development_pilot_20261124_001\analysis.md`, `reports\development_pilot_20261124_001\repetition_001\evaluation_identity.json`, `reports/development_pilot_20261124_001_run.log`, `reports/development_pilot_20261124_001_exit_code.txt`, `reports/_record_progress.py`, `AGENTS.md`, `reports/development_pilot_20261124_001/repetition_001/baseline/0000.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0000.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0000.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0001.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0001.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0001.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0002.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0002.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0002.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0003.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0003.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0003.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0004.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0004.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0004.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0005.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0005.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0005.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0006.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0006.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0006.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0007.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0007.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0007.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0008.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0008.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0008.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0009.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0009.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0009.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0010.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0010.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0010.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0011.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0011.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0011.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0012.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0012.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0012.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0013.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0013.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0013.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0014.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0014.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0014.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0015.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0015.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0015.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0016.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0016.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0016.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0017.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0017.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0017.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0018.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0018.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0018.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0019.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0019.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0019.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0020.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0020.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0020.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0021.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0021.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0021.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0022.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0022.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0022.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0023.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0023.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0023.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0024.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0024.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0024.json`, `reports/development_pilot_20261124_001/repetition_001/baseline_revise/0025.json`, `reports/development_pilot_20261124_001/repetition_001/baseline/0025.json`, `reports/development_pilot_20261124_001/repetition_001/cyclic/0025.json`, `reports\development_pilot_20261124_001\confirmed_findings.md`, `docs/SEMESTER_PROJECT_READINESS.md`, `docs/EVALUATION_HANDOFF.md`, `docs/PILOT_PROTOCOL.md`, `docs/EVALUATION_REPAIR_ORDER.json`, `docs/EVALUATION_REPAIR_ORDER.md`, `tools/task_interface.py`, `tools/development_readiness.py`, `assess_pilot_readiness.py`, `tools/structured_llm.py`, `state/interactions.py`, `tools/benchmark.py`, `tools/study.py`, `tools/evaluation_plan.py`, `tests/test_task_interface.py`, `tests/test_development_readiness.py`, `tests/test_interface_integration.py`, `tests/test_diagnostics.py`, `tests/test_evaluation_plan.py`, `docs/EVALUATION_PLAN.json`, `docs/evaluation_plans/plan_2.37.0.json`, `docs/evaluation_plans/plan_2.36.0.json`, `docs/EVALUATION_PLAN.md`, `docs/INTERFACE_REPAIR_20261124.md`, `docs/DEVELOPMENT_READINESS_CRITERIA.md`, `docs/DATASET_CHANGES_REPORT.md`, `docs/dataset_reports/iteration_052_report.md`, `reports/iteration_054_development_case_review_001.json`, `reports/iteration_054_development_case_review_001.md`, `reports/iteration_054_grounding_replay_001.json`, `reports/iteration_054_frozen_interface_probe_001.json`, `reports/iteration_054_offline_suite_check_001.json`, `reports/iteration_054_coverage_001.json`, `reports/iteration_054_suite_inventory_001.json`, `reports/plans/development_confirmation_20261124_002.json`, `reports/plans/development_confirmation_20261124_002.provenance.json`, `reports/iteration_054_confirmation_freeze_001.txt`, `reports/iteration_054_confirmation_check_001.txt`, `reports/iteration_054_confirmation_freeze_002.txt`, `reports/iteration_054_confirmation_check_002.json`, `reports/plans/development_confirmation_20261124_001.json`, `reports/plans/development_confirmation_20261124_001.provenance.json`, `reports/_audit_development_cases_20261124.py`, `reports/_replay_grounding_054.py`, `reports/_record_iteration_054.py`, `reports/iteration_054_ds_controlled_semantics_001.json`, `reports/iteration_054_ds_uncertainty_semantics_001.json`, `reports/iteration_054_ds_mechanism_semantics_001.json`, `reports/iteration_054_ds_renderer_semantics_001.json`, `reports/iteration_054_ds_presentation_semantics_001.json`, `reports\development_confirmation_20261124_002\attempts.json`, `reports\development_confirmation_20261124_002\analysis.json`, `reports\development_confirmation_20261124_002\analysis.md`, `reports\development_confirmation_20261124_002\readiness.json`, `reports\development_confirmation_20261124_002\confirmation_diagnostics.json`, `reports\development_confirmation_20261124_002\confirmation_review.md`, `reports\development_confirmation_20261124_002\trace_review.json`, `reports\development_confirmation_20261124_002\confirmed_findings.json`, `reports\development_confirmation_20261124_002\confirmed_findings.md`, `reports\development_confirmation_20261124_002\repetition_001\evaluation_identity.json`, `reports\development_confirmation_20261124_002\repetition_001\runtime_timing.json`, `reports\development_confirmation_20261124_002\repetition_001\runtime_timing_comparison.json`, `reports\development_confirmation_20261124_002\repetition_001\resource_usage_comparison.json`, `reports\development_confirmation_20261124_002\repetition_001\output_quality_comparison.json`, `reports\development_confirmation_20261124_002\repetition_001\backend_comparison.json`, `reports\development_confirmation_20261124_002\repetition_001\completion_comparison.json`, `reports/development_confirmation_20261124_002_run.log`, `reports/development_confirmation_20261124_002_exit_code.txt`, `reports/development_confirmation_20261124_002_review_001.log`, `reports/development_confirmation_20261124_002_trace_review_001.log`, `reports/development_confirmation_20261124_002_findings_001.log`, `reports/_review_confirmation_20261124_002.py`, `reports/_inspect_confirmation_20261124_002.py`, `reports/_confirm_findings_20261124_002.py`, `reports/_record_confirmation_20261124_002.py`, `tools/evaluation.py`, `tools/decision_metrics.py`, `reports/iteration_054_seal_check_001.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0000.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0000.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0000.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0001.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0001.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0001.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0002.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0002.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0002.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0003.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0003.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0003.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0004.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0004.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0004.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0005.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0005.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0005.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0006.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0006.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0006.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0007.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0007.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0007.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0008.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0008.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0008.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0009.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0009.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0009.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0010.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0010.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0010.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0011.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0011.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0011.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0012.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0012.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0012.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0013.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0013.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0013.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0014.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0014.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0014.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0015.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0015.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0015.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0016.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0016.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0016.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0017.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0017.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0017.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0018.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0018.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0018.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0019.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0019.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0019.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0020.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0020.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0020.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0021.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0021.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0021.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0022.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0022.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0022.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0023.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0023.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0023.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0024.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0024.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0024.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline_revise/0025.json`, `reports/development_confirmation_20261124_002/repetition_001/baseline/0025.json`, `reports/development_confirmation_20261124_002/repetition_001/cyclic/0025.json`, `tools/evaluation_suites.py`, `tools/link_evaluation.py`, `tests/test_independent_association.py`, `tests/test_context_capacity.py`, `tests/test_evaluation_suites.py`, `tests/test_revision_control.py`, `docs/evaluation_plans/plan_2.38.0.json`, `docs/INDEPENDENT_ASSOCIATION_REPAIR_20261124.md`, `docs/EXACT_INTERACTION_EVALUATION.md`, `reports/iteration_056_offline_suite_check_001.json`, `reports/iteration_056_coverage_001.json`, `reports/iteration_056_suite_inventory_001.json`, `reports/iteration_056_historical_contract_replay_001.json`, `reports/iteration_056_confirmation_check_001.json`, `reports/iteration_056_confirmation_freeze_001.txt`, `reports/plans/development_contract_confirmation_20261124_001.json`, `reports/plans/development_contract_confirmation_20261124_001.provenance.json`, `reports/_replay_legacy_contracts_056.py`, `reports/_check_contract_study_056.py`, `reports/_record_iteration_056.py`, `reports/iteration_056_ds_controlled_semantics_001.json`, `reports/iteration_056_ds_uncertainty_semantics_001.json`, `reports/iteration_056_ds_mechanism_semantics_001.json`, `reports/iteration_056_ds_renderer_semantics_001.json`, `reports/iteration_056_ds_presentation_semantics_001.json`, `reports\development_contract_confirmation_20261124_001\attempts.json`, `reports\development_contract_confirmation_20261124_001\analysis.json`, `reports\development_contract_confirmation_20261124_001\analysis.md`, `reports\development_contract_confirmation_20261124_001\readiness.json`, `reports\development_contract_confirmation_20261124_001\confirmation_diagnostics.json`, `reports\development_contract_confirmation_20261124_001\confirmation_review.md`, `reports\development_contract_confirmation_20261124_001\trace_review.json`, `reports\development_contract_confirmation_20261124_001\confirmed_findings.json`, `reports\development_contract_confirmation_20261124_001\confirmed_findings.md`, `reports\development_contract_confirmation_20261124_001\repetition_001\evaluation_identity.json`, `reports\development_contract_confirmation_20261124_001\repetition_001\runtime_timing.json`, `reports\development_contract_confirmation_20261124_001\repetition_001\runtime_timing_comparison.json`, `reports\development_contract_confirmation_20261124_001\repetition_001\resource_usage_comparison.json`, `reports\development_contract_confirmation_20261124_001\repetition_001\output_quality_comparison.json`, `reports\development_contract_confirmation_20261124_001\repetition_001\backend_comparison.json`, `reports\development_contract_confirmation_20261124_001\repetition_001\completion_comparison.json`, `reports/development_contract_confirmation_20261124_001_run.log`, `reports/development_contract_confirmation_20261124_001_exit_code.txt`, `reports/development_contract_confirmation_20261124_001_review_001.log`, `reports/development_contract_confirmation_20261124_001_trace_review_001.log`, `reports/development_contract_confirmation_20261124_001_findings_001.log`, `reports/_review_contract_confirmation_20261124_001.py`, `reports/_inspect_contract_confirmation_20261124_001.py`, `reports/_findings_contract_confirmation_057.py`, `reports/_record_contract_confirmation_057.py`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0000.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0000.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0000.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0001.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0001.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0001.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0002.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0002.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0002.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0003.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0003.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0003.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0004.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0004.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0004.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0005.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0005.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0005.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0006.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0006.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0006.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0007.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0007.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0007.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0008.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0008.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0008.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0009.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0009.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0009.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0010.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0010.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0010.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0011.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0011.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0011.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0012.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0012.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0012.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0013.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0013.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0013.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0014.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0014.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0014.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0015.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0015.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0015.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0016.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0016.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0016.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0017.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0017.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0017.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0018.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0018.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0018.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0019.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0019.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0019.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0020.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0020.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0020.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0021.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0021.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0021.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0022.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0022.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0022.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0023.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0023.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0023.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0024.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0024.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0024.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline_revise/0025.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/baseline/0025.json`, `reports/development_contract_confirmation_20261124_001/repetition_001/cyclic/0025.json`, `docs/UNCERTAINTY_POLICY_REVIEW_20261124.md`, `docs/LABEL_ONTOLOGY.md`, `reports/iteration_058_policy_evidence_001.json`, `reports/iteration_058_uncertainty_reason_review_001.json`, `reports/iteration_058_policy_evidence_001.txt`, `reports/iteration_058_policy_evidence_002.txt`, `reports/iteration_058_reason_classification_001.txt`, `reports/_policy_evidence_review_058.py`, `reports/_classify_policy_reasons_058.py`, `reports/_record_policy_review_058.py`, `tools/raw_observation_dataset.py`, `tools/receipt_dataset.py`, `tools/uncertainty_dataset.py`, `tools/semantic_validation.py`, `reports/iteration_057_seal_check_001.json`, `tools/association_policy.py`, `tests/test_association_policy.py`, `docs/evaluation_plans/plan_2.39.0.json`, `docs/PUBLIC_ASSOCIATION_RULES_20261124.md`, `reports/iteration_059_public_rule_alignment_002.json`, `reports/iteration_059_historical_contract_replay_002.json`, `reports/iteration_059_compact_offline_suite_check_001.json`, `reports/iteration_059_compact_coverage_001.json`, `reports/iteration_059_compact_suite_inventory_001.json`, `reports/iteration_059_confirmation_check_001.json`, `reports/iteration_059_capacity_tests_001.txt`, `reports/iteration_059_capacity_probe_001.txt`, `reports/iteration_059_capacity_probe_002.txt`, `reports/iteration_059_confirmation_freeze_001.txt`, `reports/plans/development_policy_confirmation_20261124_001.json`, `reports/plans/development_policy_confirmation_20261124_001.provenance.json`, `reports/_verify_public_association_059.py`, `reports/_replay_historical_contracts_059.py`, `reports/_check_public_policy_study_059.py`, `reports/_record_public_rule_repair_059.py`, `reports/iteration_059_compact_ds_controlled_semantics_001.json`, `reports/iteration_059_compact_ds_uncertainty_semantics_001.json`, `reports/iteration_059_compact_ds_mechanism_semantics_001.json`, `reports/iteration_059_compact_ds_renderer_semantics_001.json`, `reports/iteration_059_compact_ds_presentation_semantics_001.json`, `reports\development_policy_confirmation_20261124_001\attempts.json`, `reports\development_policy_confirmation_20261124_001\analysis.json`, `reports\development_policy_confirmation_20261124_001\analysis.md`, `reports\development_policy_confirmation_20261124_001\readiness.json`, `reports\development_policy_confirmation_20261124_001\confirmation_diagnostics.json`, `reports\development_policy_confirmation_20261124_001\confirmation_review.md`, `reports\development_policy_confirmation_20261124_001\trace_review.json`, `reports\development_policy_confirmation_20261124_001\confirmed_findings.json`, `reports\development_policy_confirmation_20261124_001\confirmed_findings.md`, `reports\development_policy_confirmation_20261124_001\repetition_001\evaluation_identity.json`, `reports\development_policy_confirmation_20261124_001\repetition_001\runtime_timing.json`, `reports\development_policy_confirmation_20261124_001\repetition_001\runtime_timing_comparison.json`, `reports\development_policy_confirmation_20261124_001\repetition_001\resource_usage_comparison.json`, `reports\development_policy_confirmation_20261124_001\repetition_001\output_quality_comparison.json`, `reports\development_policy_confirmation_20261124_001\repetition_001\backend_comparison.json`, `reports\development_policy_confirmation_20261124_001\repetition_001\completion_comparison.json`, `reports/development_policy_confirmation_20261124_001_run.log`, `reports/development_policy_confirmation_20261124_001_exit_code.txt`, `reports/development_policy_confirmation_20261124_001_review_001.log`, `reports/development_policy_confirmation_20261124_001_trace_review_001.log`, `reports/development_policy_confirmation_20261124_001_findings_001.log`, `reports/_review_policy_confirmation_20261124_001.py`, `reports/_inspect_policy_confirmation_20261124_001.py`, `reports/_findings_policy_confirmation_060.py`, `reports/_record_policy_confirmation_060.py`, `reports/iteration_059_seal_check_001.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0000.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0000.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0000.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0001.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0001.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0001.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0002.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0002.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0002.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0003.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0003.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0003.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0004.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0004.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0004.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0005.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0005.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0005.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0006.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0006.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0006.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0007.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0007.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0007.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0008.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0008.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0008.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0009.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0009.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0009.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0010.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0010.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0010.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0011.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0011.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0011.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0012.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0012.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0012.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0013.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0013.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0013.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0014.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0014.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0014.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0015.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0015.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0015.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0016.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0016.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0016.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0017.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0017.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0017.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0018.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0018.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0018.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0019.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0019.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0019.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0020.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0020.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0020.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0021.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0021.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0021.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0022.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0022.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0022.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0023.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0023.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0023.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0024.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0024.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0024.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline_revise/0025.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/baseline/0025.json`, `reports/development_policy_confirmation_20261124_001/repetition_001/cyclic/0025.json`, `state/assessment.py`, `tools/analysis_engine.py`, `tests/test_assessment_contract.py`, `tests/test_budget_volume.py`, `tests/test_uncertainty.py`, `docs/evaluation_plans/plan_2.40.0.json`, `docs/SIMPLIFIED_SYNTHESIS_CONTRACT.md`, `reports/iteration_060_seal_check_001.json`, `reports/iteration_061_offline_suite_check_001.json`, `reports/iteration_061_coverage_001.json`, `reports/iteration_061_suite_inventory_001.json`, `reports/iteration_061_historical_contract_replay_001.json`, `reports/iteration_061_contract_tests_001.txt`, `reports/iteration_061_contract_tests_002.txt`, `reports/iteration_061_pipeline_tests_001.txt`, `reports/iteration_061_unavailable_peer_tests_002.txt`, `reports/_replay_historical_contracts_061.py`, `reports/_record_synthesis_repair_061.py`, `reports/iteration_061_ds_controlled_semantics_001.json`, `reports/iteration_061_ds_uncertainty_semantics_001.json`, `reports/iteration_061_ds_mechanism_semantics_001.json`, `reports/iteration_061_ds_renderer_semantics_001.json`, `reports/iteration_061_ds_presentation_semantics_001.json`, `state/investigation.py`, `tests/test_configuration_pipeline.py`, `docs/evaluation_plans/plan_2.45.0.json`, `docs/evaluation_plans/plan_2.44.0.json`, `docs/INITIAL_CONTROLLED_EVALUATION.md`, `docs/CONTROLLED_CONFIGURATION_BENCHMARK.md`, `docs/DATASET_EXPANSION_REPAIR.md`, `README.md`, `reports/iteration_063_seal_check_001.json`, `reports/iteration_064_pipeline_tests_001.txt`, `reports/iteration_064_pipeline_tests_002.txt`, `reports/iteration_064_pipeline_tests_003.txt`, `reports/iteration_064_mocked_pipeline_proof_001.json`, `reports/iteration_064_mocked_pipeline_proof_002.json`, `reports/iteration_064_rebuild_check_001.json`, `reports/iteration_064_prepared_studies_check_001.json`, `reports/iteration_064_prepared_studies_check_002.json`, `reports/_check_initial_pipeline_064.py`, `reports/_verify_configuration_rebuild_064.py`, `reports/_check_prepared_initial_studies_064.py`, `reports/_check_prepared_initial_studies_064_final.py`, `reports/_record_initial_pipeline_064.py`, `reports/plans/configuration_pilot_20261213_001.json`, `reports/plans/configuration_pilot_20261213_001.provenance.json`, `reports/plans/configuration_pilot_20261213_002.json`, `reports/plans/configuration_pilot_20261213_002.provenance.json`, `reports/plans/development_assessment_confirmation_20261213_002.json`, `reports/plans/development_assessment_confirmation_20261213_002.provenance.json`, `reports/plans/development_assessment_confirmation_20261213_003.json`, `reports/plans/development_assessment_confirmation_20261213_003.provenance.json`, `reports\configuration_pilot_20261213_002\attempts.json`, `reports\configuration_pilot_20261213_002\analysis.json`, `reports\configuration_pilot_20261213_002\analysis.md`, `reports\configuration_pilot_20261213_002\readiness.json`, `reports\configuration_pilot_20261213_002\diagnostics.json`, `reports\configuration_pilot_20261213_002\trace_review.json`, `reports\configuration_pilot_20261213_002\confirmed_findings.json`, `reports\configuration_pilot_20261213_002\confirmed_findings.md`, `reports\configuration_pilot_20261213_002\repetition_001\evaluation_identity.json`, `reports\configuration_pilot_20261213_002\repetition_001\runtime_timing.json`, `reports\configuration_pilot_20261213_002\repetition_001\runtime_timing_comparison.json`, `reports\configuration_pilot_20261213_002\repetition_001\resource_usage_comparison.json`, `reports\configuration_pilot_20261213_002\repetition_001\output_quality_comparison.json`, `reports\configuration_pilot_20261213_002\repetition_001\backend_comparison.json`, `reports\configuration_pilot_20261213_002\repetition_001\completion_comparison.json`, `reports/configuration_pilot_20261213_002_run.log`, `reports/configuration_pilot_20261213_002_exit_code.txt`, `reports/configuration_pilot_20261213_002_preflight_001.log`, `reports/configuration_pilot_20261213_002_review_001.log`, `reports/configuration_pilot_20261213_002_findings_001.log`, `reports/_analyze_configuration_pilot_065.py`, `reports/_findings_configuration_pilot_065.py`, `reports/_record_configuration_pilot_065.py`, `tools/generalization_dataset.py`, `reports/iteration_064_seal_check_001.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline_revise/0000.json`, `reports/configuration_pilot_20261213_002/repetition_001/cyclic/0000.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline/0000.json`, `reports/configuration_pilot_20261213_002/repetition_001/cyclic/0001.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline/0001.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline_revise/0001.json`, `reports/configuration_pilot_20261213_002/repetition_001/cyclic/0002.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline_revise/0002.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline/0002.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline/0003.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline_revise/0003.json`, `reports/configuration_pilot_20261213_002/repetition_001/cyclic/0003.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline/0004.json`, `reports/configuration_pilot_20261213_002/repetition_001/cyclic/0004.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline_revise/0004.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline_revise/0005.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline/0005.json`, `reports/configuration_pilot_20261213_002/repetition_001/cyclic/0005.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline_revise/0006.json`, `reports/configuration_pilot_20261213_002/repetition_001/cyclic/0006.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline/0006.json`, `reports/configuration_pilot_20261213_002/repetition_001/cyclic/0007.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline/0007.json`, `reports/configuration_pilot_20261213_002/repetition_001/baseline_revise/0007.json`, `reports\architecture_interface_audit_066\budget_omissions.json`, `reports\architecture_interface_audit_066\probes.json`, `reports\architecture_interface_audit_066\register_review.json`, `reports\architecture_interface_audit_066\repair_conversation.json`, `reports\architecture_interface_audit_066\report.md`, `reports\architecture_interface_audit_066\saved_network_findings.json`, `reports/_architecture_interface_audit_066.py`, `reports/_architecture_interface_audit_066_attempt_001.py`, `reports/_architecture_repair_probe_066.py`, `reports/_architecture_audit_supplement_066.py`, `reports/_record_architecture_audit_066.py`, `reports/architecture_interface_audit_066_probe_001.log`, `reports/architecture_interface_audit_066_probe_002.log`, `reports/architecture_interface_audit_066_tests_001.log`, `reports/architecture_interface_audit_066_tests_002.log`, `reports/architecture_interface_audit_066_repair_probe_001.log`, `reports/architecture_interface_audit_066_supplement_001.log`, `reports/configuration_pilot_20261213_002/confirmed_findings.json`, `reports/configuration_pilot_20261213_002/confirmed_findings.md`, `reports/iteration_065_seal_check_001.json`, `docs/EVALUATION_CHECKPOINT.md`, `docs/PAPER_ALIGNMENT.md`, `docs/BOUNDED_COMMUNICATION_PROTOCOL.md`, `docs/RELATIONSHIP_PROPOSALS.md`, `main.py`, `cyclic_threat_detector/main.py`, `cyclic_threat_detector/agents/investigation.py`, `tools/workflow.py`, `tools/communication_protocol.py`, `tools/revision_control.py`, `tools/evidence.py`, `tools/evidence_policy.py`, `tools/peer_context.py`, `tools/prompts.py`, `tools/investigation_budget.py`, `tools/proposal_metrics.py`, `tools/request_policy.py`, `tools/native_interactions.py`, `tools/native_identity.py`, `state/findings.py`, `tools\advice_comparison.py`, `tools\advice_stress.py`, `tools\analysis_engine.py`, `tools\annotation_review.py`, `tools\architecture_dataset.py`, `tools\architecture_metrics.py`, `tools\association_policy.py`, `tools\audit.py`, `tools\backend_metrics.py`, `tools\benchmark.py`, `tools\communication_protocol.py`, `tools\competition_dataset.py`, `tools\completion_metrics.py`, `tools\configuration_dataset.py`, `tools\controlled_dataset.py`, `tools\corpus_validation.py`, `tools\coverage_inventory.py`, `tools\dataset_conversion.py`, `tools\dataset_validation.py`, `tools\decision_metrics.py`, `tools\development_readiness.py`, `tools\email_parsers.py`, `tools\evaluation.py`, `tools\evaluation_audit.py`, `tools\evaluation_plan.py`, `tools\evaluation_suites.py`, `tools\evidence.py`, `tools\evidence_policy.py`, `tools\file_io.py`, `tools\fixtures.py`, `tools\generalization.py`, `tools\generalization_dataset.py`, `tools\generalization_metrics.py`, `tools\generalization_semantics.py`, `tools\integrated_evaluation.py`, `tools\investigation_budget.py`, `tools\ip_library.py`, `tools\ip_property_dataset.py`, `tools\ip_property_evaluation.py`, `tools\ip_property_reference.py`, `tools\json_output.py`, `tools\link_evaluation.py`, `tools\log_processors.py`, `tools\log_sources.py`, `tools\native_identity.py`, `tools\native_interactions.py`, `tools\nmap_scanner.py`, `tools\observation_origin.py`, `tools\ontology_metrics.py`, `tools\order_metrics.py`, `tools\output_quality.py`, `tools\peer_context.py`, `tools\presentation_dataset.py`, `tools\presentation_metrics.py`, `tools\presentation_semantics.py`, `tools\prompts.py`, `tools\proposal_metrics.py`, `tools\raw_observation_dataset.py`, `tools\receipt_dataset.py`, `tools\redaction.py`, `tools\reference_baselines.py`, `tools\repeated_analysis.py`, `tools\reporting.py`, `tools\request_policy.py`, `tools\resource_usage.py`, `tools\revision_control.py`, `tools\runtime_timing.py`, `tools\semantic_validation.py`, `tools\shortcut_baselines.py`, `tools\source_intake.py`, `tools\statistical_design.py`, `tools\structured_llm.py`, `tools\study.py`, `tools\study_results.py`, `tools\suite_inventory.py`, `tools\task_interface.py`, `tools\temporal_dataset.py`, `tools\token_tracker.py`, `tools\uncertainty_dataset.py`, `tools\uncertainty_metrics.py`, `tools\wording_dataset.py`, `tools\workflow.py`, `tools\__init__.py`, `state\assessment.py`, `state\findings.py`, `state\interactions.py`, `state\investigation.py`, `state\ip_properties.py`, `state\label_ontology.py`, `state\schema.py`, `state\security_outcomes.py`, `state\__init__.py`, `cyclic_threat_detector\evaluate_cyclic_pipeline.py`, `cyclic_threat_detector\main.py`, `cyclic_threat_detector\router.py`, `cyclic_threat_detector\schema.py`, `cyclic_threat_detector\__init__.py`, `cyclic_threat_detector\agents\email_node.py`, `cyclic_threat_detector\agents\investigation.py`, `cyclic_threat_detector\agents\ip_node.py`, `cyclic_threat_detector\agents\log_node.py`, `cyclic_threat_detector\agents\synthesis_node.py`, `cyclic_threat_detector\agents\__init__.py`, `reports/_record_interface_repair.py`, `reports\iteration_067_interface_repair.json`, `reports/iteration_067_tests_001.log`, `tests/test_interface_repairs.py`, `docs\evaluation_plans\plan_2.46.0.json`, `tools\witness_diagnostics.py`, `reports\iteration_068_interface_repair.json`, `reports/iteration_068_tests_004.log`, `docs\evaluation_plans\plan_2.47.0.json`, `reports\iteration_069_interface_repair.json`, `reports/iteration_069_tests_001.log`, `docs\evaluation_plans\plan_2.48.0.json`, `tools\repair_context.py`, `reports\iteration_070_interface_repair.json`, `reports/iteration_070_tests_002.log`, `docs\evaluation_plans\plan_2.49.0.json`, `reports\iteration_071_interface_repair.json`, `reports/iteration_071_tests_001.log`, `docs\evaluation_plans\plan_2.50.0.json`, `reports\iteration_072_interface_repair.json`, `reports/iteration_072_tests_001.log`, `docs\evaluation_plans\plan_2.51.0.json`, `tests\test_development_readiness.py`, `reports\iteration_073_interface_repair.json`, `reports/iteration_073_tests_001.log`, `docs\evaluation_plans\plan_2.52.0.json`, `reports\iteration_074_interface_repair.json`, `reports/iteration_074_tests_001.log`, `docs\evaluation_plans\plan_2.53.0.json`, `analyze_study.py`, `audit_evaluation.py`, `audit_generalization.py`, `build_architecture_tasks.py`, `build_competition_tasks.py`, `build_configuration_tasks.py`, `build_evaluation_tasks.py`, `build_faiss_index.py`, `build_generalization_tasks.py`, `build_integrated_tasks.py`, `build_ip_property_tasks.py`, `build_link_truth.py`, `build_presentation_tasks.py`, `build_raw_observation_tasks.py`, `build_receiver_timed_tasks.py`, `build_repaired_tasks.py`, `build_temporal_tasks.py`, `build_uncertainty_tasks.py`, `build_wording_tasks.py`, `capture_ip_observation.py`, `check_models.py`, `convert_ceas.py`, `convert_enron.py`, `convert_nazario.py`, `evaluate_baselines.py`, `evaluate_comparison.py`, `evaluate_cyclic_pipeline.py`, `evaluate_ip_properties.py`, `evaluate_pipeline.py`, `export_agent_outputs.py`, `freeze_study.py`, `generate_synthetic_emails.py`, `inspect_source_extension.py`, `judge_reports.py`, `llm_factory.py`, `metrics_tracker.py`, `parse_cic_ids.py`, `plan_evaluation_precision.py`, `prepare_annotation_review.py`, `report_advice_sensitivity.py`, `report_budget_sensitivity.py`, `report_dataset_coverage.py`, `report_suite.py`, `validate_policy_semantics.py`, `docs/ARCHITECTURE_INTERFACE_REPAIRS.md`, `reports/_finalize_interface_docs_075.py`, `reports/_verify_interface_repairs_075.py`, `reports/_verify_interface_repairs_075_attempt_001.py`, `reports/_prepare_interface_confirmations_075.py`, `reports/_run_interface_tests.py`, `reports/interface_repairs_completion_075.json`, `reports/interface_repairs_validation_075_002/validation.json`, `reports/interface_repairs_validation_075_002/progress.log`, `reports/interface_repairs_validation_075/progress.log`, `reports/iteration_075_unicode_probe.json`, `reports/iteration_075_checkpoint_prior.md`, `reports/interface_confirmation_preparation_075.json`, `reports/interface_confirmation_preparation_075.log`, `reports/plans/configuration_interface_confirmation_20261213_001.json`, `reports/plans/configuration_interface_confirmation_20261213_001.provenance.json`, `reports/plans/development_interface_confirmation_20261213_001.json`, `reports/plans/development_interface_confirmation_20261213_001.provenance.json`, `reports/iteration_068_tests_001.log`, `reports/iteration_068_tests_002.log`, `reports/iteration_068_tests_003.log`, `reports/iteration_075_positive_tests_001.log`, `reports\iteration_075_interface_repair.json`, `reports/iteration_075_tests_001.log`, `docs\evaluation_plans\plan_2.54.0.json`.

**Dependencies:** E01, E04.

### Judge validity

**J01 No independent calibration of the LLM judge**

Priority: P1. Status: open. Evidence: confirmed_limit.

The judge uses the same model family by configuration and has no reviewed agreement/error calibration set.

**Effect on conclusions:** Judge scores cannot establish expert-level explanation quality or independent correctness.

**Fix location:** Annotation and judge evaluation. Calibrate against independent reviewed reports spanning correct, incorrect, ambiguous and stylistically varied outputs; consider an independent evaluator as a sensitivity check.

**Verification before closure:** Publish agreement, disagreement categories, systematic biases and coverage, while retaining deterministic ground-truth endpoints.

**Sources:** `judge/runner.py`, `judge/rubric.py`, `judge/schema.py`, `judge/config.py`.

**Dependencies:** L05.

**J02 Claim extraction may omit material errors**

Priority: P1. Status: open. Evidence: unmeasured_risk.

The judge selects claims, and an empty claims list is schema-valid; the code cannot establish that all material assertions were reviewed.

**Effect on conclusions:** A high supported fraction can reflect selective extraction rather than comprehensive factual correctness.

**Fix location:** Judge schema and evaluation. Add reviewed claim inventories or targeted material-claim checks and measure extraction recall.

**Verification before closure:** Seeded omissions and unsupported claims are detected; fractions always disclose the reviewed-claim denominator and extraction coverage.

**Sources:** `judge/runner.py`, `judge/rubric.py`, `judge/schema.py`, `judge/config.py`.

**Dependencies:** J01, L08.

**J03 Stylistic cues can reveal architecture despite wrapper blinding**

Priority: P1. Status: open. Evidence: unmeasured_risk.

Outer architecture IDs remain masked. Controlled synthesis excludes peer transcripts, but specialist/final report language and investigation limits can still reveal peer use; architecture-guessing and style-bias sensitivity remain unmeasured.

**Effect on conclusions:** The judge could infer architecture or favor verbosity/confidence rather than evidence quality.

**Fix location:** Judge inputs and calibration. Test architecture guessing and semantics-preserving style swaps; keep scoring focused on evidence.

**Verification before closure:** Measure style/position sensitivity and report residual blinding limitations; do not assume random candidate IDs guarantee blinding.

**Sources:** `judge/runner.py`, `judge/rubric.py`, `judge/schema.py`, `judge/config.py`.

**Dependencies:** J01.

**J04 Judge means and paired subsets omit failed or null criteria**

Priority: P1. Status: open. Evidence: confirmed_limit.

Judge reporting now includes all three controlled arms and distinct original/control pairings. Means and paired criteria still condition on successful eligible assessments, without family-aware paired uncertainty or a missingness sensitivity analysis.

**Effect on conclusions:** Selective judge success can bias report-quality comparisons and ordinal means lack a complete uncertainty interpretation.

**Fix location:** Judge scoring. Report criterion-specific coverage, score distributions, paired family-aware effects and failure sensitivity.

**Verification before closure:** Injected asymmetric failures/nulls remain visible; no successful-subset score is labeled accuracy or assumed missing at random.

**Sources:** `judge/runner.py`, `judge/rubric.py`, `judge/schema.py`, `judge/config.py`.

**Dependencies:** E05, J01.

**J05 Prompt-injection and evidence reliability handling are not broadly stress-tested**

Priority: P1. Status: open. Evidence: unmeasured_risk.

Prompts treat artifacts as untrusted, but the new benchmark has no systematic injected instructions or false-sensor reliability strata.

**Effect on conclusions:** Instruction resistance and report grounding under adversarial or mistaken source content are unmeasured.

**Fix location:** Preconstruction and judge robustness. Add safe instruction-injection and source-reliability contrasts with independent expectations for detector and judge.

**Verification before closure:** Neither component follows artifact instructions; reliability judgments distinguish source facts, upstream conclusions and unsupported claims.

**Sources:** `judge/runner.py`, `judge/rubric.py`, `judge/schema.py`, `judge/config.py`.

**Dependencies:** D04, D08.

**J06 Report ratings do not measure analyst outcomes**

Priority: P2. Status: open. Evidence: confirmed_limit.

The rubric rates clarity/actionability but there is no human task-completion, triage-time or decision-quality study.

**Effect on conclusions:** LLM ratings cannot establish analyst confidence, operational time saved or equivalence to the paper's expert evaluation.

**Fix location:** Claim restriction or user study. Restrict reporting to LLM rubric ratings unless a separately designed analyst study is performed.

**Verification before closure:** Any analyst-benefit claim has independent participants, a defined baseline/task, measured outcomes and its own uncertainty.

**Sources:** `judge/runner.py`, `judge/rubric.py`, `judge/schema.py`, `judge/config.py`.

**Dependencies:** R01, J01.

### Suite integration

**X01 Legacy data retains its previous limitations**

Priority: P1. Status: resolved. Evidence: confirmed_limit.

Every retained dataset has an explicit research, regression, integration or scoped-property role. A validated immutable suite inventory now exports each component protocol/hash, provenance, split/group counts, known/unknown truth coverage and label policy separately. Measured property cases distinguish recorded captures from derived interventions and never receive whole-host threat labels. Planned external components remain unavailable. There is no pooled suite score.

**Effect on conclusions:** Pooling legacy and new results can conceal different label meanings, coverage and independence assumptions.

**Fix location:** Suite organization. Assign each retained dataset a declared regression/capability/property role and score it separately.

**Verification before closure:** Suite reports disclose protocol, provenance, denominator, truth coverage and claim scope for every component.

**Sources:** `tools/integrated_evaluation.py`, `tools/corpus_validation.py`, `tools/dataset_conversion.py`, `docs/DATASET_REPAIR.md`, `tools/suite_inventory.py`, `report_suite.py`, `tests/test_suite_inventory.py`, `docs/suite_inventories/iteration_021.json`, `docs/EVALUATION_PLAN.json`, `tools/evaluation_suites.py`.

**Dependencies:** R07, R08.

**Closure evidence:** {"iteration": 21, "verification_record": "docs/evaluation_audits/iteration_021_verification.json", "sources": ["tools/suite_inventory.py", "report_suite.py", "tests/test_suite_inventory.py", "docs/suite_inventories/iteration_021.json", "docs/EVALUATION_PLAN.json", "tools/evaluation_suites.py"], "scope": "Component role/separate-denominator organization. Legacy annotation limitations and unrelated IP property bindings are retained as regression constraints, not promoted to architecture evidence."}.

**X02 External source labels may not match project endpoints**

Priority: P1. Status: open. Evidence: future_integration_risk.

Spam/ham labels, network-flow attack labels and scoped FTP-property labels describe different units and do not automatically provide phishing/incident/host-risk labels.

**Effect on conclusions:** Importing them as one binary threat target can create invalid ground truth even if source records are authentic.

**Fix location:** Import and annotation. Define source-specific label mappings and review endpoint compatibility before importing external strata.

**Verification before closure:** Document source version and label semantics; preserve unreviewed/unknown records and independent target annotation where needed.

**Sources:** `tools/integrated_evaluation.py`, `tools/corpus_validation.py`, `tools/dataset_conversion.py`, `docs/DATASET_REPAIR.md`.

**Dependencies:** L04, L07.

**X03 Hybrid transformations can manufacture unsupported evidence**

Priority: P1. Status: open. Evidence: future_integration_risk.

Connecting unrelated corpora by changing addresses/times or inventing application events creates constructed links, not observed incidents.

**Effect on conclusions:** An empirical-source claim can become misleading, and original source labels may no longer hold after transformation.

**Fix location:** Preconstruction and postprocessing. Preserve originals, immutable transformation manifests and distinct source-observation versus constructed-link truth.

**Verification before closure:** Every altered field and added fact is traceable and reviewed; source labels are revalidated where content/meaning changed.

**Sources:** `tools/integrated_evaluation.py`, `tools/corpus_validation.py`, `tools/dataset_conversion.py`, `docs/DATASET_REPAIR.md`.

**Dependencies:** D01, L05, L08.

**X04 Source leakage and historical enrichment can invalidate external tests**

Priority: P1. Status: open. Evidence: future_integration_risk.

Current frozen retrieval is empty, but future external email evaluation may overlap the index or derivatives across splits; live DNS/reputation can differ from capture time.

**Effect on conclusions:** Results can benefit from label-bearing retrieval, duplicate campaigns or present-day information unavailable during the original event.

**Fix location:** Import, splitting and tool preparation. Use source/campaign/session lineage holdouts, historical or explicitly time-scoped enrichment, and separate raw/annotated retrieval corpora.

**Verification before closure:** Audit exact and near-duplicate lineage across splits and retrieval; keep unavailable historical facts unknown instead of substituting current observations.

**Sources:** `tools/integrated_evaluation.py`, `tools/corpus_validation.py`, `tools/dataset_conversion.py`, `docs/DATASET_REPAIR.md`.

**Dependencies:** D02, R08, X02.

### Evaluation/scoring

**E17 Endpoint scorers disagree on invalid execution and canonical prediction authority**

Priority: P0. Status: resolved. Evidence: reproduced_gap.

Extend shared scoring eligibility to explicitly planned/running attempts with residual valid outputs, matching frozen readback and preserving all-attempt failures; retain the prior scoped closure and counterexample.

**Effect on conclusions:** Can produce incompatible correctness denominators or incorrect accuracy from inconsistent saved rows.

**Fix location:** Before next paid development confirmation. Share execution/source eligibility and derive scored endpoint decisions from canonical contracts; explicitly reject contradictory caches without altering saved outputs.

**Verification before closure:** Interrupted, invalid-source, malformed, unknown and contradictory rows receive consistent all-attempt treatment; valid wrong links remain wrong scored answers, not oracle repairs.

**Sources:** `reports/audit_076_boundary_counterexamples.json`, `reports/deep_audit_076/source_semantics.json`, `tools\advice_comparison.py`, `tools\advice_stress.py`, `tools\analysis_engine.py`, `tools\annotation_review.py`, `tools\architecture_dataset.py`, `tools\architecture_metrics.py`, `tools\association_policy.py`, `tools\audit.py`, `tools\backend_metrics.py`, `tools\benchmark.py`, `tools\communication_protocol.py`, `tools\competition_dataset.py`, `tools\completion_metrics.py`, `tools\configuration_dataset.py`, `tools\controlled_dataset.py`, `tools\corpus_validation.py`, `tools\coverage_inventory.py`, `tools\dataset_conversion.py`, `tools\dataset_validation.py`, `tools\decision_metrics.py`, `tools\development_readiness.py`, `tools\email_parsers.py`, `tools\evaluation.py`, `tools\evaluation_audit.py`, `tools\evaluation_plan.py`, `tools\evaluation_suites.py`, `tools\evidence.py`, `tools\evidence_policy.py`, `tools\file_io.py`, `tools\fixtures.py`, `tools\generalization.py`, `tools\generalization_dataset.py`, `tools\generalization_metrics.py`, `tools\generalization_semantics.py`, `tools\integrated_evaluation.py`, `tools\investigation_budget.py`, `tools\ip_library.py`, `tools\ip_property_dataset.py`, `tools\ip_property_evaluation.py`, `tools\ip_property_reference.py`, `tools\json_output.py`, `tools\link_evaluation.py`, `tools\log_processors.py`, `tools\log_sources.py`, `tools\native_identity.py`, `tools\native_interactions.py`, `tools\nmap_scanner.py`, `tools\observation_origin.py`, `tools\ontology_metrics.py`, `tools\order_metrics.py`, `tools\output_quality.py`, `tools\peer_context.py`, `tools\presentation_dataset.py`, `tools\presentation_metrics.py`, `tools\presentation_semantics.py`, `tools\prompts.py`, `tools\proposal_metrics.py`, `tools\raw_observation_dataset.py`, `tools\receipt_dataset.py`, `tools\redaction.py`, `tools\reference_baselines.py`, `tools\repair_context.py`, `tools\repeated_analysis.py`, `tools\reporting.py`, `tools\request_policy.py`, `tools\resource_usage.py`, `tools\revision_control.py`, `tools\runtime_timing.py`, `tools\semantic_validation.py`, `tools\shortcut_baselines.py`, `tools\source_intake.py`, `tools\statistical_design.py`, `tools\structured_llm.py`, `tools\study.py`, `tools\study_results.py`, `tools\suite_inventory.py`, `tools\task_interface.py`, `tools\temporal_dataset.py`, `tools\token_tracker.py`, `tools\uncertainty_dataset.py`, `tools\uncertainty_metrics.py`, `tools\witness_diagnostics.py`, `tools\wording_dataset.py`, `tools\workflow.py`, `state\assessment.py`, `state\findings.py`, `state\interactions.py`, `state\investigation.py`, `state\ip_properties.py`, `state\label_ontology.py`, `state\schema.py`, `state\security_outcomes.py`, `state\__init__.py`, `agents\dispatcher.py`, `agents\email_agent.py`, `agents\ip_agent.py`, `agents\log_agent.py`, `agents\recommendation.py`, `agents\__init__.py`, `cyclic_threat_detector\evaluate_cyclic_pipeline.py`, `cyclic_threat_detector\main.py`, `cyclic_threat_detector\router.py`, `cyclic_threat_detector\schema.py`, `cyclic_threat_detector\__init__.py`, `cyclic_threat_detector\agents\email_node.py`, `cyclic_threat_detector\agents\investigation.py`, `cyclic_threat_detector\agents\ip_node.py`, `cyclic_threat_detector\agents\log_node.py`, `cyclic_threat_detector\agents\synthesis_node.py`, `cyclic_threat_detector\agents\__init__.py`, `analyze_study.py`, `assess_pilot_readiness.py`, `audit_evaluation.py`, `audit_generalization.py`, `build_architecture_tasks.py`, `build_competition_tasks.py`, `build_configuration_tasks.py`, `build_evaluation_tasks.py`, `build_faiss_index.py`, `build_generalization_tasks.py`, `build_integrated_tasks.py`, `build_ip_property_tasks.py`, `build_link_truth.py`, `build_presentation_tasks.py`, `build_raw_observation_tasks.py`, `build_receiver_timed_tasks.py`, `build_repaired_tasks.py`, `build_temporal_tasks.py`, `build_uncertainty_tasks.py`, `build_wording_tasks.py`, `capture_ip_observation.py`, `check_models.py`, `convert_ceas.py`, `convert_enron.py`, `convert_nazario.py`, `evaluate_baselines.py`, `evaluate_comparison.py`, `evaluate_cyclic_pipeline.py`, `evaluate_ip_properties.py`, `evaluate_pipeline.py`, `export_agent_outputs.py`, `freeze_study.py`, `generate_synthetic_emails.py`, `inspect_source_extension.py`, `judge_reports.py`, `llm_factory.py`, `main.py`, `metrics_tracker.py`, `parse_cic_ids.py`, `plan_evaluation_precision.py`, `prepare_annotation_review.py`, `report_advice_sensitivity.py`, `report_budget_sensitivity.py`, `report_dataset_coverage.py`, `report_suite.py`, `validate_policy_semantics.py`, `reports/_deep_audit_workflow.py`, `reports\iteration_076_deep_review.json`, `docs/EVALUATION_PLAN.json`, `docs\evaluation_plans\plan_2.55.0.json`, `docs/EVALUATION_REPAIR_ORDER.json`, `docs/EVALUATION_REPAIR_ORDER.md`, `AGENTS.md`, `reports/audit_076_full_pipeline_001.log`, `reports\deep_audit_076\architecture_configuration_v2.json`, `reports\deep_audit_076\architecture_mechanism_v1.json`, `reports\deep_audit_076\architecture_presentation_v2.json`, `reports\deep_audit_076\architecture_renderer_v1.json`, `reports\deep_audit_076\architecture_uncertainty_v1.json`, `reports\deep_audit_076\architecture_v7.json`, `reports\deep_audit_076\inventory.json`, `reports\deep_audit_076\prior_EVALUATION_CHECKPOINT.md`, `reports\deep_audit_076\prior_EVALUATION_ISSUES.json`, `reports\deep_audit_076\prior_EVALUATION_REPAIR_ORDER.json`, `reports\deep_audit_076\prior_EVALUATION_REPAIR_ORDER.md`, `reports\deep_audit_076\report.md`, `reports\deep_audit_076\source_semantics.json`, `reports/_register_deep_audit_076.py`, `reports/_deep_audit_semantics_076.py`, `reports/_full_pipeline_audit_076.py`, `reports/audit_076_full_pipeline_stacks_001.log`, `reports/_audit_boundaries_076.py`, `reports\iteration_077_deep_review.json`, `docs\evaluation_plans\plan_2.56.0.json`, `reports/iteration_077_tests_003.log`, `tests/test_deep_audit_repairs.py`, `reports/iteration_077_tests_001.log`, `reports/iteration_077_tests_002.log`, `reports/iteration_079_nonterminal_probe.json`, `tools\native_email.py`, `reports\iteration_079_deep_review.json`, `docs\evaluation_plans\plan_2.58.0.json`, `reports/iteration_079_tests_001.log`.

**Dependencies:** L04, E05.

**Closure evidence:** {"iteration": 79, "verification_record": "docs/evaluation_audits/iteration_079_verification.json", "sources": ["tools\\advice_comparison.py", "tools\\advice_stress.py", "tools\\analysis_engine.py", "tools\\annotation_review.py", "tools\\architecture_dataset.py", "tools\\architecture_metrics.py", "tools\\association_policy.py", "tools\\audit.py", "tools\\backend_metrics.py", "tools\\benchmark.py", "tools\\communication_protocol.py", "tools\\competition_dataset.py", "tools\\completion_metrics.py", "tools\\configuration_dataset.py", "tools\\controlled_dataset.py", "tools\\corpus_validation.py", "tools\\coverage_inventory.py", "tools\\dataset_conversion.py", "tools\\dataset_validation.py", "tools\\decision_metrics.py", "tools\\development_readiness.py", "tools\\email_parsers.py", "tools\\evaluation.py", "tools\\evaluation_audit.py", "tools\\evaluation_plan.py", "tools\\evaluation_suites.py", "tools\\evidence.py", "tools\\evidence_policy.py", "tools\\file_io.py", "tools\\fixtures.py", "tools\\generalization.py", "tools\\generalization_dataset.py", "tools\\generalization_metrics.py", "tools\\generalization_semantics.py", "tools\\integrated_evaluation.py", "tools\\investigation_budget.py", "tools\\ip_library.py", "tools\\ip_property_dataset.py", "tools\\ip_property_evaluation.py", "tools\\ip_property_reference.py", "tools\\json_output.py", "tools\\link_evaluation.py", "tools\\log_processors.py", "tools\\log_sources.py", "tools\\native_email.py", "tools\\native_identity.py", "tools\\native_interactions.py", "tools\\nmap_scanner.py", "tools\\observation_origin.py", "tools\\ontology_metrics.py", "tools\\order_metrics.py", "tools\\output_quality.py", "tools\\peer_context.py", "tools\\presentation_dataset.py", "tools\\presentation_metrics.py", "tools\\presentation_semantics.py", "tools\\prompts.py", "tools\\proposal_metrics.py", "tools\\raw_observation_dataset.py", "tools\\receipt_dataset.py", "tools\\redaction.py", "tools\\reference_baselines.py", "tools\\repair_context.py", "tools\\repeated_analysis.py", "tools\\reporting.py", "tools\\request_policy.py", "tools\\resource_usage.py", "tools\\revision_control.py", "tools\\runtime_timing.py", "tools\\semantic_validation.py", "tools\\shortcut_baselines.py", "tools\\source_intake.py", "tools\\statistical_design.py", "tools\\structured_llm.py", "tools\\study.py", "tools\\study_results.py", "tools\\suite_inventory.py", "tools\\task_interface.py", "tools\\temporal_dataset.py", "tools\\token_tracker.py", "tools\\uncertainty_dataset.py", "tools\\uncertainty_metrics.py", "tools\\witness_diagnostics.py", "tools\\wording_dataset.py", "tools\\workflow.py", "state\\assessment.py", "state\\findings.py", "state\\interactions.py", "state\\investigation.py", "state\\ip_properties.py", "state\\label_ontology.py", "state\\schema.py", "state\\security_outcomes.py", "state\\__init__.py", "agents\\dispatcher.py", "agents\\email_agent.py", "agents\\ip_agent.py", "agents\\log_agent.py", "agents\\recommendation.py", "agents\\__init__.py", "cyclic_threat_detector\\evaluate_cyclic_pipeline.py", "cyclic_threat_detector\\main.py", "cyclic_threat_detector\\router.py", "cyclic_threat_detector\\schema.py", "cyclic_threat_detector\\__init__.py", "cyclic_threat_detector\\agents\\email_node.py", "cyclic_threat_detector\\agents\\investigation.py", "cyclic_threat_detector\\agents\\ip_node.py", "cyclic_threat_detector\\agents\\log_node.py", "cyclic_threat_detector\\agents\\synthesis_node.py", "cyclic_threat_detector\\agents\\__init__.py", "analyze_study.py", "assess_pilot_readiness.py", "audit_evaluation.py", "audit_generalization.py", "build_architecture_tasks.py", "build_competition_tasks.py", "build_configuration_tasks.py", "build_evaluation_tasks.py", "build_faiss_index.py", "build_generalization_tasks.py", "build_integrated_tasks.py", "build_ip_property_tasks.py", "build_link_truth.py", "build_presentation_tasks.py", "build_raw_observation_tasks.py", "build_receiver_timed_tasks.py", "build_repaired_tasks.py", "build_temporal_tasks.py", "build_uncertainty_tasks.py", "build_wording_tasks.py", "capture_ip_observation.py", "check_models.py", "convert_ceas.py", "convert_enron.py", "convert_nazario.py", "evaluate_baselines.py", "evaluate_comparison.py", "evaluate_cyclic_pipeline.py", "evaluate_ip_properties.py", "evaluate_pipeline.py", "export_agent_outputs.py", "freeze_study.py", "generate_synthetic_emails.py", "inspect_source_extension.py", "judge_reports.py", "llm_factory.py", "main.py", "metrics_tracker.py", "parse_cic_ids.py", "plan_evaluation_precision.py", "prepare_annotation_review.py", "report_advice_sensitivity.py", "report_budget_sensitivity.py", "report_dataset_coverage.py", "report_suite.py", "validate_policy_semantics.py", "reports/_deep_audit_workflow.py", "reports\\iteration_079_deep_review.json", "docs/EVALUATION_PLAN.json", "docs\\evaluation_plans\\plan_2.58.0.json", "docs/EVALUATION_REPAIR_ORDER.json", "docs/EVALUATION_REPAIR_ORDER.md", "AGENTS.md", "reports/iteration_079_tests_001.log", "reports/iteration_079_nonterminal_probe.json", "tests/test_deep_audit_repairs.py"], "scope": "One tightly coupled correctness/measurement repair under the documented architecture and finite policy. Original datasets, labels, old outputs and scores retained. Tests/fixtures are not model evidence."}.

### Dataset semantics

**D13 Native label and separate checker omit the required email threat gate**

Priority: P0. Status: resolved. Evidence: reproduced_gap.

Enforce the required external disclosure-request gate independently in native source construction and semantic checking; apply the public bounded grammar to the native reference, preserve unknown wording and activity independence, and retain all stored annotations.

**Effect on conclusions:** Agreement of two algorithms can conceal a shared specification omission and mislabel later variants.

**Fix location:** Before next paid development confirmation. Enforce the bounded source email gate independently in constructor and checker; test false-before-unknown and activity independence and verify every stored annotation remains unchanged.

**Verification before closure:** Named routine/internal/unsupported mutations behave according to explicit task rules; all existing source/label/sidecar checks pass, with new versions only if stored data actually needs repair.

**Sources:** `reports/audit_076_boundary_counterexamples.json`, `reports/deep_audit_076/source_semantics.json`, `tools\advice_comparison.py`, `tools\advice_stress.py`, `tools\analysis_engine.py`, `tools\annotation_review.py`, `tools\architecture_dataset.py`, `tools\architecture_metrics.py`, `tools\association_policy.py`, `tools\audit.py`, `tools\backend_metrics.py`, `tools\benchmark.py`, `tools\communication_protocol.py`, `tools\competition_dataset.py`, `tools\completion_metrics.py`, `tools\configuration_dataset.py`, `tools\controlled_dataset.py`, `tools\corpus_validation.py`, `tools\coverage_inventory.py`, `tools\dataset_conversion.py`, `tools\dataset_validation.py`, `tools\decision_metrics.py`, `tools\development_readiness.py`, `tools\email_parsers.py`, `tools\evaluation.py`, `tools\evaluation_audit.py`, `tools\evaluation_plan.py`, `tools\evaluation_suites.py`, `tools\evidence.py`, `tools\evidence_policy.py`, `tools\file_io.py`, `tools\fixtures.py`, `tools\generalization.py`, `tools\generalization_dataset.py`, `tools\generalization_metrics.py`, `tools\generalization_semantics.py`, `tools\integrated_evaluation.py`, `tools\investigation_budget.py`, `tools\ip_library.py`, `tools\ip_property_dataset.py`, `tools\ip_property_evaluation.py`, `tools\ip_property_reference.py`, `tools\json_output.py`, `tools\link_evaluation.py`, `tools\log_processors.py`, `tools\log_sources.py`, `tools\native_email.py`, `tools\native_identity.py`, `tools\native_interactions.py`, `tools\nmap_scanner.py`, `tools\observation_origin.py`, `tools\ontology_metrics.py`, `tools\order_metrics.py`, `tools\output_quality.py`, `tools\peer_context.py`, `tools\presentation_dataset.py`, `tools\presentation_metrics.py`, `tools\presentation_semantics.py`, `tools\prompts.py`, `tools\proposal_metrics.py`, `tools\raw_observation_dataset.py`, `tools\receipt_dataset.py`, `tools\redaction.py`, `tools\reference_baselines.py`, `tools\repair_context.py`, `tools\repeated_analysis.py`, `tools\reporting.py`, `tools\request_policy.py`, `tools\resource_usage.py`, `tools\revision_control.py`, `tools\runtime_timing.py`, `tools\semantic_validation.py`, `tools\shortcut_baselines.py`, `tools\source_intake.py`, `tools\statistical_design.py`, `tools\structured_llm.py`, `tools\study.py`, `tools\study_results.py`, `tools\suite_inventory.py`, `tools\task_interface.py`, `tools\temporal_dataset.py`, `tools\token_tracker.py`, `tools\uncertainty_dataset.py`, `tools\uncertainty_metrics.py`, `tools\witness_diagnostics.py`, `tools\wording_dataset.py`, `tools\workflow.py`, `state\assessment.py`, `state\findings.py`, `state\interactions.py`, `state\investigation.py`, `state\ip_properties.py`, `state\label_ontology.py`, `state\schema.py`, `state\security_outcomes.py`, `state\__init__.py`, `agents\dispatcher.py`, `agents\email_agent.py`, `agents\ip_agent.py`, `agents\log_agent.py`, `agents\recommendation.py`, `agents\__init__.py`, `cyclic_threat_detector\evaluate_cyclic_pipeline.py`, `cyclic_threat_detector\main.py`, `cyclic_threat_detector\router.py`, `cyclic_threat_detector\schema.py`, `cyclic_threat_detector\__init__.py`, `cyclic_threat_detector\agents\email_node.py`, `cyclic_threat_detector\agents\investigation.py`, `cyclic_threat_detector\agents\ip_node.py`, `cyclic_threat_detector\agents\log_node.py`, `cyclic_threat_detector\agents\synthesis_node.py`, `cyclic_threat_detector\agents\__init__.py`, `analyze_study.py`, `assess_pilot_readiness.py`, `audit_evaluation.py`, `audit_generalization.py`, `build_architecture_tasks.py`, `build_competition_tasks.py`, `build_configuration_tasks.py`, `build_evaluation_tasks.py`, `build_faiss_index.py`, `build_generalization_tasks.py`, `build_integrated_tasks.py`, `build_ip_property_tasks.py`, `build_link_truth.py`, `build_presentation_tasks.py`, `build_raw_observation_tasks.py`, `build_receiver_timed_tasks.py`, `build_repaired_tasks.py`, `build_temporal_tasks.py`, `build_uncertainty_tasks.py`, `build_wording_tasks.py`, `capture_ip_observation.py`, `check_models.py`, `convert_ceas.py`, `convert_enron.py`, `convert_nazario.py`, `evaluate_baselines.py`, `evaluate_comparison.py`, `evaluate_cyclic_pipeline.py`, `evaluate_ip_properties.py`, `evaluate_pipeline.py`, `export_agent_outputs.py`, `freeze_study.py`, `generate_synthetic_emails.py`, `inspect_source_extension.py`, `judge_reports.py`, `llm_factory.py`, `main.py`, `metrics_tracker.py`, `parse_cic_ids.py`, `plan_evaluation_precision.py`, `prepare_annotation_review.py`, `report_advice_sensitivity.py`, `report_budget_sensitivity.py`, `report_dataset_coverage.py`, `report_suite.py`, `validate_policy_semantics.py`, `reports/_deep_audit_workflow.py`, `reports\iteration_078_deep_review.json`, `docs/EVALUATION_PLAN.json`, `docs\evaluation_plans\plan_2.57.0.json`, `docs/EVALUATION_REPAIR_ORDER.json`, `docs/EVALUATION_REPAIR_ORDER.md`, `AGENTS.md`, `reports/iteration_078_tests_001.log`, `reports/iteration_078_tests_003.log`, `tests/test_deep_audit_repairs.py`, `tools/native_email.py`, `reports/_verify_sources_after_gate_078.py`, `reports/source_gate_verification_078/summary.json`, `reports/iteration_078_tests_002.log`.

**Dependencies:** L04, L06.

**Closure evidence:** {"iteration": 78, "verification_record": "docs/evaluation_audits/iteration_078_verification.json", "sources": ["tools\\advice_comparison.py", "tools\\advice_stress.py", "tools\\analysis_engine.py", "tools\\annotation_review.py", "tools\\architecture_dataset.py", "tools\\architecture_metrics.py", "tools\\association_policy.py", "tools\\audit.py", "tools\\backend_metrics.py", "tools\\benchmark.py", "tools\\communication_protocol.py", "tools\\competition_dataset.py", "tools\\completion_metrics.py", "tools\\configuration_dataset.py", "tools\\controlled_dataset.py", "tools\\corpus_validation.py", "tools\\coverage_inventory.py", "tools\\dataset_conversion.py", "tools\\dataset_validation.py", "tools\\decision_metrics.py", "tools\\development_readiness.py", "tools\\email_parsers.py", "tools\\evaluation.py", "tools\\evaluation_audit.py", "tools\\evaluation_plan.py", "tools\\evaluation_suites.py", "tools\\evidence.py", "tools\\evidence_policy.py", "tools\\file_io.py", "tools\\fixtures.py", "tools\\generalization.py", "tools\\generalization_dataset.py", "tools\\generalization_metrics.py", "tools\\generalization_semantics.py", "tools\\integrated_evaluation.py", "tools\\investigation_budget.py", "tools\\ip_library.py", "tools\\ip_property_dataset.py", "tools\\ip_property_evaluation.py", "tools\\ip_property_reference.py", "tools\\json_output.py", "tools\\link_evaluation.py", "tools\\log_processors.py", "tools\\log_sources.py", "tools\\native_email.py", "tools\\native_identity.py", "tools\\native_interactions.py", "tools\\nmap_scanner.py", "tools\\observation_origin.py", "tools\\ontology_metrics.py", "tools\\order_metrics.py", "tools\\output_quality.py", "tools\\peer_context.py", "tools\\presentation_dataset.py", "tools\\presentation_metrics.py", "tools\\presentation_semantics.py", "tools\\prompts.py", "tools\\proposal_metrics.py", "tools\\raw_observation_dataset.py", "tools\\receipt_dataset.py", "tools\\redaction.py", "tools\\reference_baselines.py", "tools\\repair_context.py", "tools\\repeated_analysis.py", "tools\\reporting.py", "tools\\request_policy.py", "tools\\resource_usage.py", "tools\\revision_control.py", "tools\\runtime_timing.py", "tools\\semantic_validation.py", "tools\\shortcut_baselines.py", "tools\\source_intake.py", "tools\\statistical_design.py", "tools\\structured_llm.py", "tools\\study.py", "tools\\study_results.py", "tools\\suite_inventory.py", "tools\\task_interface.py", "tools\\temporal_dataset.py", "tools\\token_tracker.py", "tools\\uncertainty_dataset.py", "tools\\uncertainty_metrics.py", "tools\\witness_diagnostics.py", "tools\\wording_dataset.py", "tools\\workflow.py", "state\\assessment.py", "state\\findings.py", "state\\interactions.py", "state\\investigation.py", "state\\ip_properties.py", "state\\label_ontology.py", "state\\schema.py", "state\\security_outcomes.py", "state\\__init__.py", "agents\\dispatcher.py", "agents\\email_agent.py", "agents\\ip_agent.py", "agents\\log_agent.py", "agents\\recommendation.py", "agents\\__init__.py", "cyclic_threat_detector\\evaluate_cyclic_pipeline.py", "cyclic_threat_detector\\main.py", "cyclic_threat_detector\\router.py", "cyclic_threat_detector\\schema.py", "cyclic_threat_detector\\__init__.py", "cyclic_threat_detector\\agents\\email_node.py", "cyclic_threat_detector\\agents\\investigation.py", "cyclic_threat_detector\\agents\\ip_node.py", "cyclic_threat_detector\\agents\\log_node.py", "cyclic_threat_detector\\agents\\synthesis_node.py", "cyclic_threat_detector\\agents\\__init__.py", "analyze_study.py", "assess_pilot_readiness.py", "audit_evaluation.py", "audit_generalization.py", "build_architecture_tasks.py", "build_competition_tasks.py", "build_configuration_tasks.py", "build_evaluation_tasks.py", "build_faiss_index.py", "build_generalization_tasks.py", "build_integrated_tasks.py", "build_ip_property_tasks.py", "build_link_truth.py", "build_presentation_tasks.py", "build_raw_observation_tasks.py", "build_receiver_timed_tasks.py", "build_repaired_tasks.py", "build_temporal_tasks.py", "build_uncertainty_tasks.py", "build_wording_tasks.py", "capture_ip_observation.py", "check_models.py", "convert_ceas.py", "convert_enron.py", "convert_nazario.py", "evaluate_baselines.py", "evaluate_comparison.py", "evaluate_cyclic_pipeline.py", "evaluate_ip_properties.py", "evaluate_pipeline.py", "export_agent_outputs.py", "freeze_study.py", "generate_synthetic_emails.py", "inspect_source_extension.py", "judge_reports.py", "llm_factory.py", "main.py", "metrics_tracker.py", "parse_cic_ids.py", "plan_evaluation_precision.py", "prepare_annotation_review.py", "report_advice_sensitivity.py", "report_budget_sensitivity.py", "report_dataset_coverage.py", "report_suite.py", "validate_policy_semantics.py", "reports/_deep_audit_workflow.py", "reports\\iteration_078_deep_review.json", "docs/EVALUATION_PLAN.json", "docs\\evaluation_plans\\plan_2.57.0.json", "docs/EVALUATION_REPAIR_ORDER.json", "docs/EVALUATION_REPAIR_ORDER.md", "AGENTS.md", "reports/iteration_078_tests_001.log", "reports/iteration_078_tests_003.log", "tests/test_deep_audit_repairs.py", "tools/native_email.py", "reports/_verify_sources_after_gate_078.py", "reports/source_gate_verification_078/summary.json", "reports/iteration_078_tests_002.log"], "scope": "One tightly coupled correctness/measurement repair under the documented architecture and finite policy. Original datasets, labels, old outputs and scores retained. Tests/fixtures are not model evidence."}.

### Provenance

**E18 Standalone runtime fingerprints omit active prompt, context and scoring helpers**

Priority: P1. Status: open. Evidence: reproduced_gap.

benchmark summary prompt_hash covers prompts.py only; its analysis_code_hash whitelist omits task_interface.py, peer_context.py, decision_metrics.py, link_evaluation.py and new helpers. Frozen-study full snapshots cover these, but standalone summary fingerprints can miss meaningful changes.

**Effect on conclusions:** Can misidentify standalone runs as sharing analysis/prompt code. No loss of existing frozen snapshot integrity is demonstrated.

**Fix location:** Before next paid development confirmation. Use a complete bounded Python source manifest and separately version the composed prompt/schema fingerprint; preserve historical hash fields with explicit scope.

**Verification before closure:** Mutating any active helper changes the new runtime fingerprint; prompt/interface/schema mutations change composed prompt fingerprints; generated reports, secrets and data are excluded.

**Sources:** `reports/audit_076_boundary_counterexamples.json`, `reports/deep_audit_076/source_semantics.json`.

**Dependencies:** E09.

## Iteration procedure

1. Preserve this snapshot and all original datasets. Choose one issue or tightly coupled root cause, its intended claim and its verification criterion.
2. Record the change as construction, postprocessing, pipeline or experimental-protocol work. Publish changed data in a new version; do not relabel the frozen benchmark in place.
3. Run the targeted check and affected regression checks. Assess subgroup errors, new shortcuts, label ambiguity, lineage/split leakage, source semantics and comparison fairness.
4. Recreate the COMPLETE issue inventory, including unresolved, resolved, reopened and newly discovered items. Preserve IDs. A fix must include evidence and checks for regressions; failed investigations remain open. Accepted scope limits must specify which claims are excluded.
5. Save a new immutable iteration report and compare with its predecessor. Do not infer closure merely from changed counts or a disappearing check. Keep paid model testing on development until data, labels, controls, endpoints and run settings are frozen.

Offline audit reports do not replace independent label review, provider/repeated-run experiments or evaluation of external source data. These automated checks target the current architecture schema; extend them when adding new formats or tasks and record unsupported checks as not run, never as passed.

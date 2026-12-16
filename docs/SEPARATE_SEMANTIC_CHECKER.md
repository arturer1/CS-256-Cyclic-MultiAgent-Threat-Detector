# Separate executable validation of the simulation policy

`tools/semantic_validation.py` implements a second source-derived check for the
current complete receiver-timed dataset. It imports only the Python standard
library and does not call generation, canonical preparation, annotation or
detector functions. It is authored by the same project assistant: separate
implementation is not independent authorship, expert review or human validation.

It derives the fixture meaning from supplied email/approval text and observed
actions, then checks exact permission scope, binding validity and receiver-time
evidence. Its clock logic uses analytical interval intersection, separately from
the annotation implementation's boundary/interior enumeration. The text grammar
is bounded to these declared synthetic tasks and fails on unrecognized benign
forms. It is not a general phishing classifier or proof of conceptual security
validity. D03/D04 task-marker and upstream-alert limitations remain open.

The check also verifies source/prepared semantic preservation, receipt/message
binding independent of Date, declared synthetic origin, source/lineage grouping,
common operational context, private-field exclusion, complete contrast groups
and the primary task's 50-percent proper-source-subset collision ceilings.
Binary labels and answerability must match the source-derived policy. Causation,
vulnerability applicability and compromise remain outside the tested truth.

Both normal schema-9 evaluation preflight and its audit now require the second
check to pass before model execution. Older protocols retain their original
reproduction behavior and do not silently gain this validation claim.

Tests construct inconsistent method/request observations, wrong-message receipt
metadata and private rules that manufacture malicious labels. They rebuild all
source/frozen hashes and primary-oracle annotations; the primary reconstruction
accepts those internally consistent artifacts. The separate checker rejects
them, and evaluation stops before constructing a model graph. Other checks
exercise sender-Date invariance, uncertainty intervals, source-origin promotion
and the absence of shared annotation/preparation calls.

The initial checker attempt did not recognize the authenticated-browser-cookie
wording in one existing narrative. Its 32 findings are preserved in
`semantic_checks/architecture_v4_attempt_001.json`. The bounded checker vocabulary
was extended according to the already stated credential-material policy; no
dataset labels were edited. The current pass is
`semantic_checks/architecture_v4.json`, bound to dataset and checker hashes.
This inspected candidate is not thereby a pristine final holdout.

```powershell
python validate_policy_semantics.py --dataset data/architecture_v4/tasks.json --output reports/new_semantic_check.json
```

Reports are immutable. A passing check establishes these named implementation
and consistency properties under the simulation axioms. It does not establish
production accuracy, independent human agreement, comprehensive robustness or
an architectural advantage. New formats/capabilities need an extended, versioned
specification and new mutation checks; unsupported inputs must not be labeled
benign merely because this checker does not understand them.

# Paired estimation across families and model runs

The user selected estimation with uncertainty. The primary contrast is cyclic
minus independent revision, with the original baseline as a separate secondary
comparison. No practical-improvement/equivalence margin or power claim is added.

Frozen plans bind `crossed_study_analysis_v2`, 4,000 primary resamples and seed 1931.
Run/case order uses its separate declared schedule. The analysis reads the
complete planned ledger, source-bound private labels and each hash-verified
terminal row. Missing/pending/running/interrupted outputs remain without
correctness credit; the reader never modifies files or reruns a model. Changed
truth/lineage, duplicate/foreign units, wrong repetitions, untracked scenario
files and mismatched row identities/hashes are rejected. Minimal interrupted
checkpoints may recover private scoring metadata, never answers.

Each run/family cell is scored with equal class/state weights. Each family then
has equal weight and each planned repetition has equal weight. Whole dependent
variants stay together. Supported endpoints are:

- Complete and native cohorts: binding correlation balanced accuracy.
- Uncertainty: equal-weight observable positive, negative and insufficiency
  correctness, preserving failure versus intentional abstention.
- Presentation: all declared views of each binding parent must be correct;
  parent classes and ancestral families retain their prescribed weights.
- Secondary authorization balanced accuracy and negative-control false-link,
  correct-rejection and unanswered rates when those strata exist.

Paired crossed resampling draws a run-index vector and a family-index vector
independently, using the same vectors for both arms. This preserves arm pairing
and both factors, rather than treating cases as independent or drawing new
families independently within each run. The approach follows the separate-factor
resampling idea in [Owen's pigeonhole bootstrap](https://arxiv.org/abs/0712.1111).
It is not an exact bootstrap or a guarantee for this small constructed panel;
the crossed-array theory describes conditions that are not established here.

The report includes nominal crossed percentile ranges, family-only/run-only
ranges, per-run/per-family effects and leave-one-run/family-out sensitivity.
With one run or one family, unsupported intervals are absent rather than fake
zero-width intervals. A conservative bounded-run sensitivity also shows how
little worst-case precision few independent runs guarantee. Degenerate bootstrap
intervals and numerical target attainment are not proof of exact certainty,
equivalence, coverage or practical utility.

Family/run exchangeability and independence are conditional assumptions.
Constructed groups share policy/code; they are not independently sampled
incidents or mechanisms. Shared service drift, unknown backend implementations
and population representativeness are not established. These intervals therefore
describe finite synthetic-panel/resampling sensitivity, not production confidence.
E08's broader independent-coverage requirement remains separate.

For a fixed observed panel, family resampling is a sensitivity to its composition,
not uncertainty from a random population sample. Repeated runs can expose model
and service variability on those same observations under conditional assumptions;
they do not add source coverage. Separate-factor and leave-one-out comparisons
show which observed units drive the effect without claiming to remove dependence.

Primary contrasts also include prespecified simulation checks: 1,000/4,000/16,000
draws at seed 1931 and 4,000 at seeds 1948 and 2028. Endpoint spreads expose Monte
Carlo instability; the primary 4,000/1931 interval is never replaced by a more
favorable one. Stability does not validate 95% coverage, service stationarity or
family independence. The small number of runs may produce discrete or degenerate
ranges even when unobserved model behavior remains variable.

After executing a frozen study, analyze it without model calls:

```powershell
python analyze_study.py reports/plans/semester_final.json --run-dir reports/semester_final --output reports/semester_analysis.json --report reports/semester_analysis.md
```

Use the pilot lock/output paths to inspect development results instead. A
one-family/one-run pilot supplies descriptive feasibility results, not final
uncertainty. Outputs are immutable: choose new filenames when reanalyzing.
All current source, dependency and allowlisted configuration locks must still
match; changed analysis/code requires an explicit new disclosed protocol rather
than quietly reinterpreting an old lock.

The reader marks incomplete studies, pilots and explicit offline fixtures.
Even a terminal final study requires source/fairness/backend/trace review before
an architecture conclusion; no report automatically authorizes scientific
claims. Inspect per-repetition diagnostics and report negative/null outcomes.
Actual model variability and architecture effects remain user-run evidence.

"""Offline study freezing and fail-closed execution of a declared comparison.

Secrets and ambient retrieval/scan configuration never enter this controlled
study. A lock identifies a protocol; it does not authorize a scientific claim.
"""
import hashlib
import importlib.metadata
import json
import os
import platform
import random
from contextlib import contextmanager
from datetime import datetime, timezone
from itertools import permutations
from pathlib import Path
from tools.investigation_budget import DEFAULT_MAX_INQUIRIES

ROOT = Path(__file__).resolve().parents[1]
ARMS = ('baseline', 'baseline_revise', 'cyclic')
ENVIRONMENT = ('LLM_PROVIDER', 'OPENROUTER_MODEL', 'GROQ_MODEL',
               'OPENROUTER_PROVIDERS', 'ANALYSIS_CONTEXT_TOKENS',
               'ANALYSIS_OUTPUT_TOKENS', 'ANALYSIS_TOKEN_MARGIN',
               'ANALYSIS_PROMPT_TOKENS')


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def content_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat()


def configuration_selection(plan):
    """A final grid study cannot silently select only favorable cells."""
    cases=json.loads((ROOT/plan['dataset']).read_text(encoding='utf-8'))
    eligible=[c for c in cases if c['split']==plan['split']]
    chosen=[c for c in eligible if c['scenario_id'] in set(plan['case_ids'])]
    if len(chosen)!=len(plan['case_ids']):raise ValueError('Configuration selection contains foreign cases')
    families={c['family_id'] for c in chosen}
    cells={c['generalization_groups']['configuration_cell'][0] for c in chosen}
    if plan['stage']=='final':
        if set(plan['case_ids'])!={c['scenario_id'] for c in eligible} or len(cells)!=36 or len(chosen)!=288:
            raise ValueError('Final configuration evaluation requires every case in the complete 36-cell test grid')
    elif len(families)!=1 or len(cells)!=1 or len(chosen)!=8:
        raise ValueError('Configuration pilot requires one complete eight-contrast development cell')
    return {'version':'configuration_selection_v1','selected_condition_cells':len(cells),
        'selected_cases':len(chosen),'full_grid_required':plan['stage']=='final',
        'independent_incident_sampling_established':False}


def atomic_json(path, value):
    from tools.file_io import replace_checkpoint
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False)+'\n', encoding='utf-8')
    replace_checkpoint(temporary,path)


def runtime_configuration():
    from tools.request_policy import limits, routing_preferences
    provider = os.getenv('LLM_PROVIDER', 'openrouter').lower()
    if provider not in ('openrouter', 'groq'):
        raise ValueError('Unsupported study provider')
    model = os.getenv('GROQ_MODEL', 'llama-3.3-70b-versatile') if provider == 'groq' else os.getenv('OPENROUTER_MODEL', 'meta-llama/llama-3.3-70b-instruct')
    return {'environment': {k: os.getenv(k) for k in ENVIRONMENT},
            'provider': provider, 'model': model, 'token_policy': limits(),
            'routing': routing_preferences(model) if provider == 'openrouter' else None,
            'temperature': 0.1, 'timeout_seconds': 60, 'transport_retries': 2,
            'schema_attempts': 2, 'judge': False}


def source_snapshot(root=ROOT):
    """Exact source bytes, dependency versions and allowlisted settings.

    No .env, key values, VCS internals, tests, logs or unrestricted environment.
    Files, not directories named e.g. __init__.py, are archived.
    """
    root = Path(root).resolve()
    paths = list(root.glob('*.py'))
    for directory in ('agents', 'state', 'tools', 'cyclic_threat_detector', 'judge'):
        paths.extend((root/directory).rglob('*.py'))
    paths.extend(root.glob('requirements*.txt'))
    paths.extend(root/name for name in ('pyproject.toml', 'uv.lock', 'poetry.lock') if (root/name).is_file())
    files = {}
    for path in sorted(set(paths)):
        if not path.is_file():
            continue
        if not path.resolve().is_relative_to(root):
            raise ValueError('Source snapshot cannot follow files outside the project')
        raw = path.read_bytes()
        files[path.relative_to(root).as_posix()] = {'sha256': hashlib.sha256(raw).hexdigest(),
                                                  'text': raw.decode('utf-8')}
    dependencies = sorted((d.metadata['Name'], d.version) for d in importlib.metadata.distributions() if d.metadata.get('Name'))
    return {'version': 'study_provenance_v1', 'files': files,
            'runtime': {'python': platform.python_version(), 'implementation': platform.python_implementation(),
                        'platform': platform.system(), 'machine': platform.machine(),
                        'dependencies': dependencies}, 'configuration': runtime_configuration()}


def dataset_files(dataset, annotation):
    """Archive source/prepared artifacts consumed by the controlled validator."""
    dataset = Path(dataset).resolve()
    paths = {dataset, dataset.with_suffix('.manifest.json')}
    if annotation is not None:paths.add(Path(annotation).resolve())
    cases=json.loads(dataset.read_text(encoding='utf-8'))
    for case in cases:
        paths.add(dataset.parent/case['frozen_inputs']['file'])
        for event in case['events']:
            for key in ('observation_file', 'receipt_observation_file'):
                if event.get(key):
                    paths.add(dataset.parent/event[key])
            if event['task_type'] == 'log_analysis':
                paths.add(dataset.parent/event['input_data'])
    result = {}
    for path in sorted(paths):
        path = path.resolve()
        if not path.is_relative_to(ROOT):
            raise ValueError('Frozen studies require project-local source files')
        result[path.relative_to(ROOT).as_posix()] = sha(path)
    if cases and cases[0].get('schema_version')==13:
        from tools.presentation_dataset import parent_dataset
        result.update(dataset_files(parent_dataset(dataset),None))
    return result


def freeze(path, *, dataset=None, stage='pilot', split=None, repetitions=None,
           seed=1931, acknowledge_inspected=False,max_iterations=12,max_inquiries=DEFAULT_MAX_INQUIRIES,advice_profile='none',
           precision_target_points=20):
    from tools.benchmark import run_evaluation
    from tools.investigation_budget import policy
    investigation_budget = policy(max_iterations,max_inquiries)
    from tools.evaluation_suites import resolve_dataset, default_link_truth
    if stage not in ('pilot', 'final'):
        raise ValueError('Study stage must be pilot or final')
    if stage == 'final' and not acknowledge_inspected:
        raise ValueError('Final protocol study requires --acknowledge-inspected; these families are not an unseen holdout')
    split = split or ('development' if stage == 'pilot' else 'test')
    if (stage == 'pilot' and split != 'development') or (stage == 'final' and split != 'test'):
        raise ValueError('Pilot uses development; final protocol comparison uses test')
    repetitions = repetitions if repetitions is not None else (1 if stage == 'pilot' else 3)
    if isinstance(repetitions,bool) or not isinstance(repetitions,int) or repetitions < 1 or (stage == 'final' and repetitions < 3):
        raise ValueError('Final comparisons require at least three prespecified repetitions')
    path = Path(path)
    if path.exists() or path.with_suffix('.provenance.json').exists():
        raise ValueError('Study locks and provenance are immutable; choose a new path')
    from tools.evaluation_plan import runtime_comparison_binding
    from tools.workflow_scope import binding as workflow_binding, validate_study
    design_raw=(ROOT/'docs/EVALUATION_PLAN.json').read_bytes()
    design=json.loads(design_raw)
    comparison_binding=runtime_comparison_binding(design)
    dataset = resolve_dataset(dataset)
    annotation = default_link_truth(dataset)
    if annotation is None:
        raise ValueError('A study requires registered exact-interaction annotations')
    preview = run_evaluation(ARMS, dataset, dry_run=True, split=split, revision_control=True,
                             max_iterations=max_iterations,max_inquiries=max_inquiries,advice_profile=advice_profile)
    if preview['evaluation_identity']['comparison_profile']!=comparison_binding['revision_policy']:
        raise ValueError('Preflight comparison profile differs from the declared design')
    supporting_uncertainty=preview['evaluation_identity']['protocol']=='raw_http_uncertainty_v1'
    supporting_native=preview['evaluation_identity']['protocol']=='source_identity_policy_v1'
    supporting_presentation=preview['evaluation_identity']['protocol']=='raw_http_presentation_v1'
    selected = [c for c in json.loads(dataset.read_text(encoding='utf-8')) if c['split'] == split]
    rng = random.Random(seed)
    # Pilot is bounded but includes one complete family (all counterfactuals),
    # selected without model performance. Final uses every case in its split.
    if stage == 'pilot':
        family = rng.choice(sorted({c['family_id'] for c in selected}))
        selected = [c for c in selected if c['family_id'] == family]
    from tools.statistical_design import precision_design
    from tools.repeated_analysis import policy as analysis_policy
    from tools.order_metrics import policy as order_policy
    from tools.file_io import policy as persistence_policy
    from tools.task_interface import policy as task_interface_policy
    from tools.development_readiness import policy as readiness_policy
    precision = precision_design(selected,repetitions,precision_target_points)
    ids = [c['scenario_id'] for c in selected]
    orders = {}
    all_orders = list(permutations(ARMS))
    for repetition in range(1, repetitions+1):
        shuffled = list(ids)
        rng.shuffle(shuffled)
        offset = rng.randrange(6)
        orders[str(repetition)] = [{'scenario_id': sid, 'arms': list(all_orders[(i+offset+repetition-1) % 6])}
                                   for i, sid in enumerate(shuffled)]
    provenance = source_snapshot()
    if (ROOT/'docs/EVALUATION_PLAN.json').read_bytes()!=design_raw:
        raise ValueError('Design plan changed during freeze; no study lock created')
    plan = {'version': 'frozen_study_v1', 'created_at': now(), 'stage': stage,
            'scope': 'Policy-conditional synthetic protocol comparison; inspected family lineage, no pristine holdout claim.',
            'test_access_history': [
                'All original and successor families inspected during repair. Prior implementation runs exist.',
                'November 24 development outputs were inspected to repair the common interface. '
                'A new lock does not erase this access or make these families an unseen holdout.',
            ],
            'dataset': str(dataset.resolve().relative_to(ROOT).as_posix()),
            'annotation': str(Path(annotation).resolve().relative_to(ROOT).as_posix()),
            'dataset_files': dataset_files(dataset, annotation),
            'split': split, 'case_ids': ids, 'families': sorted({c['family_id'] for c in selected}),
            'arms': list(ARMS), 'repetitions': repetitions, 'seed': seed, 'schedule': orders,'order_policy':order_policy(),'persistence_policy':persistence_policy(),
            'design_plan_sha256': hashlib.sha256(design_raw).hexdigest(),
            'comparison_design_binding':comparison_binding,
            'workflow_scope_binding':workflow_binding(design),
            'provenance_sha256': content_hash(provenance),
            'configuration': provenance['configuration'],
            'investigation_budget': investigation_budget,
            'evidence_policy':preview['evaluation_identity']['evidence_policy'],
            'proposal_policy':preview['evaluation_identity']['proposal_policy'],
            'advice_stress':preview['evaluation_identity']['advice_stress'],
            'backend_provenance_policy':preview['evaluation_identity']['backend_provenance_policy'],
            'output_quality_policy':preview['evaluation_identity']['output_quality_policy'],
            'resource_usage_policy':preview['evaluation_identity']['resource_usage_policy'],
            'runtime_timing_policy':preview['evaluation_identity']['runtime_timing_policy'],
            'completion_strata_policy':preview['evaluation_identity']['completion_strata_policy'],
            'redaction_policy':preview['evaluation_identity']['redaction_policy'],
            'task_interface_policy':task_interface_policy(),
            'development_readiness_policy':readiness_policy(),
            'investigation_budget_role': 'declared_default' if investigation_budget==policy() else 'supporting_budget_sensitivity',
            'study_role':'supporting_exploratory_generalization' if supporting_native else 'supporting_exploratory_uncertainty' if supporting_uncertainty else 'complete_controlled_primary',
            'primary_contrast': 'cyclic_minus_baseline_revise',
            'primary_endpoint': 'supporting_binding_correlation_balanced_accuracy_all_attempts' if supporting_native else 'association_macro_observable_state_accuracy' if supporting_uncertainty else 'binding_correlation_balanced_accuracy_all_attempts',
            'secondary_endpoints': ['exact_interactions','per_declared_group','failure_rate','tokens_and_latency'] if supporting_native else ['correct_insufficiency','unsupported_definite_answers','over_abstention','known_graph_truth','failure_rate','tokens_and_latency'] if supporting_uncertainty else ['exact_interactions', 'authorization_detection', 'control_false_links', 'failure_rate', 'tokens_and_latency'],
            'weights': 'Equal family weight within observable state, then equal positive/negative/insufficient state weights; supporting views reported separately, never pooled with complete primary cases.' if supporting_uncertainty else 'Within binding: equal family weight within each truth class, then equal positive/negative class weights. Other capabilities reported separately; no deployment prevalence.',
            'uncertainty': 'Paired crossed family/run resampling, separate-factor and leave-one-out sensitivities; prespecified simulation-stability checks. Conditional constructed-panel ranges, no population coverage guarantee.',
            'decision_rule': 'Report effect and 95% interval; interval crossing zero is inconclusive, never equivalence. Secondary endpoints exploratory.',
            'sample_rationale': 'Use every available test family, at least three prespecified runs to expose variability; convenience simulation sample, not power for a guaranteed minimum effect.',
            'precision_design': precision,
            'analysis_policy':analysis_policy(),
            'failure_policy': 'Every scheduled attempt retained. Missing/error/interrupted are incorrect for all-attempt accuracy; false links and unanswered reported separately. No selective reruns.',
            'execution_budget': {'case_arm_attempts': len(selected)*3*repetitions,
                                 'logical_analysis_calls_without_repairs': len(selected)*18*repetitions,
                                 'logical_call_count_scope':'Upper bound for complete three-source cases; explicitly unavailable sources skip their model/review calls. Actual usage and failures remain recorded.',
                                 'max_schema_calls': len(selected)*36*repetitions,
                                 'transport_attempts_per_schema_call_max': 3,
                                 'price_estimate': None, 'paid_execution': 'User explicitly launches run command; freeze/check never calls providers.'},
            'preflight_identity': preview['evaluation_identity'], 'scientific_claim_authorized': False}
    if supporting_native:
        plan['generalization']=preview['generalization']
        plan['study_role']=preview['generalization']['study_role']
        plan['weights']='Equal session-group weight within each association class, then equal positive/negative weights. Finite supporting cohort; no pooling with primary/uncertainty data or independent mechanism count equal to session count.'
        if preview['generalization']['cohort']=='configuration':
            plan['primary_endpoint']='configuration_grid_correlation_balanced_accuracy_all_attempts'
            plan['weights']='Equal selected-cell weights and equal positive/negative classes within each cell. Final uses all 36 cells; pilot uses one complete cell. Eight contrasts per cell are dependent. No pooling or incident-population inference.'
            plan['configuration_selection_policy']=configuration_selection(plan)
    if supporting_presentation:
        plan['study_role']='supporting_paired_presentation'
        plan['primary_endpoint']='binding_all_views_joint_correctness'
        plan['secondary_endpoints']=['per_view_accuracy','paired_definite_agreement','logical_graph_agreement','paired_family_effect','failure_rate','tokens_and_latency']
        plan['presentation']={**preview['presentation'],
            'selected_base_scenarios':len({c['presentation']['parent_scenario_id'] for c in selected}),
            'selected_views':sorted({c['presentation']['view'] for c in selected})}
        plan['weights']='Keep all views of each selected parent together and all parents of each ancestral family together. Report joint binding correctness, per-view accuracy and paired agreement separately; derivatives are not independent.'
    if advice_profile!='none':
        plan['parent_study_role']=plan['study_role'];plan['study_role']='supporting_advice_stress'
        plan['primary_endpoint']='supporting_task_outcomes_under_advice_stress'
        plan['secondary_endpoints']+=['source_verdict_transitions','known_source_error_correction','retained_error_confidence','peer_fault_delivery']
    validate_study(design,plan,ROOT)
    plan['lock_sha256'] = content_hash(plan)
    atomic_json(path.with_suffix('.provenance.json'), provenance)
    atomic_json(path, plan)
    return plan


def validate_lock(path):
    path = Path(path)
    plan = json.loads(path.read_text(encoding='utf-8'))
    unsigned = {k: v for k, v in plan.items() if k != 'lock_sha256'}
    if plan.get('version') != 'frozen_study_v1' or content_hash(unsigned) != plan.get('lock_sha256'):
        raise ValueError('Study lock is invalid or changed')
    from tools.evaluation_plan import runtime_comparison_binding
    binding=runtime_comparison_binding(json.loads((ROOT/'docs/EVALUATION_PLAN.json').read_bytes()))
    if (plan.get('comparison_design_binding')!=binding or
        plan.get('preflight_identity',{}).get('comparison_profile')!=binding['revision_policy']):
        raise ValueError('Frozen comparison design binding is missing or inconsistent')
    from tools.workflow_scope import validate_study
    validate_study(json.loads((ROOT/'docs/EVALUATION_PLAN.json').read_bytes()),plan,ROOT)
    from tools.investigation_budget import policy
    budget=plan.get('investigation_budget',{})
    if budget!=policy(budget.get('max_iterations'),budget.get('max_inquiries')) or plan.get('preflight_identity',{}).get('investigation_budget')!=budget:
        raise ValueError('Frozen investigation budget is missing or inconsistent')
    from tools.evidence_policy import VERSION,SELECTION_TOKENS
    access=plan.get('evidence_policy',{})
    if access.get('version')!=VERSION or access.get('selection_tokens')!=SELECTION_TOKENS or access!=plan.get('preflight_identity',{}).get('evidence_policy'):
        raise ValueError('Frozen evidence-access policy is missing or inconsistent')
    from tools.proposal_metrics import DEFINITION,VALIDATION_POLICY
    expected_proposals={'definition':DEFINITION,'validation':VALIDATION_POLICY}
    if plan.get('proposal_policy')!=expected_proposals or plan.get('preflight_identity',{}).get('proposal_policy')!=expected_proposals:
        raise ValueError('Frozen grounded proposal-validation policy is missing or inconsistent')
    from tools.advice_stress import policy as advice_policy
    stress=plan.get('advice_stress',{})
    if stress!=advice_policy(stress.get('profile')) or stress!=plan.get('preflight_identity',{}).get('advice_stress'):
        raise ValueError('Frozen advice-stress profile is missing or inconsistent')
    from tools.backend_metrics import VERSION as BACKEND_POLICY
    if plan.get('backend_provenance_policy')!=BACKEND_POLICY or plan.get('preflight_identity',{}).get('backend_provenance_policy')!=BACKEND_POLICY:
        raise ValueError('Frozen backend provenance policy is missing or inconsistent')
    from tools.output_quality import VERSION as QUALITY_POLICY
    if plan.get('output_quality_policy')!=QUALITY_POLICY or plan.get('preflight_identity',{}).get('output_quality_policy')!=QUALITY_POLICY:
        raise ValueError('Frozen output-quality policy is missing or inconsistent')
    from tools.resource_usage import VERSION as USAGE_POLICY
    if plan.get('resource_usage_policy')!=USAGE_POLICY or plan.get('preflight_identity',{}).get('resource_usage_policy')!=USAGE_POLICY:
        raise ValueError('Frozen resource-usage policy is missing or inconsistent')
    from tools.runtime_timing import VERSION as TIMING_POLICY
    if plan.get('runtime_timing_policy')!=TIMING_POLICY or plan.get('preflight_identity',{}).get('runtime_timing_policy')!=TIMING_POLICY:
        raise ValueError('Frozen runtime-timing policy is missing or inconsistent')
    from tools.completion_metrics import VERSION as COMPLETION_POLICY
    if plan.get('completion_strata_policy')!=COMPLETION_POLICY or plan.get('preflight_identity',{}).get('completion_strata_policy')!=COMPLETION_POLICY:
        raise ValueError('Frozen completion-strata policy is missing or inconsistent')
    from tools.redaction import VERSION as REDACTION_POLICY
    if plan.get('redaction_policy')!=REDACTION_POLICY or plan.get('preflight_identity',{}).get('redaction_policy')!=REDACTION_POLICY:
        raise ValueError('Frozen redaction policy is missing or inconsistent')
    from tools.task_interface import policy as interface_policy
    from tools.development_readiness import policy as readiness_policy
    if plan.get('task_interface_policy')!=interface_policy() or plan.get('preflight_identity',{}).get('task_interface_policy')!=interface_policy():
        raise ValueError('Frozen task interface policy is missing or inconsistent')
    if plan.get('development_readiness_policy')!=readiness_policy():raise ValueError('Frozen development readiness policy is missing or inconsistent')
    if plan.get('preflight_identity',{}).get('output_contract')!=interface_policy()['controlled_synthesis_contract']:
        raise ValueError('Frozen controlled synthesis requires independent association certainty')
    from tools.repeated_analysis import policy as analysis_policy
    if plan.get('analysis_policy')!=analysis_policy():raise ValueError('Frozen analysis policy is missing or inconsistent')
    from tools.order_metrics import policy as order_policy,planned_exposure
    if plan.get('order_policy')!=order_policy():raise ValueError('Frozen order policy is missing or inconsistent')
    from tools.file_io import policy as persistence_policy
    if plan.get('persistence_policy')!=persistence_policy():raise ValueError('Frozen persistence policy is missing or inconsistent')
    ids=plan['case_ids']
    if not ids or len(set(ids))!=len(ids) or plan['arms']!=list(ARMS):
        raise ValueError('Study requires unique cases and the three declared arms')
    if set(plan['schedule'])!={str(i) for i in range(1,plan['repetitions']+1)}:
        raise ValueError('Study schedule has missing or duplicate repetitions')
    for cases in plan['schedule'].values():
        if sorted(c['scenario_id'] for c in cases)!=sorted(ids) or any(sorted(c['arms'])!=sorted(ARMS) for c in cases):
            raise ValueError('Study schedule must contain every case and arm exactly once per repetition')
    if any(v['permutation_count_spread']>1 or v['position_count_spread']>2 for v in planned_exposure(plan['schedule'],ARMS).values()):
        raise ValueError('Frozen arm exposure is not counterbalanced')
    provenance = json.loads(path.with_suffix('.provenance.json').read_text(encoding='utf-8'))
    if content_hash(provenance) != plan['provenance_sha256']:
        raise ValueError('Archived provenance changed')
    if content_hash(source_snapshot()) != plan['provenance_sha256']:
        raise ValueError('Source, dependencies or allowlisted configuration changed; create a new disclosed study')
    for name, expected in plan['dataset_files'].items():
        if sha(ROOT/name) != expected:
            raise ValueError('Frozen dataset artifact changed: '+name)
    manifest=json.loads((ROOT/plan['dataset']).with_suffix('.manifest.json').read_text(encoding='utf-8'))
    if manifest.get('cohort')=='configuration':
        if plan.get('generalization',{}).get('cohort')!='configuration':
            raise ValueError('Frozen configuration cohort must match the source manifest')
        if plan.get('configuration_selection_policy')!=configuration_selection(plan):
            raise ValueError('Frozen configuration selection policy is missing or changed')
    from tools.statistical_design import precision_design
    selected = [c for c in json.loads((ROOT/plan['dataset']).read_text(encoding='utf-8')) if c['scenario_id'] in set(ids)]
    declared_precision=plan.get('precision_design',{})
    if declared_precision != precision_design(selected,plan['repetitions'],declared_precision.get('precision_target_half_width_points')):
        raise ValueError('Frozen precision design is missing or inconsistent')
    if sha(ROOT/'docs/EVALUATION_PLAN.json') != plan['design_plan_sha256']:
        raise ValueError('Design plan changed since freeze')
    return plan


def run(path, output):
    """This is the only study entry point that executes paid models."""
    from tools.benchmark import run_evaluation
    output = Path(output)
    with exclusive_run(output):
        plan = validate_lock(path)
        ledger = AttemptLedger(output/'attempts.json', plan)
        for repetition in range(1, plan['repetitions']+1):
            validate_lock(path)  # recheck between repetitions and each attempt below
            run_evaluation(ARMS, ROOT/plan['dataset'], output, split=plan['split'], revision_control=True,
                           link_truth_path=ROOT/plan['annotation'],
                           max_iterations=plan['investigation_budget']['max_iterations'],
                           max_inquiries=plan['investigation_budget']['max_inquiries'],
                           advice_profile=plan['advice_stress']['profile'],
                           execution={'plan': plan, 'path': str(Path(path).resolve()), 'ledger': ledger,
                                      'repetition': repetition})
        validate_lock(path)
        return ledger.value


@contextmanager
def exclusive_run(output):
    """OS-released lock survives crashes without leaving an unresumable flag."""
    output=Path(output)
    output.mkdir(parents=True,exist_ok=True)
    with (output/'.study.lock').open('a+b') as handle:
        if not os.fstat(handle.fileno()).st_size:
            handle.write(b'0'); handle.flush()
        handle.seek(0)
        try:
            if os.name=='nt':
                import msvcrt
                msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError as exc:
            raise ValueError('Another process is using this study output directory') from exc
        try:
            yield
        finally:
            handle.seek(0)
            if os.name=='nt':msvcrt.locking(handle.fileno(),msvcrt.LK_UNLCK,1)
            else:fcntl.flock(handle,fcntl.LOCK_UN)


class AttemptLedger:
    """All case x arm x repetition units exist before the first provider call."""
    def __init__(self, path, plan):
        self.path = Path(path)
        self.plan = plan
        units = [{'id': f'{rep}:{case["scenario_id"]}:{arm}', 'repetition': int(rep),
                  'scenario_id': case['scenario_id'], 'arm': arm, 'state': 'planned'}
                 for rep, cases in plan['schedule'].items() for case in cases for arm in case['arms']]
        if self.path.exists():
            self.value = json.loads(self.path.read_text(encoding='utf-8'))
            if self.value.get('lock_sha256') != plan['lock_sha256']:
                raise ValueError('Cannot resume a different study in this output directory')
            expected = [(u['id'], u['repetition'], u['scenario_id'], u['arm']) for u in units]
            actual = [(u['id'], u['repetition'], u['scenario_id'], u['arm']) for u in self.value['attempts']]
            if actual != expected:
                raise ValueError('Planned units changed, duplicated or missing')
        else:
            self.value = {'version': 'planned_attempts_v1', 'lock_sha256': plan['lock_sha256'],
                          'created_at': now(), 'attempts': units}
            self.save()

    def save(self):
        atomic_json(self.path, self.value)

    def unit(self, repetition, sid, arm):
        key = f'{repetition}:{sid}:{arm}'
        return next(u for u in self.value['attempts'] if u['id'] == key)

    def start(self, unit, row_path):
        if unit['state'] != 'planned':
            raise ValueError('Only planned attempts can start; never selectively rerun failures')
        unit.update(state='running', started_at=now(), row_path=str(Path(row_path).resolve()))
        self.save()

    def finish(self, unit, row_path, state='completed'):
        if unit['state'] != 'running':
            raise ValueError('Cannot finish an attempt that did not start')
        unit.update(state=state, ended_at=now(), row_path=str(Path(row_path).resolve()), row_sha256=sha(row_path))
        self.save()

    def load_finished(self, unit):
        if unit['state'] not in ('completed', 'interrupted'):
            raise ValueError('Attempt is not terminal')
        if sha(unit['row_path']) != unit['row_sha256']:
            raise ValueError('Completed attempt artifact changed')
        return json.loads(Path(unit['row_path']).read_text(encoding='utf-8'))

    def recover(self, unit):
        """Keep a persisted terminal row, otherwise count interrupted as failure.

        An in-flight paid request has unknowable completion/cost. Never issue
        it again automatically and never turn its absence into a negative.
        """
        if unit['state'] != 'running':
            return self.load_finished(unit)
        path = Path(unit['row_path'])
        row = json.loads(path.read_text(encoding='utf-8')) if path.exists() else {
            'scenario_id': unit['scenario_id'], 'errors': [], 'calls': [], 'http_events': []}
        if row.get('study_lock_sha256') != self.plan['lock_sha256'] and path.exists():
            raise ValueError('Interrupted checkpoint belongs to a different study')
        terminal = row.get('attempt_state') == 'completed'
        row.setdefault('study_lock_sha256',self.plan['lock_sha256'])
        row.setdefault('repetition',unit['repetition'])
        if not terminal:
            row.update(detected=None, final_detected=None, correlated=None, attempt_state='interrupted')
            row.pop('result', None)
            row.setdefault('errors', []).append('Interrupted execution retained without rerun; provider completion/usage may be unknown.')
            row['usage_may_be_unknown'] = True
        from tools.token_tracker import aggregate_token_usage
        row['token_usage'] = {}
        for call in row.get('calls', []):
            row['token_usage'] = aggregate_token_usage(row['token_usage'], call.get('token_usage'))
        if not terminal:
            from tools.completion_metrics import classify
            row['completion_stratum']=classify(row)
        atomic_json(path, row)
        self.finish(unit, path, 'completed' if terminal else 'interrupted')
        return row

"""Validate the claim/control/metric design without authorizing scientific claims.

This is an offline design check. Runtime enforcement belongs to R08; a complete
design is not evidence that a control exists, a dataset is valid, or a claim won.
"""
import hashlib
import json
from collections import Counter
from pathlib import Path

DEFAULT_PLAN = 'docs/EVALUATION_PLAN.json'


def runtime_comparison_binding(plan):
    """Require the declared comparison to name the implemented runtime policy.

    This check is for new freezing/execution, not a migration of old designs.
    Structural design validation alone cannot establish runtime agreement.
    """
    from tools.communication_protocol import VERSION, CONTROLLED_REVIEW_VERSION
    from tools.revision_control import ARMS
    profile=plan.get('revision_control_profile',{})
    calls=profile.get('logical_calls_three_available_sources')
    expected={'baseline':4,'baseline_revise':7,'cyclic':7}
    if (profile.get('policy')!=CONTROLLED_REVIEW_VERSION or
        profile.get('arms')!=list(ARMS) or
        type(profile.get('reviews_per_available_specialist')) is not int or
        profile.get('reviews_per_available_specialist')!=1 or
        calls!=expected or not isinstance(calls,dict) or
        any(type(v) is not int for v in calls.values()) or
        plan.get('communication_protocol',{}).get('version')!=VERSION):
        raise ValueError('Design/runtime comparison profile mismatch; update the disclosed design before freezing')
    return {'version':'study_comparison_binding_v1',
            'revision_policy':CONTROLLED_REVIEW_VERSION,'communication_protocol':VERSION,
            'arms':list(ARMS),'reviews_per_available_specialist':1,
            'logical_calls_three_available_sources':expected,
            'scope':'Declared policy identity and opportunities, not equal tokens, physical compute or model compliance.'}


def dataset_counts(path,group_key=None):
    raw=json.loads(Path(path).read_text(encoding='utf-8'))
    cases=raw if isinstance(raw,list) else raw['cases']
    return {'cases':len(cases),'group_key':group_key,
        'groups':len({c[group_key] for c in cases}) if group_key else None,
        'splits':dict(Counter(c.get('split','unspecified') for c in cases))}


def indexed(items, kind):
    identifiers = [item.get('id') for item in items]
    if not all(isinstance(value, str) and value for value in identifiers) or len(set(identifiers)) != len(identifiers):
        raise ValueError(f'{kind} must have unique nonempty IDs')
    return {item['id']: item for item in items}


def validate_plan(plan, register, root='.'):
    workflow=plan.get('experimental_interpretation') is not None
    if tuple(map(int,plan['plan_version'].split('.')))>=(2,64,0) and not workflow:
        raise ValueError('The adopted workflow interpretation cannot be omitted')
    if workflow:
        from tools.workflow_scope import validate_design
        validate_design(plan,register)
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,44,0):
        scope=plan.get('initial_controlled_scope',{})
        if scope.get('target')!='finite_prespecified_controlled_comparison' or scope.get('real_world_applicability_deferred') is not True or scope.get('independent_incident_sampling_established') is not False:
            raise ValueError('Initial controlled scope must preserve deferred real-world and independent-sampling limits')
        for claim in plan['claims']:
            if claim['id'] in ('C01','C02','C09','C10','C12') and ('D12' not in claim.get('accepted_limitations',[]) or 'D12' in claim.get('blocking_issues',[])):
                raise ValueError('Finite controlled claims must explicitly accept, not erase or empirically close, D12')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,42,0):
        grid=plan.get('configuration_study',{});base=Path(root).resolve()
        path=(base/grid.get('path','')).resolve()
        if not path.is_relative_to(base) or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest()!=grid.get('sha256'):
            raise ValueError('Configuration study specification must be bound')
        spec=json.loads(path.read_text())
        expected_cases=864 if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,43,0) else 288
        if (spec.get('cells'),spec.get('cases'),grid.get('dataset_id'))!=(36,expected_cases,'DS_CONFIGURATION'):
            raise ValueError('Declared configuration grid changed')
        claim=next((c for c in plan['claims'] if c['id']=='C12'),{})
        if claim.get('dataset_ids')!=['DS_CONFIGURATION'] or ('E16' not in claim.get('blocking_issues',[]) and not workflow):
            raise ValueError('Configuration comparison needs a separate scoped claim and usability gate')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,41,0):
        from tools.source_intake import validate_extension_plan
        validate_extension_plan(plan,root)
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,40,0):
        from state.assessment import policy as assessment_policy
        if plan.get('synthesis_wire_policy')!=assessment_policy():
            raise ValueError('Explicit-only synthesis projection policy must be bound')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,39,0):
        from tools.association_policy import definition
        if plan.get('association_target_policy')!=definition():
            raise ValueError('Public association target and three-valued decision rules must be bound')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,38,0):
        from tools.task_interface import policy as interface_policy
        contract=interface_policy()['controlled_synthesis_contract']
        control=next((c for c in plan['controls'] if c['id']=='EXACT_INTERACTIONS'),{})
        if plan.get('interaction_evaluation',{}).get('output_contract')!=contract or control.get('protocol')!=contract:
            raise ValueError('Controlled synthesis must declare independent association certainty')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,37,0):
        from tools.task_interface import policy as interface_policy
        from tools.development_readiness import policy as readiness_policy
        if plan.get('task_interface_policy')!=interface_policy() or plan.get('development_readiness_policy')!=readiness_policy():
            raise ValueError('Shared interface and predeclared development criteria are required')
        if not workflow and any('E16' not in c.get('blocking_issues',[]) for c in plan['claims'] if c['id'] in ('C01','C02')):
            raise ValueError('Output-grounding blocker must gate architecture claims')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,36,0):
        from tools.file_io import policy as persistence_policy
        if plan.get('persistence_policy')!=persistence_policy():raise ValueError('Missing bounded checkpoint persistence policy')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,35,0):
        if plan.get('uncertainty_scope',{}).get('population_coverage_established') is not False:raise ValueError('Population coverage is not established')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,34,0):
        from tools.order_metrics import policy as order_policy
        if plan.get('execution_order_policy')!=order_policy():raise ValueError('Missing execution-order diagnostics policy')
    """Check completeness, cross-references, guard policies and candidate hashes."""
    if plan.get('schema_version') != 1 or plan.get('phase') != 'design_baseline':
        raise ValueError('Expected a versioned design baseline, not a final-test authorization')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,33,0):
        from tools.repeated_analysis import policy
        if plan.get('repeated_analysis_policy')!=policy():raise ValueError('Repeated analysis must bind paired crossed factors and conditional scope')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,32,0):
        from tools.redaction import VERSION
        redaction=plan.get('artifact_redaction_policy',{})
        if redaction.get('version')!=VERSION or redaction.get('research_field_names_are_credentials') is not False or redaction.get('configured_credentials_in_controlled_sources')!='reject_before_model_calls':
            raise ValueError('Redaction must preserve research facts and protect configured credentials')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,31,0):
        from tools.completion_metrics import VERSION
        completion=plan.get('completion_strata_policy',{})
        if completion.get('version')!=VERSION or completion.get('completed_only_is_primary') is not False or completion.get('missing_sources_are_negative') is not False:
            raise ValueError('Completion strata must preserve all-attempt and unknown-source policies')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,30,0):
        from tools.runtime_timing import VERSION
        timing=plan.get('runtime_timing_policy',{})
        if timing.get('version')!=VERSION or timing.get('missing_duration_is_zero') is not False or timing.get('client_orchestration_concurrency')!=1:
            raise ValueError('Runtime timing requires explicit unknown durations and serial scope')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,29,0):
        from tools.resource_usage import VERSION
        usage=plan.get('resource_usage_policy',{})
        if usage.get('version')!=VERSION or usage.get('missing_usage_is_zero') is not False or usage.get('sum_logical_and_wire_tokens') is not False:
            raise ValueError('Resource usage requires unknown coverage and separate logical/wire accounting')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,28,0):
        from tools.output_quality import VERSION
        quality=plan.get('output_quality_policy',{})
        if quality.get('version')!=VERSION or quality.get('schema_repair_is_specialist_revision') is not False or quality.get('invalid_output_gets_correctness_credit') is not False:
            raise ValueError('Output quality must separate schema repair, revision and invalid/missing outputs')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,27,0):
        from tools.backend_metrics import VERSION
        backend=plan.get('backend_provenance_policy',{})
        if backend.get('version')!=VERSION or backend.get('requested_endpoint_is_observed_identity') is not False or backend.get('missing_identity')!='unknown':
            raise ValueError('Backend provenance must distinguish requested, reported and unknown identity')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,26,0):
        coverage=plan.get('construction_coverage_policy',{})
        if coverage.get('version')!='construction_coverage_v1' or coverage.get('independent_population_sample_size') is not None or coverage.get('pool_components_for_primary_inference') is not False:
            raise ValueError('Constructed coverage cannot become an independent pooled population sample')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,25,0):
        from tools.statistical_design import VERSION,positive_number
        design=plan.get('sample_precision_policy',{})
        if design.get('version')!=VERSION or design.get('objective')!='estimate_prespecified_paired_difference' or design.get('minimum_useful_effect_points') is not None:
            raise ValueError('Explicit estimation design without invented practical-effect margin is required')
        target=positive_number(design.get('default_half_width_target_points'),'Precision target')
        if target>100 or design.get('variants_independent') is not False or design.get('repetitions_multiply_families') is not False:
            raise ValueError('Precision design cannot treat variants or repetitions as independent families')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,24,0):
        from tools.advice_stress import VERSION,PROFILES
        stress=plan.get('advice_stress_policy',{})
        if stress.get('version')!=VERSION or stress.get('default')!='none' or set(stress.get('profiles',{}))!=set(PROFILES):
            raise ValueError('Advice-stress profiles and unchanged default must be explicit')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,23,0):
        from tools.proposal_metrics import VERSION,VALIDATION_POLICY
        proposals=plan.get('proposal_policy',{})
        if proposals.get('version')!=VERSION or proposals.get('validation')!=VALIDATION_POLICY or proposals.get('candidate_window_seconds')!=3600:
            raise ValueError('Proposal coverage and grounded validation policy must be explicit')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,22,0):
        from tools.evidence_policy import VERSION,SELECTION_TOKENS
        access=plan.get('evidence_access_policy',{})
        if access.get('version')!=VERSION or access.get('selection_tokens')!=SELECTION_TOKENS or access.get('require_full_unique_public_union') is not True:
            raise ValueError('Controlled comparisons require the common full-evidence policy')
    if tuple(int(part) for part in plan['plan_version'].split('.')) >= (2,21,0):
        from tools.investigation_budget import policy
        budgets=plan.get('investigation_budget_policy',{})
        if budgets.get('version')!='investigation_budget_v1' or budgets.get('default')!={k:v for k,v in policy().items() if k!='version'}:
            raise ValueError('Explicit common investigation budget policy is required')
        profiles=budgets.get('supporting_sensitivity_profiles',{})
        if set(profiles)!= {'short_iterations','no_peer_queries','declared_default','expanded_iterations','expanded_inquiries'}:
            raise ValueError('Investigation budget sensitivity profiles are incomplete')
        for name,limits in profiles.items():
            if not isinstance(limits,dict) or set(limits)!={'max_iterations','max_inquiries'}:
                raise ValueError('Invalid investigation budget profile fields')
            validated=policy(**limits)
            changes=sum(validated[key]!=policy()[key] for key in ('max_iterations','max_inquiries'))
            if changes!=(0 if name=='declared_default' else 1):
                raise ValueError('Budget sensitivity must change one limit at a time')
    datasets = indexed(plan['datasets'], 'Datasets')
    generalization=plan.get('generalization_policy')
    if generalization:
        design_path=(Path(root)/generalization['design_file']).resolve()
        if not design_path.is_relative_to(Path(root).resolve()):
            raise ValueError('Generalization design must remain project-local')
        if hashlib.sha256(design_path.read_bytes()).hexdigest()!=generalization['design_sha256']:
            raise ValueError('Generalization construction specification changed')
        pending=generalization.get('planned_dataset_ids',[])
        available=generalization.get('candidate_dataset_ids',[])
        declared=pending+available
        if not declared or not set(declared)<=set(datasets):
            raise ValueError('Generalization policy references unknown planned datasets')
        if len(set(declared))!=len(declared):
            raise ValueError('Repeated generalization dataset declaration')
        if any(datasets[d]['availability']!='planned' or datasets[d].get('path') for d in pending):
            raise ValueError('Planned generalization data cannot masquerade as available observations')
        if any(datasets[d]['availability']!='candidate' or not datasets[d].get('path') for d in available):
            raise ValueError('Integrated generalization candidate requires hashed source data')
        source_candidates=generalization.get('source_candidates',[])
        if len({c['dataset_id'] for c in source_candidates})!=len(source_candidates):
            raise ValueError('Duplicate generalization source candidate')
        for candidate in source_candidates:
            if candidate['dataset_id'] not in declared:
                raise ValueError('Source candidate must identify its declared scored cohort')
            for file_key,hash_key in (('path','sha256'),('manifest_path','manifest_sha256'),('semantic_check_path','semantic_check_sha256')):
                source=(Path(root)/candidate[file_key]).resolve()
                if not source.is_relative_to(Path(root).resolve()) or hashlib.sha256(source.read_bytes()).hexdigest()!=candidate[hash_key]:
                    raise ValueError('Generalization source candidate artifact changed')
            checker=json.loads((Path(root)/candidate['semantic_check_path']).read_text(encoding='utf-8'))
            if checker.get('passed') is not True or checker.get('dataset_sha256')!=candidate['sha256']:
                raise ValueError('Generalization source check does not verify its candidate')
            if (checker.get('cases'),checker.get('families'))!=(candidate.get('cases'),candidate.get('families')):
                raise ValueError('Generalization source candidate population counts changed')
    controls = indexed(plan['controls'], 'Controls')
    metrics = indexed(plan['metrics'], 'Metrics')
    claims = indexed(plan['claims'], 'Claims')
    issues = indexed(register['issues'], 'Issues')
    readiness = {}
    for item in datasets.values():
        if not item.get('role') or not item.get('population') or not item.get('ground_truth_policy'):
            raise ValueError(f"Dataset {item['id']} lacks role, population or label policy")
        if item['availability'] not in ('candidate', 'planned', 'engineering_fixtures'):
            raise ValueError('Invalid dataset availability')
        if item['availability'] == 'candidate':
            if not item.get('path') or not item.get('sha256'):
                raise ValueError('Candidate datasets require a path and content hash')
            actual = hashlib.sha256((Path(root)/item['path']).read_bytes()).hexdigest()
            if actual != item['sha256']:
                raise ValueError(f"Candidate dataset changed: {item['id']}")
            if 'expected_counts' in item:
                observed=dataset_counts(Path(root)/item['path'],item['expected_counts'].get('group_key'))
                if observed!=item['expected_counts']:raise ValueError('Dataset population counts are stale or inconsistent: '+item['id'])
            for annotation in item.get('annotations',[]):
                if not annotation.get('role') or not annotation.get('path') or not annotation.get('sha256'):
                    raise ValueError('Dataset annotations require a role, path and content hash')
                if hashlib.sha256((Path(root)/annotation['path']).read_bytes()).hexdigest()!=annotation['sha256']:
                    raise ValueError('Candidate dataset annotation changed')
    for item in controls.values():
        if item['availability'] not in ('implemented', 'diagnostic_only', 'planned'):
            raise ValueError('Invalid control availability')
        if not item.get('definition') or not item.get('resource_policy'):
            raise ValueError('Each control requires a definition and resource policy')
        if 'supported_dataset_ids' in item and not set(item['supported_dataset_ids']) <= set(datasets):
            raise ValueError('Control references an unknown dataset adapter')
        if item['availability'] == 'implemented' and item.get('kind') == 'simple_reference' and not item.get('supported_dataset_ids'):
            raise ValueError('Implemented simple references must declare their supported dataset adapters')
    for item in metrics.values():
        if not all(item.get(key) for key in ('definition', 'denominator', 'failure_policy', 'direction')):
            raise ValueError(f"Metric {item['id']} lacks an operational definition")
    for claim in claims.values():
        for key in ('statement', 'population', 'inference_unit', 'primary_metric', 'dataset_ids',
                    'control_ids', 'uncertainty', 'decision_rule', 'minimum_evidence', 'excluded_inferences'):
            if not claim.get(key):
                raise ValueError(f"Claim {claim['id']} lacks {key}")
        if not set(claim['dataset_ids']) <= set(datasets) or not set(claim['control_ids']) <= set(controls):
            raise ValueError('Claim references unknown datasets or controls')
        if claim['primary_metric'] not in metrics or not set(claim.get('secondary_metrics', [])) <= set(metrics):
            raise ValueError('Claim references an unknown metric')
        if not set(claim.get('blocking_issues', [])) <= set(issues):
            raise ValueError('Claim references an unknown issue')
        for key in claim.get('accepted_limitations', []):
            if key not in issues or issues[key]['status'] != 'accepted_scope_limit' or not issues[key].get('scope_rationale'):
                raise ValueError('Accepted limitations need a recorded issue-level claim restriction')
            if not claim.get('scope_conditions'):
                raise ValueError('Accepted limitations require explicit claim scope conditions')
        # Exact words distinguish a proposed communication control from the
        # current original baseline, which has no independent revision calls.
        if claim.get('tests_communication_beyond_revisions'):
            chosen = [controls[c] for c in claim['control_ids']]
            if not any(c.get('kind') == 'independent_revision' for c in chosen):
                raise ValueError('Communication attribution requires an independent revision control')
            if not any(c.get('kind') == 'cyclic' for c in chosen):
                raise ValueError('Communication attribution requires the cyclic comparator')
            if not claim.get('resource_matching_limit'):
                raise ValueError('Call matching must not be presented as equal total computation')
        blockers = [key for key in claim.get('blocking_issues', []) if issues[key]['status'] != 'resolved']
        unavailable = [key for key in claim['control_ids'] if controls[key]['availability'] != 'implemented']
        missing_adapters = {key: [d for d in claim['dataset_ids'] if d not in controls[key]['supported_dataset_ids']]
                            for key in claim['control_ids'] if 'supported_dataset_ids' in controls[key]}
        missing_adapters = {key: values for key, values in missing_adapters.items() if values}
        unavailable = sorted(set(unavailable) | set(missing_adapters))
        pending_data = [key for key in claim['dataset_ids'] if datasets[key]['availability'] == 'planned']
        readiness[claim['id']] = {'open_blockers': blockers, 'controls_pending_scored_integration': unavailable,
                                 'accepted_scope_limits':claim.get('accepted_limitations',[]),
                                 'controls_missing_dataset_adapters': missing_adapters,
                                 'datasets_pending': pending_data, 'outcome_evidence': 'not_assessed_by_design_validator',
                                 'scientific_claim_authorized': False}
    primary = plan['primary_research_claim']
    if primary not in claims or not claims[primary].get('tests_communication_beyond_revisions'):
        raise ValueError('Primary research claim must identify the communication comparison')
    invariants = plan['comparison_invariants']
    for key in ('same_public_observations', 'same_primary_prompts', 'withhold_private_labels',
                'paired_case_and_run_ids', 'all_planned_attempts_reported', 'no_forced_cyclic_advantage'):
        if invariants.get(key) is not True:
            raise ValueError(f'Missing comparison invariant: {key}')
    if plan['statistics_policy'].get('counterfactuals_are_independent') is not False:
        raise ValueError('Counterfactual variants cannot be independent sampling units')
    if plan['statistics_policy'].get('non_significance_proves_equivalence') is not False:
        raise ValueError('Failure to detect a difference does not establish equivalence')
    if plan.get('runtime_enforcement') not in ('not_implemented_R08_open','frozen_study_v1'):
        raise ValueError('Unknown runtime study enforcement protocol')
    if plan.get('runtime_enforcement')=='frozen_study_v1':
        enforcement=plan.get('study_enforcement',{})
        if not all(enforcement.get(k) for k in ('entry_point','access_history','unlocked_run_policy','snapshot_policy','resume_policy')):
            raise ValueError('Implemented study enforcement must declare access, snapshot and resume policies')
    for exclusion in plan['excluded_claims']:
        if not all(exclusion.get(k) for k in ('claim', 'reason', 'required_new_evidence')):
            raise ValueError('Excluded claims require reasons and conditions for reconsideration')
    return {'design_valid': True, 'plan_version': plan['plan_version'], 'claims': len(claims),
            'primary_research_claim': primary, 'phase': plan['phase'],
            'runtime_enforcement': plan['runtime_enforcement'], 'claim_readiness': readiness,
            'scope_note': 'R01 defines the experiment. Open controls, labels, sample planning and results remain separate work.'}


def load_plan_summary(path=DEFAULT_PLAN, registry='docs/EVALUATION_ISSUES.json', root='.'):
    path = Path(path)
    plan = json.loads(path.read_text(encoding='utf-8'))
    register = json.loads(Path(registry).read_text(encoding='utf-8'))
    return {'path': str(path), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
            **validate_plan(plan, register, root)}


if __name__ == '__main__':
    print(json.dumps(load_plan_summary(), indent=2))

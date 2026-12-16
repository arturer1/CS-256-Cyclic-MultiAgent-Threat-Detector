"""Prospectively declared all-attempt workflow interpretation; no model oracle."""
import hashlib
import json
from pathlib import Path

VERSION='all_attempt_workflow_v1'
CLAIMS=('C01','C02','C09','C10','C11','C12')


def policy():
    return {'version':VERSION,'estimand':'end_to_end_all_attempt_workflow_correctness',
        'primary_contrast':'cyclic_minus_baseline_revise',
        'baseline_contrast_role':'supporting_descriptive',
        'known_truth_failure_credit':0,'abstention_is_negative':False,
        'intentional_insufficiency':'Correct explicit insufficiency on declared unanswerable targets remains correct under the separate state endpoint.',
        'failure_inclusion':'Keep every planned case/arm/repetition, including wrong answers, abstentions, schema/transport/context failures, interrupted and unstarted units. No completed-only primary score.',
        'realized_completion_and_repairs':'Outcomes of the workflow, not criteria for removing rows or choosing a rerun.',
        'historical_development_gate':'Retain development_readiness_v2 and all failed assessments as diagnostics; no minimum definite-answer, accuracy or completion rate is an inclusion/continuation gate for this workflow study.',
        'validity_requirements':'Frozen source/task/score identity and shared scheduled opportunity remain required. Protocol/source mismatches invalidate intended attribution, not the obligation to retain/report those attempts.',
        'resources':'Report known-only usage/cost with coverage; no missing-as-zero imputation or complete cost contrast with incomplete coverage.',
        'timing':'Observed serial workflow timing includes local overhead, delays and retries. Host/serving disruptions limit attribution; no pure model speed or deployment throughput claim.',
        'inference':'Signed finite-panel difference with paired family/run uncertainty and negative controls; failures/abstentions are part of the estimand. No isolated reasoning-quality, universal communication benefit or equal-physical-compute claim.',
        'stopping':'Fixed prospective panel and repetitions. No accuracy-dependent stopping, selective reruns or final-result-driven extension.',
        'scientific_or_paid_execution_authorized':False}


def validate_design(plan, register):
    if plan.get('experimental_interpretation')!=policy():
        raise ValueError('All-attempt workflow interpretation must retain every failure and its scope')
    decision=plan.get('workflow_scope_decision',{})
    if (decision.get('source')!='explicit_user_instruction' or not decision.get('instruction') or
        decision.get('development_gate_disposition')!='failed_preserved_diagnostic_only'):
        raise ValueError('Workflow interpretation requires the recorded user research decision')
    issue=next(i for i in register['issues'] if i['id']=='E16')
    if issue['status']!='accepted_scope_limit' or not issue.get('scope_rationale'):
        raise ValueError('Workflow interpretation must preserve E16 as an explicit accepted limitation')
    for claim in plan['claims']:
        if claim['id'] not in CLAIMS:continue
        if (claim.get('estimand')!=policy()['estimand'] or
            'E16' not in claim.get('accepted_limitations',[]) or 'E16' in claim.get('blocking_issues',[])):
            raise ValueError('Workflow claims must retain E16 scope without claiming the old gate passed')
    selection=plan.get('workflow_study_selection',{})
    ids=selection.get('component_ids',[])
    known={d['id'] for d in plan['datasets']}
    if (not ids or len(ids)!=len(set(ids)) or 'DS_CONTROLLED' not in ids or
        not set(ids)<=known or type(selection.get('repetitions')) is not int or selection['repetitions']<3 or
        selection.get('split')!='test' or selection.get('case_selection')!='every_test_case_per_selected_component'):
        raise ValueError('Workflow final panels and repetitions must be explicitly prespecified')


def binding(design):
    value=design.get('experimental_interpretation')
    if value is None:
        if tuple(map(int,design['plan_version'].split('.')))>=(2,64,0):
            raise ValueError('The adopted workflow interpretation cannot be omitted')
        return None  # Historical designs retain their old interpretation.
    if value!=policy():raise ValueError('Workflow policy changed without a declared design')
    selected=design['workflow_study_selection']
    return {'interpretation':policy(),
        'selection_sha256':hashlib.sha256(json.dumps(selected,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
        'legacy_development_gate_role':'diagnostic_only; historical failures remain failed'}


def validate_study(design, study, root):
    """Bind interpretation on every lock; enforce prespecified final selection."""
    expected=binding(design)
    if study.get('workflow_scope_binding')!=expected:
        raise ValueError('Frozen workflow interpretation/selection binding is missing or inconsistent')
    if expected is None or study['stage']!='final':return
    selection=design['workflow_study_selection']
    base=Path(root).resolve()
    dataset=(base/study['dataset']).resolve()
    components=[d for d in design['datasets'] if d.get('path') and (base/d['path']).resolve()==dataset]
    if not components or components[0]['id'] not in selection['component_ids']:
        raise ValueError('Final workflow component is outside the prespecified study')
    if any(study.get(k)!=selection[k] for k in ('repetitions','seed','split')):
        raise ValueError('Final workflow repetitions/order seed/split differ from the prespecified study')
    if study.get('advice_stress',{}).get('profile')!='none':
        raise ValueError('Advice-stress studies are outside the declared final workflow comparison')
    if (study['investigation_budget']['max_iterations']!=selection['max_iterations'] or
        study['investigation_budget']['max_inquiries']!=selection['max_inquiries'] or
        study['precision_design']['precision_target_half_width_points']!=selection['precision_target_half_width_points'] or
        study['configuration']!=selection['configuration']):
        raise ValueError('Final workflow model/budgets/precision settings differ from the prespecified study')
    cases=json.loads(dataset.read_text(encoding='utf-8'))
    required={c['scenario_id'] for c in cases if c['split']==selection['split']}
    if set(study['case_ids'])!=required:
        raise ValueError('Final workflow study must retain every prespecified test case')

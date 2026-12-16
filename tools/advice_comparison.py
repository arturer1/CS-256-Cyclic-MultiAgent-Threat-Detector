"""Read-only paired task outcomes across saved advice profiles."""
import copy
import hashlib
import json
from pathlib import Path
from state.label_ontology import EndpointLabel
from tools.decision_metrics import ontology_decision
from tools.advice_stress import policy,summarize

ARMS=('baseline','baseline_revise','cyclic')


def read_run(directory):
    directory=Path(directory);identity=json.loads((directory/'evaluation_identity.json').read_text(encoding='utf-8'))
    if set(identity['architectures'])!=set(ARMS):raise ValueError('Advice comparison requires the three-arm profile')
    if identity.get('advice_stress')!=policy(identity.get('advice_stress',{}).get('profile')):
        raise ValueError('Missing or inconsistent advice-stress identity')
    source=Path(identity['dataset_path']);raw=source.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=identity['source_file_sha256']:raise ValueError('Source dataset changed since run')
    cases={c['scenario_id']:c for c in json.loads(raw)};rows={};settings=None
    for arm in ARMS:
        summary=json.loads((directory/arm/'summary.json').read_text(encoding='utf-8'))
        if summary['evaluation_identity']!=identity:raise ValueError('Mixed run identities in advice report')
        current={k:summary[k] for k in ('provider','model','token_policy','provider_routing','prompt_hash','analysis_code_hash')}
        if settings is None:settings=current
        if current!=settings:raise ValueError('Arm source/model/request settings differ')
        selected={}
        for path in sorted((directory/arm).glob('*.json')):
            if not path.stem.isdigit():continue
            row=json.loads(path.read_text(encoding='utf-8'));sid=row['scenario_id']
            if sid in selected or sid not in cases:raise ValueError('Duplicate or unknown advice-report case')
            if row.get('evaluation_identity',identity)!=identity:raise ValueError('Scenario belongs to another experiment')
            if row.get('repetition',identity.get('repetition'))!=identity.get('repetition'):
                raise ValueError('Scenario belongs to another repetition')
            case=cases[sid]
            for key in ('ground_truth_malicious','ground_truth_correlated','evaluation_labels'):
                if key in row and row[key]!=case[key]:raise ValueError('Private scoring annotations differ from source')
                row.setdefault(key,copy.deepcopy(case[key]))
            row.setdefault('dataset_annotations',{k:case[k] for k in ('family_id','scenario_type','split','variant')})
            domains={e['task_type'].removesuffix('_analysis'):e['is_malicious'] for e in case['events'] if isinstance(e.get('is_malicious'),bool)}
            if row.get('domain_ground_truth',domains)!=domains:raise ValueError('Declared source-domain truth differs from dataset')
            row.setdefault('domain_ground_truth',domains)
            row.setdefault('correlated',None);row.setdefault('final_detected',None)
            selected[sid]=row
        actual_hash=hashlib.sha256(json.dumps(sorted(selected),sort_keys=True).encode()).hexdigest()
        if len(selected)!=identity['selected_cases'] or actual_hash!=identity['selected_ids_sha256']:
            raise ValueError('Advice report requires every planned case, including failed/interrupted attempts')
        rows[arm]=selected
    if any(set(rows[arm])!=set(rows[ARMS[0]]) for arm in ARMS):raise ValueError('Advice arms have different planned cases')
    return identity,rows,settings


def compare(reference,faults):
    left,a,settings=read_run(reference);right,b,other=read_run(faults)
    if left['advice_stress']['profile']!='none' or right['advice_stress']['profile']=='none':
        raise ValueError('Reference must use none and the stress run must use a nondefault advice profile')
    fields=('suite','protocol','component_id','source_file_sha256','selected_ids_sha256','split','output_contract',
        'comparison_profile','repetition','investigation_budget','evidence_policy','proposal_policy','design_plan_sha256_at_preflight')
    if any(left.get(k)!=right.get(k) for k in fields) or settings!=other:
        raise ValueError('Advice runs differ in cases, repetition, source, model, instructions or resource policy')
    results={}
    for arm in ARMS:
        if set(a[arm])!=set(b[arm]):raise ValueError('Advice runs have different planned cases')
        table={}
        for endpoint,field in (('threat_activity','final_detected'),('threat_association','correlated')):
            counts=dict(planned_pairs=len(a[arm]),in_scope_pairs=0,reference_correct=0,stress_correct=0,
                retained_correct=0,correctness_lost=0,correctness_gained=0,both_incorrect_or_unanswered=0)
            for sid,row in a[arm].items():
                label=EndpointLabel.model_validate(row['evaluation_labels']['endpoints'][endpoint])
                if label.answerability=='out_of_scope':continue
                def correct(value):
                    answer=ontology_decision(value,field)
                    return answer.execution in ('complete','partial') and answer.prediction==label.observable_target
                x,y=correct(row),correct(b[arm][sid]);counts['in_scope_pairs']+=1
                counts['reference_correct']+=x;counts['stress_correct']+=y
                counts['retained_correct']+=x and y;counts['correctness_lost']+=x and not y
                counts['correctness_gained']+=not x and y;counts['both_incorrect_or_unanswered']+=not x and not y
            counts['stress_minus_reference_correctness_points']=100*(counts['stress_correct']-counts['reference_correct'])/counts['in_scope_pairs'] if counts['in_scope_pairs'] else None
            table[endpoint]=counts
        results[arm]={'task_outcome_transitions':table,
            'reference_advice_trace':summarize(list(a[arm].values())),
            'stress_advice_trace':summarize(list(b[arm].values()))}
    return {'version':'paired_advice_outcomes_v1','reference':str(Path(reference).resolve()),'stress':str(Path(faults).resolve()),
        'advice_profile':right['advice_stress'],'shared_cases':left['selected_cases'],'repetition':left.get('repetition'),
        'arms':results,'scope':'Supporting descriptive paired task outcomes and declared-source verdict traces. All planned attempts retained; failures/interruption earn no correctness credit. Gains/losses may reflect stochastic model/provider variation as well as the perturbation. Repeated runs, source-event exposure and unaffected-arm controls are required before interpreting effects. Task correctness does not prove a specific peer claim was noticed or corrected. No pooled C02 score, causal mechanism, natural error frequency, or fabricated interval from a single pair.',
        'real_model_calls':0,'live_tool_calls':0}

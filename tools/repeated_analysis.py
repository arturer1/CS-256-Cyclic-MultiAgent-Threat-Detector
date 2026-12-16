"""Paired finite-panel estimates with crossed family/run resampling."""
import math
import random
from collections import defaultdict

VERSION='crossed_study_analysis_v2'


def policy():
    return {'version':VERSION,'samples':4000,'seed':1931,'interval':'paired_crossed_family_run_percentile_95',
        'stability_configurations':[[1000,1931],[4000,1948],[4000,2028],[16000,1931]],
        'weighting':'Equal family weight within each declared class/state, equal class/state weight, equal planned-run weight.',
        'scope':'Conditional resampling sensitivity under family/run exchangeability. For the fixed observed panel, family resampling measures composition sensitivity. Constructed groups are not independent population samples; three runs do not guarantee coverage or precision. No equivalence or practical-benefit claim.'}


def mean(values):return sum(values)/len(values) if values else None


def paired_matrix(left,right,samples=4000,seed=1931):
    if not left or not left[0] or len(left)!=len(right):raise ValueError('Nonempty paired run/family matrices required')
    r,f=len(left),len(left[0])
    if any(len(row)!=f for row in left+right):raise ValueError('Paired matrix dimensions differ')
    if any(isinstance(v,bool) or not isinstance(v,(int,float)) or not math.isfinite(v) for row in left+right for v in row):raise ValueError('Finite numeric cell scores required')
    if type(samples) is not int or samples<1:raise ValueError('Positive bootstrap count required')
    delta=[[b-a for a,b in zip(x,y)] for x,y in zip(left,right)]
    point=mean([v for row in delta for v in row])
    def sample(mode,seed_offset):
        if (mode in ('crossed','run') and r<2) or (mode in ('crossed','family') and f<2):return None
        rng=random.Random(seed+seed_offset);values=[]
        for _ in range(samples):
            runs=rng.choices(range(r),k=r) if mode in ('crossed','run') else range(r)
            families=rng.choices(range(f),k=f) if mode in ('crossed','family') else range(f)
            values.append(mean([delta[i][j] for i in runs for j in families]))
        values.sort()
        return [values[int((samples-1)*q)] for q in (.025,.975)]
    crossed=sample('crossed',0)
    from tools.statistical_design import hoeffding_half_width
    bounded=hoeffding_half_width(r)
    return {'comparator_mean_percent':mean([v for row in left for v in row]),'cyclic_mean_percent':mean([v for row in right for v in row]),
        'cyclic_minus_comparator_points':point,'runs':r,'family_groups':f,
        'crossed_95_percent_interval_points':crossed,'family_only_95_percent_interval_points':sample('family',1),
        'run_only_95_percent_interval_points':sample('run',2),
        'per_run_effect_points':[mean(row) for row in delta],
        'per_family_effect_points':[mean([row[j] for row in delta]) for j in range(f)],
        'leave_one_run_out_effect_points':[mean([v for i,row in enumerate(delta) if i!=drop for v in row]) for drop in range(r)] if r>1 else None,
        'leave_one_family_out_effect_points':[mean([v for row in delta for j,v in enumerate(row) if j!=drop]) for drop in range(f)] if f>1 else None,
        'degenerate_effect_matrix':len({v for row in delta for v in row})==1,
        'conservative_independent_run_mean_95_bound_points':[max(-100,point-bounded),min(100,point+bounded)],
        'conservative_bound_scope':'Bounded-run planning sensitivity assuming independent run-average effects in [-100,100]; shared service drift/representativeness not established. Not an observed bootstrap interval.',
        'bootstrap_samples':samples if crossed else 0,'bootstrap_seed':seed,
        'scope':policy()['scope']}


def interval_stability(left,right):
    records=[]
    for samples,seed in [[policy()['samples'],policy()['seed']]]+policy()['stability_configurations']:
        result=paired_matrix(left,right,samples=samples,seed=seed)
        records.append({'samples':samples,'seed':seed,'effect_points':result['cyclic_minus_comparator_points'],
            'crossed_interval_points':result['crossed_95_percent_interval_points']})
    intervals=[r['crossed_interval_points'] for r in records if r['crossed_interval_points'] is not None]
    return {'configurations':records,'lower_endpoint_spread_points':max(v[0] for v in intervals)-min(v[0] for v in intervals) if intervals else None,
        'upper_endpoint_spread_points':max(v[1] for v in intervals)-min(v[1] for v in intervals) if intervals else None,
        'scope':'Prespecified Monte Carlo sensitivity only. The primary seed/count is unchanged; no interval is selected for a favorable result. Stability cannot establish sampling coverage, independent groups, service stability or absence of unseen variance.'}


def family_rates(rows,cases,protocol,endpoint='primary',expected_views=None):
    from tools.decision_metrics import decision,ontology_decision
    from state.label_ontology import EndpointLabel
    by_id={r['scenario_id']:r for r in rows}
    if len(by_id)!=len(rows) or set(by_id)!={c['scenario_id'] for c in cases}:raise ValueError('Every planned case needs exactly one row, including missing/error placeholders')
    groups=defaultdict(lambda:defaultdict(list));parents=defaultdict(list)
    for case in cases:
        sid=case['scenario_id'];row=by_id[sid];family=case['family_id']
        if endpoint=='authorization':
            if case['scenario_type']!='authorization':continue
            truth=case['ground_truth_malicious'];value=decision(row,'final_detected')['prediction']
        elif endpoint.startswith('control_'):
            if case['scenario_type']!='controls' or case['ground_truth_correlated'] is not False:continue
            value=decision(row,'correlated')['prediction'];truth='negative_controls'
            wanted={'control_false_link':value is True,'control_correct_rejection':value is False,'control_unanswered':value is None}[endpoint]
            groups[family][truth].append(wanted);continue
        elif protocol=='raw_http_uncertainty_v1':
            truth=EndpointLabel.model_validate(case['evaluation_labels']['endpoints']['threat_association']).observable_target
            if truth=='out_of_scope':continue
            groups[family][truth].append(ontology_decision(row,'correlated').prediction==truth);continue
        else:
            if case['scenario_type']!='binding':continue
            truth=case['ground_truth_correlated'];value=decision(row,'correlated')['prediction']
            if protocol=='raw_http_presentation_v1':
                parents[(family,case['presentation']['parent_scenario_id'])].append((case,value));continue
        if not isinstance(truth,bool):raise ValueError('Binary endpoint requires declared binary truth')
        groups[family][str(truth)].append(isinstance(value,bool) and value is truth)
    if parents:
        for (family,parent),pairs in parents.items():
            views=[c['presentation']['view'] for c,v in pairs]
            if len(views)!=len(set(views)) or set(views)!=set(expected_views or []):raise ValueError('Joint correctness requires every declared unique parent view')
            truths={c['ground_truth_correlated'] for c,v in pairs}
            if len(truths)!=1:raise ValueError('Presentation parent truth differs')
            truth=next(iter(truths));groups[family][str(truth)].append(all(isinstance(v,bool) and v is truth for c,v in pairs))
    if not groups:return None
    expected=({'negative_controls'} if endpoint.startswith('control_') else
              {'supported_positive','supported_negative','insufficient_evidence'} if endpoint=='primary' and protocol=='raw_http_uncertainty_v1' else {'True','False'})
    if any(set(g)!=expected for g in groups.values()):raise ValueError('Each family must contain the declared endpoint classes/states; no silent reweighting')
    return {family:mean([100*sum(values)/len(values) for values in g.values()]) for family,g in sorted(groups.items())}


def summarize_repetitions(plan,cases,results):
    protocol=plan['preflight_identity']['protocol'];runs=list(range(1,plan['repetitions']+1));arms=plan['arms']
    endpoints={}
    for endpoint in ('primary','authorization','control_false_link','control_correct_rejection','control_unanswered'):
        tables={}
        for arm in arms:
            rates=[family_rates(results[r][arm],cases,protocol,endpoint,plan.get('presentation',{}).get('views')) for r in runs]
            if all(v is None for v in rates):continue
            if any(v is None for v in rates):raise ValueError('Endpoint support changed between planned runs')
            families=sorted(rates[0])
            if any(sorted(v)!=families for v in rates):raise ValueError('Family support changed between planned runs')
            tables[arm]={'family_ids':families,'per_run_family_scores':[[v[f] for f in families] for v in rates]}
        if not tables:
            endpoints[endpoint]={'status':'not_assessed_no_declared_stratum'};continue
        if set(tables)!=set(arms):raise ValueError('Endpoint arm support differs')
        if any(t['family_ids']!=next(iter(tables.values()))['family_ids'] for t in tables.values()):raise ValueError('Paired families differ')
        contrasts={}
        for comparator in ('baseline','baseline_revise'):
            if comparator in tables and 'cyclic' in tables:
                contrasts['cyclic_minus_'+comparator]=paired_matrix(tables[comparator]['per_run_family_scores'],tables['cyclic']['per_run_family_scores'],
                    samples=plan['analysis_policy']['samples'],seed=plan['analysis_policy']['seed'])
        endpoints[endpoint]={'status':'scored','arms':tables,'contrasts':contrasts}
    primary=endpoints['primary']['contrasts']['cyclic_minus_baseline_revise']
    for comparator in ('baseline','baseline_revise'):
        endpoints['primary']['contrasts']['cyclic_minus_'+comparator]['interval_simulation_stability']=interval_stability(
            endpoints['primary']['arms'][comparator]['per_run_family_scores'],endpoints['primary']['arms']['cyclic']['per_run_family_scores'])
    interval=primary['crossed_95_percent_interval_points'];target=plan['precision_design']['precision_target_half_width_points']
    return {'version':VERSION,'endpoint_results':endpoints,'primary_contrast':'cyclic_minus_baseline_revise',
        'primary_endpoint':plan['primary_endpoint'],'planned_repetitions':len(runs),'precision_target_half_width_points':target,
        'observed_interval_half_width_points':(interval[1]-interval[0])/2 if interval else None,
        'precision_target_met':(interval[1]-interval[0])/2<=target if interval else None,
        'precision_scope':'Numerical interval-width target, not coverage, power, equivalence or practical usefulness. Degenerate/small-panel intervals require explicit caution.',
        'scope':policy()['scope'],'scientific_claim_authorized':False}

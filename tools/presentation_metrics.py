"""Paired presentation robustness; missing answers are never stable decisions."""
import copy
import random
from collections import defaultdict
from tools.decision_metrics import binary_score,decision
from tools.architecture_metrics import paired_endpoint
from tools.evaluation import available_incident
from tools.link_evaluation import score_links


def _graph(row,case,truth):
    try:
        result=row['result']
        if result.get('output_contract')!='evidence_aware_incident_v1':return None
        incident=available_incident(result)
        if incident.association_answer=='insufficient_evidence':return None
        allowed=set(truth['cases'][row['scenario_id']]['available_evidence_ids'])
        annotation=case['presentation'];inverse=annotation['inverse_identifiers'];edges=set()
        for link in incident.interactions:
            if (not set(link.evidence_ids)<=allowed or not set(link.evidence_ids)<=set(incident.evidence_ids) or
                link.log_evidence_id not in link.evidence_ids or link.log_evidence_id not in annotation['log_alignment']):return None
            host=link.hostname.casefold().rstrip('.')
            edges.add((annotation['log_alignment'][link.log_evidence_id],inverse.get(host,host),
                inverse.get(link.destination_ip,link.destination_ip),inverse.get(link.user_id,link.user_id),inverse.get(link.path,link.path)))
        return edges
    except (ValueError,KeyError,TypeError,AttributeError):return None


def _joint_rate(values):
    rate=lambda n,d:100*n/d if d else None
    positive=[v for v in values if v[0] is True];negative=[v for v in values if v[0] is False]
    p,n=rate(sum(v[1] for v in positive),len(positive)),rate(sum(v[1] for v in negative),len(negative))
    return {'parents':len(values),'all_views_correct_percent':rate(sum(v[1] for v in values),len(values)),
        'positive_parent_joint_correct_percent':p,'negative_parent_joint_correct_percent':n,
        'balanced_joint_correct_percent':(p+n)/2 if p is not None and n is not None else None}


def _view_effect(base,other,prediction='correlated',truth='ground_truth_correlated'):
    effect=paired_endpoint(base,other,prediction,truth,comparator_name='base_view')
    def names(value):
        if isinstance(value,dict):return {k.replace('cyclic','perturbed_view'):names(v) for k,v in value.items()}
        if isinstance(value,list):return [names(v) for v in value]
        return value
    return names(effect)


def summarize(rows,cases,truth):
    actual={r['scenario_id']:r for r in rows};index={c['scenario_id']:c for c in cases}
    if len(actual)!=len(rows) or set(actual)!=set(index):raise ValueError('Presentation analysis requires all planned unique attempts')
    grouped=defaultdict(dict)
    for sid,case in index.items():
        a=case['presentation'];grouped[a['parent_scenario_id']][a['view']]=(actual[sid],case)
    views=sorted({v for group in grouped.values() for v in group})
    if 'base' not in views or any(set(group)!=set(views) for group in grouped.values()):raise ValueError('Presentation analysis requires each planned paired view, including base')
    graph_correct={sid:score_links([row],truth,[sid])['grounded_exact_link_set_accuracy_all_attempts_percent']==100 for sid,row in actual.items()}
    table={};joint=[];joint_binding=[];graph_joint=[];activity_joint=[]
    for view in views:
        base_rows=[];view_rows=[];answered=agreement=both_correct=base_lost=view_gained=graph_answered=graph_agreement=0
        activity_answered=activity_agreement=activity_both_correct=0
        for parent,group in grouped.items():
            base,bc=group['base'];other,oc=group[view]
            left,right=copy.deepcopy(base),copy.deepcopy(other)
            left['scenario_id']=right['scenario_id']=parent
            base_rows.append(left);view_rows.append(right)
            av,bv=decision(base,'correlated')['prediction'],decision(other,'correlated')['prediction']
            known=isinstance(av,bool) and isinstance(bv,bool)
            answered+=known;agreement+=known and av==bv
            ca=isinstance(av,bool) and av is base['ground_truth_correlated'];cb=isinstance(bv,bool) and bv is other['ground_truth_correlated']
            both_correct+=ca and cb;base_lost+=ca and not cb;view_gained+=not ca and cb
            aa,ab=decision(base,'final_detected')['prediction'],decision(other,'final_detected')['prediction']
            activity_known=isinstance(aa,bool) and isinstance(ab,bool)
            activity_answered+=activity_known;activity_agreement+=activity_known and aa==ab
            activity_both_correct+=activity_known and aa is base['ground_truth_malicious'] and ab is other['ground_truth_malicious']
            ga,gb=_graph(base,bc,truth),_graph(other,oc,truth)
            graph_answered+=ga is not None and gb is not None
            graph_agreement+=ga is not None and gb is not None and ga==gb
        total=len(grouped);rate=lambda n,d:100*n/d if d else None
        table[view]={'planned_parent_pairs':total,'both_definite_pairs':answered,'both_definite_coverage_percent':rate(answered,total),
            'agreement_all_planned_pairs_percent':rate(agreement,total),'agreement_when_both_definite_percent':rate(agreement,answered),
            'both_correct_all_planned_pairs_percent':rate(both_correct,total),'base_correct_view_incorrect_pairs':base_lost,
            'base_incorrect_view_correct_pairs':view_gained,'graph_both_definite_pairs':graph_answered,
            'logical_graph_agreement_all_planned_percent':rate(graph_agreement,total),
            'logical_graph_agreement_both_definite_percent':rate(graph_agreement,graph_answered),
            'association_accuracy':binary_score(view_rows,'correlated','ground_truth_correlated'),
            'paired_family_effect':_view_effect(base_rows,view_rows),
            'activity':{'both_definite_pairs':activity_answered,'agreement_all_planned_pairs_percent':rate(activity_agreement,total),
                'agreement_when_both_definite_percent':rate(activity_agreement,activity_answered),
                'both_correct_all_planned_pairs_percent':rate(activity_both_correct,total),
                'accuracy':binary_score(view_rows,'final_detected','ground_truth_malicious'),
                'paired_family_effect':_view_effect(base_rows,view_rows,'final_detected','ground_truth_malicious')}}
    for group in grouped.values():
        base,case=group['base'];correct=all(isinstance(decision(r,'correlated')['prediction'],bool) and decision(r,'correlated')['prediction'] is r['ground_truth_correlated'] for r,c in group.values())
        value=(base['ground_truth_correlated'],correct)
        joint.append(value)
        if case['scenario_type']=='binding':joint_binding.append(value)
        graph_joint.append((base['ground_truth_correlated'],all(graph_correct[r['scenario_id']] for r,c in group.values())))
        activity_joint.append((base['ground_truth_malicious'],all(isinstance(decision(r,'final_detected')['prediction'],bool) and decision(r,'final_detected')['prediction'] is r['ground_truth_malicious'] for r,c in group.values())))
    return {'version':'paired_presentation_metrics_v1','case_attempts':len(rows),'base_parents':len(grouped),
        'ancestral_families':len({c['family_id'] for c in cases}),'by_view':table,
        'joint_all_views':_joint_rate(joint),'primary_binding_joint_all_views':_joint_rate(joint_binding),
        'activity_joint_all_views':_joint_rate(activity_joint),
        'grounded_graph_joint_all_views':_joint_rate(graph_joint),
        'scope':'Finite paired presentation sensitivity, kept separate from base accuracy and C02/C09/C10. Stable wrong answers are not robust correctness. Missing/uncertain outputs never receive definite agreement or empty-negative credit. Event IDs/identifier renames are aligned privately; derivatives are not independent samples.'}


def comparison(results,cases,comparator='baseline_revise',samples=4000):
    """Paired joint binding correctness, resampling entire ancestral families."""
    if comparator not in results or 'cyclic' not in results:raise ValueError('Paired presentation arms missing')
    index={c['scenario_id']:c for c in cases}
    def outcomes(rows):
        if len(rows)!=len(index) or {r['scenario_id'] for r in rows}!=set(index):raise ValueError('Joint comparison requires every planned view')
        grouped=defaultdict(list)
        for row in rows:
            c=index[row['scenario_id']]
            if c['scenario_type']=='binding':grouped[c['presentation']['parent_scenario_id']].append((row,c))
        answer={}
        for parent,values in grouped.items():
            views={c['presentation']['view'] for r,c in values}
            expected={c['presentation']['view'] for c in cases if c['presentation']['parent_scenario_id']==parent}
            if views!=expected:raise ValueError('Joint parent view coverage differs')
            first,case=values[0]
            correct=all(isinstance(decision(r,'correlated')['prediction'],bool) and decision(r,'correlated')['prediction'] is r['ground_truth_correlated'] for r,c in values)
            answer[parent]=(case['family_id'],first['ground_truth_correlated'],correct)
        return answer
    left,right=outcomes(results[comparator]),outcomes(results['cyclic'])
    if set(left)!=set(right):raise ValueError('Joint paired parents differ')
    groups=defaultdict(list)
    for parent,(family,truth,correct) in left.items():
        other=right[parent]
        if (family,truth)!=other[:2]:raise ValueError('Joint paired family/truth differs')
        groups[family].append((truth,correct,other[2]))
    def balanced(draw,column):
        rates=[]
        for truth in (True,False):
            by_family=[]
            for family in draw:
                values=[row[column] for row in groups[family] if row[0] is truth]
                if values:by_family.append(sum(values)/len(values))
            if not by_family:return None
            rates.append(sum(by_family)/len(by_family))
        return 50*sum(rates)
    families=sorted(groups);a,b=balanced(families,1),balanced(families,2)
    rng=random.Random(1931);distribution=[]
    if len(families)>=2 and a is not None and b is not None:
        for _ in range(samples):
            draw=rng.choices(families,k=len(families));av,bv=balanced(draw,1),balanced(draw,2)
            if av is not None and bv is not None:distribution.append(bv-av)
    distribution.sort()
    return {'protocol':'paired_presentation_comparison_v1','study_role':'supporting_paired_presentation',
        'primary_endpoint':'binding_all_views_joint_correctness','comparator':comparator,'binding_parents':len(left),'ancestral_families':len(families),
        'balanced_joint_correct_percent':{comparator:a,'cyclic':b},
        'cyclic_minus_comparator_points':b-a if a is not None and b is not None else None,
        'paired_family_bootstrap_95_percent_interval_points':[distribution[int((len(distribution)-1)*q)] for q in (.025,.975)] if distribution else None,
        'bootstrap_samples':len(distribution),'bootstrap_seed':1931,
        'scope':'Original binding parents nested in original ancestral families; all views must be correct. Between-family descriptive uncertainty for this inspected synthetic sample only, excluding repeated-run/provider variability. Not pooled C02 accuracy, a universal invariance test or evidence of equivalence.'}

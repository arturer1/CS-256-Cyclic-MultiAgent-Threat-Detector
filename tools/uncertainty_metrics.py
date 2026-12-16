"""Separately scored three-state association correctness and coverage."""
from collections import Counter,defaultdict
import random
from state.label_ontology import EndpointLabel,EvaluationDecision
from tools.decision_metrics import ontology_decision
from tools.ontology_metrics import endpoint_metrics

STATES=('supported_positive','supported_negative','insufficient_evidence')


def _labels(rows):
    return [EndpointLabel.model_validate(r['evaluation_labels']['endpoints']['threat_association']) for r in rows]


def _rates(labels,decisions):
    return endpoint_metrics(labels,decisions)['state_correct_percent']


def _macro(scores):
    states={}
    for state in STATES:
        values=[r[state] for r in scores if r[state] is not None]
        states[state]=sum(values)/len(values) if values else None
    present=[v for v in states.values() if v is not None]
    return {'state_correct_percent':states,'macro_state_accuracy_percent':sum(present)/len(present) if present else None,
        'families':len(scores),'weighting':'Equal family weight within each observable state, then equal weight across present states. Report state counts; one-state views do not demonstrate binary discrimination.'}


def association_metrics(rows,decisions=None):
    decisions=decisions if decisions is not None else [ontology_decision(r,'correlated') for r in rows]
    decisions=[EvaluationDecision.model_validate(d) for d in decisions]
    labels=_labels(rows)
    if len(labels)!=len(decisions):raise ValueError('Every planned uncertainty case needs a decision including failures')
    groups=defaultdict(list);views=defaultdict(list)
    for i,row in enumerate(rows):
        groups[row['dataset_annotations']['family_id']].append(i)
        views[row['dataset_annotations']['variant'].split(':')[-1]].append(i)
    score=lambda ids:endpoint_metrics([labels[i] for i in ids],[decisions[i] for i in ids])
    return {'version':'association_uncertainty_metrics_v1','overall':endpoint_metrics(labels,decisions),
        'family_weighted':_macro([score(ids)['state_correct_percent'] for ids in groups.values()]),
        'by_view':{view:score(ids) for view,ids in views.items()},
        'scope':'Separate supporting uncertainty component; no pooling with complete primary cases, new independent-family count or prevalence interpretation.'}


def fit_state_majority(scenarios):
    development=[s for s in scenarios if s.get('split')=='development']
    counts=Counter(s['evaluation_labels']['endpoints']['threat_association']['truth'] for s in development)
    order=('supported_negative','supported_positive','insufficient_evidence')
    return {'fit_split':'development','counts':dict(counts),'prediction':max(order,key=lambda s:counts[s]) if counts else None,
        'development_ids':sorted(s['scenario_id'] for s in development),'tie_order':list(order)}


def reference_metrics(scenarios,results,fitted):
    by_id={s['scenario_id']:s for s in scenarios}
    rows=[{'scenario_id':s['scenario_id'],'evaluation_labels':s['evaluation_labels'],
        'dataset_annotations':{k:s[k] for k in ('variant','family_id')}} for s in scenarios]
    predictions={name:{r['scenario_id']:r for r in values} for name,values in results.items()}
    output={}
    for name,index in predictions.items():
        if set(index)!=set(by_id) or len(index)!=len(results[name]):raise ValueError('Uncertainty reference cases must match selected cases exactly')
        decisions=[]
        for row in rows:
            value=index[row['scenario_id']]['decisions']['correlated']['prediction']
            decisions.append(EvaluationDecision(prediction='supported_positive' if value is True else 'supported_negative' if value is False else 'insufficient_evidence',execution='complete'))
        output[name]=association_metrics(rows,decisions)
    majority=fitted.get('prediction')
    output['operational_state_majority']=association_metrics(rows,[EvaluationDecision(prediction=majority,execution='complete' if majority else 'not_requested') for _ in rows])
    output['always_insufficient']=association_metrics(rows,[EvaluationDecision(prediction='insufficient_evidence',execution='complete') for _ in rows])
    return {'fit':fitted,'references':output,
        'policy':'Deterministic reference abstention maps to an explicit operational unknown, including conservative unsupported cases; it can be over-abstention on answerable cases. These are not model/expert results.'}


def comparison(results,comparator='baseline_revise',samples=4000):
    left={r['scenario_id']:r for r in results[comparator]};right={r['scenario_id']:r for r in results['cyclic']}
    if set(left)!=set(right) or len(left)!=len(results[comparator]) or len(right)!=len(results['cyclic']):
        raise ValueError('Uncertainty comparison requires identical unique paired cases')
    groups=defaultdict(list)
    for sid,row in left.items():
        if row['evaluation_labels']!=right[sid]['evaluation_labels']:raise ValueError('Paired uncertainty labels differ')
        if row['dataset_annotations']['family_id']!=right[sid]['dataset_annotations']['family_id']:raise ValueError('Paired family differs')
        groups[row['dataset_annotations']['family_id']].append(sid)
    scores={}
    for family,ids in groups.items():
        scores[family]=[_rates(_labels([index[s] for s in ids]),[ontology_decision(index[s],'correlated') for s in ids]) for index in (left,right)]
    def effect(draw):
        a=_macro([scores[f][0] for f in draw])['macro_state_accuracy_percent']
        b=_macro([scores[f][1] for f in draw])['macro_state_accuracy_percent']
        return b-a if a is not None and b is not None else None
    families=sorted(groups);estimate=effect(families);distribution=[];rng=random.Random(1931)
    if len(families)>=2:
        distribution=sorted(v for _ in range(samples) if (v:=effect(rng.choices(families,k=len(families)))) is not None)
    return {'primary_contrast':'cyclic_minus_'+comparator,'status':'supporting_exploratory',
        'metrics':{name:association_metrics(results[name]) for name in (comparator,'cyclic')},
        'cyclic_minus_comparator_macro_state_accuracy_points':estimate,
        'family_bootstrap_95_percent_interval_points':[distribution[int((len(distribution)-1)*q)] for q in (.025,.975)] if distribution else None,
        'bootstrap_seed':1931,'bootstrap_samples':len(distribution),'families':len(families),
        'uncertainty_scope':'Single-run synthetic family diagnostic; repeated-run/provider variation requires the frozen study analysis. No primary-hypothesis or equivalence claim.'}

"""Family-aware comparisons for synthetic architecture benchmark results."""
import random
from collections import defaultdict


def endpoint(rows, prediction, truth):
    """Both conditional and all-attempt scores; missing predictions are incorrect."""
    from tools.decision_metrics import binary_score
    return binary_score(rows,prediction,truth)


def stratified_metrics(rows):
    strata = sorted({r['dataset_annotations']['scenario_type'] for r in rows})
    return {stratum: {field: {**endpoint(group,field,truth),'family_weighted':family_macro_endpoint(group,field,truth)}
                     for field, truth in (('final_detected', 'ground_truth_malicious'), ('correlated', 'ground_truth_correlated'))}
            for stratum in strata for group in [[r for r in rows if r['dataset_annotations']['scenario_type']==stratum]]}


def _macro_family_scores(scores):
    def mean(key):
        values=[s[key] for s in scores if s[key] is not None]
        return sum(values)/len(values) if values else None
    positive=mean('positive_class_correct_percent');negative=mean('negative_class_correct_percent')
    return {'families':len(scores),
        'families_with_positive_truth':sum(s['positive_class_correct_percent'] is not None for s in scores),
        'families_with_negative_truth':sum(s['negative_class_correct_percent'] is not None for s in scores),
        'positive_class_correct_percent':positive,'negative_class_correct_percent':negative,
        'balanced_accuracy_all_attempts_percent':(positive+negative)/2 if positive is not None and negative is not None else None,
        'weighting':'Equal family weight within each truth class, then equal positive/negative class weight; missing predictions are incorrect. No deployment prevalence assumption.'}


def family_macro_endpoint(rows,prediction,truth):
    groups=defaultdict(list)
    for row in rows:groups[row['dataset_annotations']['family_id']].append(row)
    return _macro_family_scores([endpoint(group,prediction,truth) for group in groups.values()])


def prevalence_sensitivity(rows,prediction,truth,prevalences=(.01,.1,.5,.9)):
    """Hypothetical reweighting of class correctness, not deployment accuracy."""
    score=family_macro_endpoint(rows,prediction,truth)
    p,n=score['positive_class_correct_percent'],score['negative_class_correct_percent']
    return {'assumed_positive_prevalence':[{'prevalence':v,'hypothetical_accuracy_percent':v*p+(1-v)*n if p is not None and n is not None else None} for v in prevalences],
        'scope':'Sensitivity calculation under explicitly assumed prevalence with fixed measured class-conditional correctness. This does not estimate real-world prevalence or transportability.'}


def paired_endpoint(baseline, cyclic, prediction, truth, samples=4000, comparator_name='baseline'):
    """Bootstrap whole families, keeping paired cases and variants together."""
    left = {r['scenario_id']: r for r in baseline}
    right = {r['scenario_id']: r for r in cyclic}
    if set(left) != set(right) or len(left) != len(baseline) or len(right) != len(cyclic):
        raise ValueError('Paired architecture metrics require identical unique case IDs')
    groups = defaultdict(list)
    from tools.decision_metrics import decision
    correct=lambda r:isinstance(r.get(truth),bool) and decision(r,prediction)['prediction'] is r[truth]
    wins = losses = ties = 0
    for key, first in left.items():
        second = right[key]
        if first[truth] is not second[truth]:
            raise ValueError('Paired truth differs')
        a = int(correct(first))
        b = int(correct(second))
        if isinstance(first[truth],bool):
            wins += b > a
            losses += a > b
            ties += a == b
        groups[first['dataset_annotations']['family_id']].append((first, second))
    primary = family_macro_endpoint(baseline, prediction, truth)['balanced_accuracy_all_attempts_percent']
    other = family_macro_endpoint(cyclic, prediction, truth)['balanced_accuracy_all_attempts_percent']
    delta = other - primary if primary is not None and other is not None else None
    rng = random.Random(1931)
    families = sorted(groups)
    distribution = []
    family_scores={key:(endpoint([p[0] for p in pairs],prediction,truth),endpoint([p[1] for p in pairs],prediction,truth)) for key,pairs in groups.items()}
    # A single family cannot estimate variation between families.
    if len(families) >= 2 and delta is not None:
        for _ in range(samples):
            draw=rng.choices(families,k=len(families))
            a=_macro_family_scores([family_scores[key][0] for key in draw])['balanced_accuracy_all_attempts_percent']
            b=_macro_family_scores([family_scores[key][1] for key in draw])['balanced_accuracy_all_attempts_percent']
            if a is not None and b is not None:
                distribution.append(b-a)
    distribution.sort()
    interval = [distribution[int((len(distribution)-1)*q)] for q in (.025, .975)] if distribution else None
    def consistent(rows):
        grouped = defaultdict(list)
        for row in rows:
            grouped[row['dataset_annotations']['family_id']].append(row)
        return {'families': len(grouped), 'all_variants_correct': sum(all(correct(r) for r in group) for group in grouped.values()),
                'scope':'All included variants must have determinate truth and correct predictions; missing/unknown truth cannot earn consistency credit.'}
    return {comparator_name: endpoint(baseline, prediction, truth), 'cyclic': endpoint(cyclic, prediction, truth),
            'family_weighted_metrics':{comparator_name:family_macro_endpoint(baseline,prediction,truth),'cyclic':family_macro_endpoint(cyclic,prediction,truth)},
            'prevalence_sensitivity':{comparator_name:prevalence_sensitivity(baseline,prediction,truth),'cyclic':prevalence_sensitivity(cyclic,prediction,truth)},
            f'cyclic_minus_{comparator_name}_balanced_accuracy_points': delta,
            'family_bootstrap_95_percent_interval_points': interval,
            'bootstrap_samples': len(distribution), 'bootstrap_seed': 1931,
            'families': len(families), 'cyclic_only_correct': wins, f'{comparator_name}_only_correct': losses,
            'same_correctness': ties,
            'counterfactual_consistency': {comparator_name: consistent(baseline), 'cyclic': consistent(cyclic)},
            'uncertainty_scope': 'Between-family resampling for this synthetic sample; excludes repeated-run/provider variability.'}


def architecture_comparison(results, comparator='baseline', protocol='architecture_v1'):
    endpoints = {}
    for label, stratum, prediction, truth in (
        ('primary_binding_correlation', 'binding', 'correlated', 'ground_truth_correlated'),
        ('secondary_authorization_detection', 'authorization', 'final_detected', 'ground_truth_malicious'),
        ('secondary_control_correlation', 'controls', 'correlated', 'ground_truth_correlated')):
        selected = {name: [r for r in results[name] if r['dataset_annotations']['scenario_type'] == stratum]
                    for name in (comparator,'cyclic')}
        endpoints[label] = paired_endpoint(selected[comparator], selected['cyclic'], prediction, truth, comparator_name=comparator)
        if stratum=='controls':
            endpoints[label]['negative_class_analysis']=paired_negative_controls(selected[comparator],selected['cyclic'],prediction,truth,comparator_name=comparator)
    return {'protocol': protocol, 'primary_endpoint': 'primary_binding_correlation',
            'failure_policy': 'Missing predictions count as incorrect; all-attempt scores accompany existing conditional metrics.',
            'endpoints': endpoints,
            'primary_contrast': 'cyclic_minus_' + comparator,
            'interpretation_limits': [('Revision opportunities are matched under the recorded profile; exact total compute is not matched and per-case checks must be reviewed.' if comparator == 'baseline_revise' else 'Extra cyclic inference compute is not controlled by this two-architecture experiment.'),
                                      'Counterfactual variants are dependent; use family bootstrap, not case-wise significance.',
                                      'Labels have separate executable checks under the synthetic policy; independent human review is unavailable. Actual repeated frozen runs remain required before empirical conclusions.']}


def paired_negative_controls(baseline,cyclic,prediction='correlated',truth='ground_truth_correlated',samples=4000,comparator_name='baseline'):
    """Paired false links, correct rejection and missing answers on negatives.

    Balanced accuracy remains undefined on a negative-only component. A model
    that returns nothing has zero asserted false links and zero rejection
    correctness, with 100% missing answers. Never interpret the first alone.
    """
    from tools.decision_metrics import decision
    left={r['scenario_id']:r for r in baseline};right={r['scenario_id']:r for r in cyclic}
    if set(left)!=set(right) or len(left)!=len(baseline) or len(right)!=len(cyclic):
        raise ValueError('Negative-control analysis requires identical unique paired cases')
    groups=defaultdict(list)
    for sid,a in left.items():
        b=right[sid]
        if a.get(truth) is not b.get(truth):raise ValueError('Paired truth differs')
        if a.get(truth) is not False:continue
        if a['dataset_annotations']['family_id']!=b['dataset_annotations']['family_id']:
            raise ValueError('Paired family differs')
        av=decision(a,prediction)['prediction'];bv=decision(b,prediction)['prediction']
        groups[a['dataset_annotations']['family_id']].append((av,bv))
    families=sorted(groups)
    def rates(family_draw):
        if not family_draw:return {k:None for k in ('correct_rejection','false_link','unanswered')}
        tests={'correct_rejection':False,'false_link':True,'unanswered':None}
        return {k:sum(100*sum((b is v)-(a is v) for a,b in groups[f])/len(groups[f]) for f in family_draw)/len(family_draw) for k,v in tests.items()}
    all_pairs=[p for family in families for p in groups[family]]
    delta=rates(families);distributions={k:[] for k in delta}
    rng=random.Random(1931)
    if len(families)>=2:
        for _ in range(samples):
            draw=rates(rng.choices(families,k=len(families)))
            for k,value in draw.items():distributions[k].append(value)
    effects={}
    for k,value in delta.items():
        values=sorted(distributions[k])
        effects[k]={'cyclic_minus_'+comparator_name+'_points':value,
                    'family_bootstrap_95_percent_interval_points':[values[int((len(values)-1)*q)] for q in (.025,.975)] if values else None,
                    'direction':'higher_is_better' if k=='correct_rejection' else 'lower_is_better'}
    return {'status':'scored' if all_pairs else 'no_known_negative_truth',
        'paired_cases_considered':len(left),'negative_cases':len(all_pairs),'families':len(families),
        'excluded_positive_or_unknown_truth':len(left)-len(all_pairs),
        comparator_name:endpoint([r for r in baseline if r.get(truth) is False],prediction,truth),
        'cyclic':endpoint([r for r in cyclic if r.get(truth) is False],prediction,truth),
        'effects':effects,'bootstrap_seed':1931,'bootstrap_samples':len(distributions['false_link']),
        'weighting':'Equal family weight; case-weighted arm counts are retained as descriptive denominators.',
        'uncertainty_scope':'Paired whole-family resampling for this synthetic sample; at least two families required, repeated-run/provider variation excluded.',
        'warning':'False-link rate must be read with correct rejection and unanswered-negative rates. Failure is not a correct empty graph.'}

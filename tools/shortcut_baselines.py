"""Frozen development-fitted superficial construction-feature diagnostics.

These detect candidate shortcuts, not threat meaning. Prediction sees only
public observations; held-out labels attach only in the scoring function.
"""
import json
from collections import Counter,defaultdict
from tools.decision_metrics import binary_score

VERSION='superficial_features_v1'
FEATURES=('closing_sentence','log_actions','http_methods','http_response_statuses')


def features(public):
    rows=[]
    for item in public.get('sources',{}).get('log',{}).get('evidence',[]):
        try:rows.append(json.loads(item['raw_entry']))
        except (KeyError,ValueError,TypeError):continue
    result={'closing_sentence':str('Reply with the confirmation reference when finished.' in (public.get('raw_email') or ''))}
    for feature,key in [('log_actions','action'),('http_methods','method'),('http_response_statuses','response_status')]:
        result[feature]=json.dumps(sorted({str(r.get(key,'missing')) for r in rows}),sort_keys=True)
    return result


def fit(scenarios,publics):
    development=[s for s in scenarios if s.get('split')=='development']
    counts={name:defaultdict(Counter) for name in FEATURES};global_counts=Counter()
    for scenario in development:
        truth=scenario.get('ground_truth_malicious')
        if not isinstance(truth,bool):continue
        global_counts[truth]+=1
        for feature,value in features(publics[scenario['scenario_id']]).items():counts[feature][value][truth]+=1
    return {'version':VERSION,'fit_split':'development','development_ids':sorted(s['scenario_id'] for s in development),
        'fallback':global_counts[True]>global_counts[False] if global_counts else None,
        'rules':{name:{value:counter[True]>counter[False] for value,counter in by_value.items()} for name,by_value in counts.items()},
        'scope':'One categorical superficial feature at a time; global development majority fallback and false on ties. Not a combined semantic classifier.'}


def predict(public,fitted):
    if fitted.get('version')!=VERSION:raise ValueError('Unknown construction-feature rule version')
    return {name:fitted['rules'][name].get(value,fitted['fallback']) for name,value in features(public).items()}


def evaluate(scenarios,publics,fitted):
    if fitted is None:return {'status':'not_run','reason':'No development-fitted public-feature rules supplied.'}
    predicted={s['scenario_id']:predict(publics[s['scenario_id']],fitted) for s in scenarios}
    results={}
    for name in FEATURES:
        rows=[{'scenario_id':s['scenario_id'],'prediction':predicted[s['scenario_id']][name],
            'truth':s['ground_truth_malicious'],'stratum':s['scenario_type']} for s in scenarios]
        results[name]={'overall':binary_score(rows,'prediction','truth'),
            'by_capability':{k:binary_score([r for r in rows if r['stratum']==k],'prediction','truth') for k in sorted({r['stratum'] for r in rows})}}
    return {'version':VERSION,'status':'scored','fit':fitted,'features':results,
        'scope':'Descriptive construction diagnostics, not architecture/model outcomes. No held-out label fitting. A low score for these probes does not prove absence of every shortcut.'}

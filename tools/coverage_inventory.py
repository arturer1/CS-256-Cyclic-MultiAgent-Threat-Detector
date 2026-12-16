"""Describe finite construction coverage without inventing independent samples."""
import hashlib
import json
from collections import Counter
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
COMPONENTS=('DS_CONTROLLED','DS_UNCERTAINTY','DS_MECHANISM','DS_RENDERER','DS_PRESENTATION')


def inventory(plan=None):
    plan=plan or json.loads((ROOT/'docs/EVALUATION_PLAN.json').read_text(encoding='utf-8'))
    components=COMPONENTS+tuple(d['id'] for d in plan['datasets'] if d['id']=='DS_CONFIGURATION')
    result={'version':'construction_coverage_v1','components':{},'shared_family_ids':{},
            'scope':'Finite synthetic construction coverage, not independent empirical sampling.',
            'independent_observed_incidents':0,'independent_population_sample_size':None,
            'pool_components_for_primary_inference':False}
    for item in plan['datasets']:
        if item['id'] not in components:continue
        path=ROOT/item['path'];raw=path.read_bytes()
        digest=hashlib.sha256(raw).hexdigest()
        if digest!=item['sha256']:raise ValueError('Coverage source changed: '+item['id'])
        cases=json.loads(raw)
        if len({c['scenario_id'] for c in cases})!=len(cases):raise ValueError('Repeated scenario ID')
        families=sorted({c['family_id'] for c in cases})
        for family in families:
            if len({c['split'] for c in cases if c['family_id']==family})!=1:
                raise ValueError('Ancestral family crosses splits: '+family)
        splits={s:{'cases':sum(c['split']==s for c in cases),
                   'families':len({c['family_id'] for c in cases if c['split']==s})}
                for s in sorted({c['split'] for c in cases})}
        group_keys=sorted({k for c in cases for k in c.get('generalization_groups',{})})
        groups={k:sorted({v for c in cases for v in c.get('generalization_groups',{}).get(k,[])}) for k in group_keys}
        result['components'][item['id']]={'dataset':item['path'],'sha256':digest,
            'cases':len(cases),'family_ids':families,'splits':splits,
            'family_split':{f:next(c['split'] for c in cases if c['family_id']==f) for f in families},
            'scenario_types':dict(Counter(c['scenario_type'] for c in cases)),
            'generalization_groups':groups,
            'generators':sorted({c.get('provenance',{}).get('generator','unspecified') for c in cases}),
            'sampling_design':'Constructed groups sharing policy/code; distinct IDs are not proof of independent source/mechanism draws.'}
    if set(result['components'])!=set(components):raise ValueError('Incomplete current suite coverage')
    for i,a in enumerate(components):
        for b in components[i+1:]:
            left=result['components'][a];right=result['components'][b]
            shared=set(left['family_ids']) & set(right['family_ids'])
            if any(left['family_split'][f]!=right['family_split'][f] for f in shared):
                raise ValueError('Shared ancestry has inconsistent split assignments')
            result['shared_family_ids'][a+'__'+b]=len(shared)
    result['total_cases']=sum(c['cases'] for c in result['components'].values())
    result['distinct_constructed_family_ids']=len({f for c in result['components'].values() for f in c['family_ids']})
    return result

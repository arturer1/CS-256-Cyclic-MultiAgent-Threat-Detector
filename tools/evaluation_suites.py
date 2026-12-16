"""Explicit suite/component identity; current defaults come from the design plan."""
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
PLAN=ROOT/'docs/EVALUATION_PLAN.json'
LEGACY_DATASET='data/evaluation_v5/tasks.json'
PROTOCOLS={6:'architecture_v1',7:'architecture_v2',8:'architecture_v3',9:'architecture_v4',10:'raw_http_policy_v1',11:'raw_http_uncertainty_v1',12:'source_identity_policy_v1',13:'raw_http_presentation_v1'}


def _hash(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _plan():
    plan=json.loads(PLAN.read_text(encoding='utf-8'))
    if tuple(int(p) for p in plan['plan_version'].split('.')) >= (2,41,0):
        from tools.source_intake import validate_extension_plan
        validate_extension_plan(plan,ROOT)
    return plan


def resolve_dataset(dataset=None,suite=None):
    if suite not in (None,'controlled','legacy'):raise ValueError('Unknown evaluation suite')
    if dataset is not None:return Path(dataset)
    if suite=='legacy':return ROOT/LEGACY_DATASET
    component=next(d for d in _plan()['datasets'] if d['id']=='DS_CONTROLLED')
    return ROOT/component['path']


def suite_for(cases,requested=None):
    if not isinstance(cases,list) or not cases or not all(isinstance(c,dict) for c in cases):
        raise ValueError('A suite requires a nonempty scenario list')
    versions={c.get('schema_version') for c in cases}
    controlled=bool(versions) and versions<=set(PROTOCOLS)
    if any(v in PROTOCOLS for v in versions) and not controlled:raise ValueError('Cannot mix controlled and legacy suite records')
    actual='controlled' if controlled else 'legacy'
    if requested is not None and requested!=actual:raise ValueError('Requested suite does not match dataset protocol')
    return actual


def component_for(dataset):
    path=Path(dataset).resolve();actual=_hash(path);components=_plan()['datasets']
    for c in components:
        if c.get('path') and (ROOT/c['path']).resolve()==path:
            if c.get('sha256') and c['sha256']!=actual:raise ValueError('Registered dataset changed; use a new version and update the plan')
            return c
    # Portable, byte-identical copies retain their logical component identity.
    return next((c for c in components if c.get('sha256')==actual),None)


def default_link_truth(dataset):
    component=component_for(dataset)
    if component is None:return None
    annotation=next((a for a in component.get('annotations',[]) if a.get('role')=='interaction_truth'),None)
    if annotation is None:return None
    path=ROOT/annotation['path']
    if _hash(path)!=annotation['sha256']:raise ValueError('Registered interaction annotations changed')
    return path


def identity(dataset,all_cases,selected,split,architectures,revision_control,link_truth):
    from tools.communication_protocol import CONTROLLED_REVIEW_VERSION
    plan=_plan();component=component_for(dataset);suite=suite_for(all_cases)
    version=all_cases[0].get('schema_version')
    hash_json=lambda value:hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()
    annotations=[]
    if link_truth:annotations=[{'role':'interaction_truth','path':str(Path(link_truth).resolve()),'sha256':_hash(link_truth)}]
    return {'version':'evaluation_identity_v1','suite':suite,
        'data_schema_version':version,
        'protocol':PROTOCOLS[version] if suite=='controlled' else 'paper_workflows_v3',
        'component_id':component['id'] if component else 'custom_'+suite,
        'component_role':component['role'] if component else 'Explicit custom input; no declared study role.',
        'dataset_path':str(Path(dataset).resolve()),'source_file_sha256':_hash(dataset),
        'source_cases':len(all_cases),'selected_cases':len(selected),'split':split,
        'selected_records_sha256':hash_json(selected),
        'selected_ids_sha256':hash_json(sorted(c.get('scenario_id',str(i)) for i,c in enumerate(selected))),
        'architectures':list(architectures),'comparison_profile':CONTROLLED_REVIEW_VERSION if revision_control else 'original_workflows_v3',
        'output_contract':'evidence_aware_incident_v1' if version in (11,12,13) or link_truth else 'incident_v1','annotations':annotations,
        'design_plan_version':plan['plan_version'],'design_plan_sha256_at_preflight':_hash(PLAN),
        'study_state':'candidate_'+str(split)+'_not_locked' if suite=='controlled' else 'legacy_reproduction',
        'scientific_result_authorized':False}

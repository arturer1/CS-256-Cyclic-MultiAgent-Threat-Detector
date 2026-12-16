"""Bind frozen, scoped IP cases to scenarios without inventing host/link labels."""
import copy
import hashlib
import json
from pathlib import Path
from tools.ip_property_dataset import load_dataset

DEFAULT_DATASET='data/evaluation_v5/tasks.json'


def file_hash(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def bound_cases(scenarios):
    """Preflight all bundles once, returning public inputs plus private scoring metadata."""
    loaded={};bound={}
    for scenario in scenarios:
        binding=scenario.get('ip_property_case')
        if not binding:continue
        path=binding['dataset']
        if path not in loaded:
            dataset,inputs=load_dataset(path)
            loaded[path]=(dataset,inputs,file_hash(path))
        dataset,inputs,sha=loaded[path]
        if sha!=binding['dataset_sha256']:raise ValueError('Bound IP dataset changed')
        cases={c['case_id']:c for c in dataset['cases']}
        if binding['case_id'] not in cases:raise ValueError('Unknown bound IP case')
        case=cases[binding['case_id']]
        if case['input_sha256']!=binding['input_sha256']:raise ValueError('Bound IP case input changed')
        bound[scenario['scenario_id']]={'case':case,'payload':inputs[case['case_id']]}
    return bound


def ip_event(payload):
    return {'task_type':'ip_analysis','input_data':payload['target'],
            'label':'unreviewed_host','provenance':{'kind':'recorded_property_context'}}


def validate_integrated(scenarios,dataset_path=None):
    from tools.dataset_validation import validate_dataset
    if not all(s.get('schema_version')==5 and isinstance(s.get('base_scenario'),dict) for s in scenarios):
        raise ValueError('Every integrated scenario needs a version-5 wrapper and validated base scenario')
    bases=[s['base_scenario'] for s in scenarios]
    validate_dataset(bases)
    bound=bound_cases(scenarios)
    for scenario,base in zip(scenarios,bases):
        if scenario.get('schema_version')!=5 or scenario['scenario_id']!=base['scenario_id']:
            raise ValueError('Invalid integrated scenario identity/version')
        item=bound.get(scenario['scenario_id'])
        events=base['events']+([ip_event(item['payload'])] if item else [])
        if scenario['events']!=events:raise ValueError('Integrated inputs differ from base/frozen IP case')
        for field in ('ground_truth_malicious','ground_truth_correlated'):
            # A known positive survives extra observations. A negative does not
            # establish the safety/independence of an unreviewed host.
            expected=(True if base[field] else None) if item else base[field]
            if scenario.get(field) is not expected:raise ValueError('Unsupported integrated ground truth')
    if dataset_path:
        manifest=json.loads(Path(dataset_path).with_suffix('.manifest.json').read_text(encoding='utf-8'))
        if manifest.get('dataset_sha256')!=file_hash(dataset_path):raise ValueError('Integrated dataset manifest hash mismatch')
    return bound


def build_integrated(base_path,property_path,output=DEFAULT_DATASET,bindings=None):
    from tools.dataset_validation import validate_dataset
    output=Path(output)
    if output.exists() or output.with_suffix('.manifest.json').exists():raise ValueError('Choose a new integrated dataset version')
    base=json.loads(Path(base_path).read_text(encoding='utf-8'));validate_dataset(base,base_path)
    properties,inputs=load_dataset(property_path)
    if bindings is None:
        # Add unrelated context to independently positive tasks. Do not create
        # fabricated three-domain incidents by rewriting source IPs/timestamps.
        candidates=[s for s in base if s['ground_truth_malicious'] is True]
        if len(candidates)<len(properties['cases']):raise ValueError('Provide explicit bindings: not enough distinct positive scenarios')
        bindings={s['scenario_id']:c['case_id'] for s,c in zip(candidates,properties['cases'])}
    by_id={c['case_id']:c for c in properties['cases']}
    if not set(bindings)<={s['scenario_id'] for s in base} or not set(bindings.values())<=set(by_id):raise ValueError('Invalid scenario/IP case binding')
    result=[]
    for original in base:
        scenario=copy.deepcopy(original);scenario.update(schema_version=5,base_scenario=copy.deepcopy(original),ip_property_case=None)
        if original['scenario_id'] in bindings:
            cid=bindings[original['scenario_id']];case=by_id[cid]
            scenario['ip_property_case']={'dataset':str(Path(property_path).resolve()),'dataset_sha256':file_hash(property_path),
                                          'case_id':cid,'input_sha256':case['input_sha256']}
            scenario['events'].append(ip_event(inputs[cid]))
            for field in ('ground_truth_malicious','ground_truth_correlated'):
                scenario[field]=True if original[field] else None
        result.append(scenario)
    validate_integrated(result)
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(result,indent=2),encoding='utf-8')
    output.with_suffix('.manifest.json').write_text(json.dumps({'schema_version':5,'dataset_sha256':file_hash(output),
        'base_dataset_sha256':file_hash(base_path),'bound_scenarios':len(bindings),
        'limitations':['Recorded IP context is juxtaposed with synthetic email/log sessions; no new IP threat links are ground truth.',
                       'Property labels do not establish whole-host safety. Unknown scenario truth is excluded from confusion matrices.',
                       'All bound property cases are development observations; this is not a held-out paper reproduction.']},indent=2),encoding='utf-8')
    validate_integrated(result,output)
    return output

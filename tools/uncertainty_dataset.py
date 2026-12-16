"""Explicit partial evidence views; unavailable observations never become negatives."""
import copy
import json
from collections import Counter
from datetime import timedelta
from pathlib import Path
from tools import raw_observation_dataset as raw
from tools import receipt_dataset as receiver
from tools.architecture_dataset import artifact,encoded,sha,put,stamp
from tools.evidence import utc_time
from tools.temporal_dataset import binding_at

VERSION=11
POLICY='raw_http_uncertainty_v1'
DEFAULT_DATASET='data/architecture_uncertainty_v1/tasks.json'
VIEWS=('complete','missing_log','missing_bindings','expired_binding','conflicting_binding','receiver_clock_overlap')
VARIANTS={f'b{a}{b}{c}:'+view for a in range(2) for b in range(2) for c in range(2) for view in VIEWS}


def protocol():
    return {**raw.protocol(),'uncertainty_policy':
        'These bounded session observations may be withheld, historical, conflicting or clock-uncertain. No log/network observations means unavailable, not a benign event or an absent link. Report insufficient association when necessary evidence cannot determine the relation. A definite failure of another necessary condition can still prove a negative. Retain supported malicious activity independently. Coverage refers to this bounded replay, not all possible incidents.'}


def source_status(rows,network,receipt):
    nominal=utc_time(receipt.get('received_at')) if isinstance(receipt,dict) else None
    ip='unavailable' if not network else 'complete'
    if network and any(binding_at(network,r.get('dns_name',''),nominal) is None for r in network):ip='partial'
    return {'email':'complete' if receiver.receipt_interval(receipt) else 'partial',
            'log':'complete' if rows else 'unavailable','ip':ip}


def prepare(email,rows,network,receipt):
    if rows:raw.validate_raw(rows)
    elif not isinstance(rows,list):raise ValueError('Missing log must be an explicit empty observation list')
    bundle=receiver.prepare(email,rows,network,receipt)
    for domain,part in bundle.items():
        part['structured_data']['assessment_context']=protocol()
        part['structured_data']['status']=source_status(rows,network,receipt)[domain]
        if part['structured_data']['status']=='unavailable':
            part['structured_data']['error']='No observations supplied for this source in the bounded replay; absence is not a negative finding.'
    return bundle


def assess(email,rows,network,rule,receipt):
    if rule!='credential_interaction':raise ValueError('Uncertainty component is limited to observed credential-request binding sessions')
    normalized=raw._policy_rows(email,rows) if rows else []
    if not isinstance(rows,list):raise ValueError('Explicit log coverage is required')
    labels=receiver.assess(email,normalized,network,rule,receipt)
    labels.source_availability=source_status(rows,network,receipt)
    for label in labels.endpoints.values():label.policy=POLICY
    return raw.apply_email_gate(labels,email,rows,rule)


def truth(email,rows,network,rule,receipt):
    labels=assess(email,rows,network,rule,receipt)
    value=lambda l:True if l.truth=='supported_positive' else False if l.truth=='supported_negative' else None
    return value(labels.endpoints['threat_activity']),value(labels.endpoints['threat_association'])


def validate_dataset(cases,path):
    bundles=receiver.validate_dataset(cases,path,_adapter=(VERSION,POLICY,assess,truth,prepare,raw.outcomes),
        _allow_unknown=True,_variants=VARIANTS)
    for case in cases:
        event=next(e for e in case['events'] if e['task_type']=='log_analysis')
        if not bundles[case['scenario_id']]['log']['evidence'] and isinstance(event.get('is_malicious'),bool):
            raise ValueError('Withheld log cannot retain a hidden parent label as a source-local target')
        if len(bundles[case['scenario_id']]['log']['evidence'])>1:
            raise ValueError('Partial graph adapter supports one candidate event; mixed partial graph completion is not defined')
        bundle=bundles[case['scenario_id']];view=case['variant'].split(':')[-1]
        rows=[json.loads(e['raw_entry']) for e in bundle['log']['evidence']]
        network=[json.loads(e['raw_entry']) for e in bundle['ip']['evidence']]
        receipt=bundle['email']['structured_data']['receiver_observation']
        expected_rows=0 if view=='missing_log' else 1
        expected_bindings=0 if view=='missing_bindings' else 4 if view=='conflicting_binding' else 2
        if len(rows)!=expected_rows or len(network)!=expected_bindings or receipt['clock_uncertainty_seconds']!=(180 if view=='receiver_clock_overlap' else 0):
            raise ValueError('Evidence view annotation disagrees with observed shape/clock')
        when=utc_time(rows[0]['timestamp']) if rows else utc_time(receipt['received_at'])
        if view=='expired_binding':
            if not all(utc_time(r['binding_valid_from'])<=utc_time(r['timestamp'])<=utc_time(r['binding_valid_until'])<when for r in network):
                raise ValueError('Expired view must contain coherent historical binding intervals')
        elif view=='conflicting_binding':
            hosts={r['dns_name'] for r in network}
            if len(hosts)!=2 or any(len({r['address'] for r in network if r['dns_name']==host})!=2 for host in hosts):
                raise ValueError('Conflicting view requires distinct contemporaneous alternatives')
            if not all(utc_time(r['binding_valid_from'])<=utc_time(r['timestamp'])<=when<=utc_time(r['binding_valid_until']) for r in network):
                raise ValueError('Conflicting alternatives must be applicable at event time')
        elif network and any(binding_at(network,r['dns_name'],when) is None for r in network):
            raise ValueError('Nonconflicting view needs applicable unambiguous bindings')
    return bundles


def evidence_view(rows,network,receipt,view):
    rows,network,receipt=copy.deepcopy((rows,network,receipt))
    if view=='missing_log':rows=[]
    elif view=='missing_bindings':network=[]
    elif view=='expired_binding':
        at=utc_time(receipt['received_at'])
        for r in network:r.update(timestamp=stamp(at-timedelta(minutes=90)),binding_valid_from=stamp(at-timedelta(hours=2)),binding_valid_until=stamp(at-timedelta(hours=1)))
    elif view=='conflicting_binding':
        from tools.competition_dataset import other_address
        network.extend([{**r,'address':other_address(r['address'])} for r in copy.deepcopy(network)])
    elif view=='receiver_clock_overlap':receipt['clock_uncertainty_seconds']=180
    elif view!='complete':raise ValueError('Unknown evidence view')
    return rows,network,receipt


def build_dataset(source='data/architecture_v6/tasks.json',output=DEFAULT_DATASET):
    source,output=Path(source),Path(output);root=output.parent
    parents=json.loads(source.read_text());raw.validate_dataset(parents,source)
    if output.exists() or output.with_suffix('.manifest.json').exists() or (root/'inputs').exists():
        raise ValueError('Choose a new uncertainty directory; prior datasets are immutable')
    parent_hash=sha(source.read_bytes());cases=[]
    for parent in parents:
        if parent['scenario_type']!='binding':continue
        events={e['task_type']:e for e in parent['events']};email=events['email_analysis']['input_data']
        base_rows=json.loads(artifact(source.parent,events['log_analysis']['input_data']).read_text())
        base_network=json.loads(artifact(source.parent,events['ip_analysis']['observation_file']).read_text())
        base_receipt=json.loads(artifact(source.parent,events['email_analysis']['receipt_observation_file']).read_text())
        for view in VIEWS:
            case=copy.deepcopy(parent);events={e['task_type']:e for e in case['events']}
            rows,network,receipt=evidence_view(base_rows,base_network,base_receipt,view)
            bundle=prepare(email,rows,network,receipt)
            log_file,log_hash=put(root,'sources',rows);net_file,net_hash=put(root,'sources',network)
            receipt_file,receipt_hash=put(root,'sources',receipt);frozen_file,frozen_hash=put(root,'inputs',bundle)
            events['log_analysis'].update(input_data=log_file,input_sha256=log_hash)
            if not rows:events['log_analysis'].pop('is_malicious',None)
            events['ip_analysis'].update(observation_file=net_file,observation_sha256=net_hash)
            events['email_analysis'].update(receipt_observation_file=receipt_file,receipt_observation_sha256=receipt_hash)
            for event in case['events']:event['provenance']['generator']='architecture_uncertainty_v1'
            case.update(schema_version=VERSION,scenario_type='uncertainty',variant=parent['variant']+':'+view,
                scenario_id=sha(encoded([parent['scenario_id'],POLICY,view]))[:20],
                ground_truth_rationale={'rule':'credential_interaction','policy_version':POLICY},
                frozen_inputs={'file':frozen_file,'sha256':frozen_hash},
                provenance={**parent['provenance'],'generator':'architecture_uncertainty_v1','parent_scenario_id':parent['scenario_id'],
                    'parent_dataset_sha256':parent_hash,'transformation':view})
            contract=assess(email,rows,network,'credential_interaction',receipt)
            malicious,linked=truth(email,rows,network,'credential_interaction',receipt)
            case.update(ground_truth_malicious=malicious,ground_truth_correlated=linked,evaluation_labels=contract.model_dump())
            case['security_outcomes']=raw.outcomes(case,bundle);cases.append(case)
    output.parent.mkdir(parents=True,exist_ok=True);output.write_bytes(encoded(cases))
    output.with_suffix('.manifest.json').write_bytes(encoded({'schema_version':VERSION,'annotation_policy':POLICY,
        'data_version':'architecture_uncertainty_v1','dataset_sha256':sha(output.read_bytes()),'parent_dataset_sha256':parent_hash,
        'cases':len(cases),'families':len({c['family_id'] for c in cases}),'splits':dict(Counter(c['split'] for c in cases)),
        'source_kind':'synthetic','holdout_status':'Inspected ancestral families; derivatives are not independent new groups.',
        'views':list(VIEWS),'scope':'Separately scored association uncertainty/coverage, not balanced detection, production accuracy or complete-graph inference with mixed known and unknown edges.'}))
    validate_dataset(cases,output)
    from tools.semantic_validation import check_dataset
    checked=check_dataset(output)
    if not checked['passed']:raise ValueError('Separate partial-evidence semantics failed: '+checked['issues'][0]['reason'])
    return output

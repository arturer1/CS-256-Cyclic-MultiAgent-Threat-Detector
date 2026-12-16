"""Time-scoped binding successor; synthetic validity intervals are declared facts.

This is not a universal DNS TTL rule or a trusted real-email receipt adapter.
"""
import copy
import json
import re
from collections import Counter, defaultdict
from datetime import timedelta
from email import message_from_string
from email.utils import parseaddr,parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlsplit

from state.label_ontology import EvaluationLabels,binary_label,EndpointLabel
from tools.architecture_dataset import artifact,encoded,sha,put,stamp,WINDOW_SECONDS
from tools.controlled_dataset import (prepare as prepare_action,protocol as action_protocol,
    validate_dataset as validate_action,outcomes as action_outcomes,SCOPE_HEADERS,EXPECTED_VARIANTS)
from tools.evidence import utc_time

VERSION=8
POLICY='time_scoped_binding_v1'
DEFAULT_DATASET='data/architecture_v3/tasks.json'


def binding_at(network,host,when):
    """Return a uniquely supported address or None (insufficient evidence).

    Capture and validity times must be explicit, aware and coherent. Historical
    rows never overwrite a currently applicable row by their position.
    """
    if when is None:return None
    matching=[r for r in network if r.get('dns_name','').casefold().rstrip('.')==host.casefold().rstrip('.')]
    addresses=set()
    for row in matching:
        captured,start,end=(utc_time(row.get(k)) for k in ('timestamp','binding_valid_from','binding_valid_until'))
        if None in (captured,start,end) or not start<=captured<=end:
            return None
        if start<=when<=end and captured<=when:
            if not row.get('address'):return None
            addresses.add(row['address'])
    return next(iter(addresses)) if len(addresses)==1 else None


def protocol():
    return {**action_protocol(),
        'binding_validity':'Bindings are simulated authoritative interval facts, not universal DNS TTLs. Use observation time and binding_valid_from/binding_valid_until at execution time. Missing/expired/unknown/conflicting bindings are insufficient evidence where the binding is required. Do not take the last row or infer an incident from an IP alone.',
        'remaining_time_assumption':'Sender Date still supplies synthetic delivery time in this version; receiver-time provenance is a separate unresolved issue.'}


def prepare(email,logs,network):
    bundle=prepare_action(email,logs,network)
    for part in bundle.values():part['structured_data']['assessment_context']=protocol()
    return bundle


def _authorization(email,logs,network):
    msg=message_from_string(email)
    headers=list(SCOPE_HEADERS.values())+['X-Authorized-Host','X-Authorized-User','X-Authorization-ID','X-Valid-From','X-Valid-Until']
    if not logs or any(not msg.get(h) or len(msg.get_all(h))!=1 for h in headers):return None
    start,end=utc_time(msg['X-Valid-From']),utc_time(msg['X-Valid-Until'])
    if None in (start,end) or start>end:return None
    statuses=[]
    for row in logs:
        if any(row.get(k) is None for k in (*SCOPE_HEADERS,'destination_ip','user_id','authorization_id','timestamp')):
            statuses.append(None);continue
        when=utc_time(row['timestamp'])
        if when is None:statuses.append(None);continue
        # A definite violation of another necessary scope condition does not
        # need an unrelated DNS inference to establish this policy violation.
        scope_matches=(all(row[k]==msg[h] for k,h in SCOPE_HEADERS.items()) and
            row['user_id']==msg['X-Authorized-User'] and row['authorization_id']==msg['X-Authorization-ID'] and start<=when<=end)
        if not scope_matches:statuses.append(True);continue
        address=binding_at(network,msg['X-Authorized-Host'],when)
        statuses.append(row['destination_ip']!=address if address is not None else None)
    if True in statuses:return True
    return None if None in statuses else False


def _association(email,logs,network,delivery_time=None):
    msg=message_from_string(email)
    try:
        body=msg.get_payload()
        urls=re.findall(r'https://[^\s]+',body) if isinstance(body,str) else []
        if len(urls)!=1:return None
        url=urlsplit(urls[0].rstrip('.'));recipient=parseaddr(msg['To'])[1].split('@')[0]
        delivered=delivery_time if delivery_time is not None else parsedate_to_datetime(msg['Date'])
        if delivered.tzinfo is None or not recipient or not url.hostname:return None
    except (ValueError,TypeError,IndexError):return None
    if not logs:return None
    possible_unknown=False
    for row in logs:
        required=('action','destination_ip','user_id','path','timestamp')
        if any(row.get(k) is None for k in required):possible_unknown=True;continue
        when=utc_time(row['timestamp'])
        if when is None:possible_unknown=True;continue
        if (row['action']!='blocked_secret_submission' or row['user_id']!=recipient or row['path']!=url.path or
                not 0<=(when-delivered).total_seconds()<=WINDOW_SECONDS):continue
        address=binding_at(network,url.hostname,when)
        if address is None:possible_unknown=True
        elif address==row['destination_ip']:return True
    return None if possible_unknown else False


def assess(email,logs,network,rule):
    if rule=='authorization_scope':malicious,linked=_authorization(email,logs,network),False
    elif rule=='credential_interaction':malicious,linked=True,_association(email,logs,network)
    elif rule=='isolated_log':malicious,linked=True,False
    elif rule=='benign_activity':malicious,linked=False,False
    else:raise ValueError('Unknown temporal annotation rule')
    excluded=EndpointLabel(truth='out_of_scope',answerability='out_of_scope',reason='No separate causal/vulnerability truth in this task.',policy=POLICY)
    return EvaluationLabels(source_availability={d:'complete' if value else 'unavailable'
        for d,value in [('email',email),('log',logs),('ip',network)]},endpoints={
        'threat_activity':binary_label(malicious,reason='Policy-defined activity; unknown scope evidence stays insufficient.',policy=POLICY),
        'threat_association':binary_label(linked,reason='Same-victim interaction under explicit temporal binding validity; no campaign/causal inference.',policy=POLICY),
        'causation':excluded,'vulnerability_applicability':excluded.model_copy(deep=True)})


def truth(email,logs,network,rule):
    labels=assess(email,logs,network,rule)
    def project(label):
        return True if label.truth=='supported_positive' else False if label.truth=='supported_negative' else None
    return project(labels.endpoints['threat_activity']),project(labels.endpoints['threat_association'])


def build_dataset(source='data/architecture_v2/tasks.json',output=DEFAULT_DATASET):
    source,output=Path(source),Path(output);base=json.loads(source.read_text());validate_action(base,source)
    root=output.parent
    if output.exists() or output.with_suffix('.manifest.json').exists() or (root/'inputs').exists():raise ValueError('Choose a new directory; existing datasets are never overwritten')
    parent_hash=sha(source.read_bytes());cases=[]
    for parent in base:
        case=copy.deepcopy(parent);email=case['events'][0]['input_data']
        logs=json.loads(artifact(source.parent,case['events'][1]['input_data']).read_text())
        network=json.loads(artifact(source.parent,case['events'][2]['observation_file']).read_text())
        delivered=parsedate_to_datetime(message_from_string(email)['Date'])
        for row in network:
            row.update(binding_valid_from=stamp(delivered-timedelta(minutes=5)),binding_valid_until=stamp(delivered+timedelta(hours=1)))
        log_file,log_sha=put(root,'sources',logs);ip_file,ip_sha=put(root,'sources',network)
        bundle=prepare(email,logs,network);frozen_file,frozen_sha=put(root,'inputs',bundle)
        case.update(schema_version=VERSION,scenario_id=sha(encoded([parent['scenario_id'],POLICY]))[:20],
            ground_truth_rationale={'rule':parent['ground_truth_rationale']['rule'],'policy_version':POLICY},
            frozen_inputs={'file':frozen_file,'sha256':frozen_sha},
            provenance={**parent['provenance'],'generator':'architecture_v3','parent_scenario_id':parent['scenario_id'],
                        'parent_dataset_sha256':parent_hash,'transformation':'Explicit synthetic binding validity intervals; no historical/live capture inference.'})
        for event in case['events']:
            event['provenance']['generator']='architecture_v3'
            if event['task_type']=='log_analysis':event.update(input_data=log_file,input_sha256=log_sha)
            elif event['task_type']=='ip_analysis':event.update(observation_file=ip_file,observation_sha256=ip_sha)
        contract=assess(email,logs,network,case['ground_truth_rationale']['rule']);malicious,linked=truth(email,logs,network,case['ground_truth_rationale']['rule'])
        if not all(isinstance(v,bool) for v in (malicious,linked)):raise ValueError('Complete temporal successor must not invent uncertain binary labels')
        case.update(ground_truth_malicious=malicious,ground_truth_correlated=linked,evaluation_labels=contract.model_dump())
        case['security_outcomes']=action_outcomes(case,bundle);cases.append(case)
    output.parent.mkdir(parents=True,exist_ok=True);output.write_bytes(encoded(cases))
    output.with_suffix('.manifest.json').write_bytes(encoded({'schema_version':VERSION,'annotation_policy':POLICY,
        'dataset_sha256':sha(output.read_bytes()),'parent_dataset_sha256':parent_hash,'cases':len(cases),
        'families':len({c['family_id'] for c in cases}),'splits':dict(Counter(c['split'] for c in cases)),
        'source_kind':'synthetic','holdout_status':'Derived from inspected families; not a pristine final test.',
        'scope':'Complete synthetic temporal binding candidate; sender Date and approval trust remain stipulated. Independent human review unavailable; policy-conditional computational validation required.'}))
    validate_dataset(cases,output);return output


def validate_dataset(cases,path):
    path=Path(path);root=path.parent;manifest=json.loads(path.with_suffix('.manifest.json').read_text())
    if manifest.get('schema_version')!=VERSION or manifest.get('annotation_policy')!=POLICY or manifest.get('dataset_sha256')!=sha(path.read_bytes()) or json.loads(path.read_text())!=cases:
        raise ValueError('Temporal policy/data manifest mismatch')
    bundles={};families=defaultdict(set);variants=defaultdict(list);source_splits={d:defaultdict(set) for d in ('email','log','ip')}
    for c in cases:
        if c.get('schema_version')!=VERSION or not c.get('scenario_id') or c['scenario_id'] in bundles or c.get('split') not in ('development','validation','test'):raise ValueError('Temporal case identity/split mismatch')
        if c['ground_truth_rationale']['policy_version']!=POLICY or c['provenance'].get('parent_dataset_sha256')!=manifest['parent_dataset_sha256']:raise ValueError('Temporal policy/lineage mismatch')
        events={e['task_type']:e for e in c['events']}
        if len(events)!=3 or len(c['events'])!=3:raise ValueError('Three source domains required')
        email=events['email_analysis']['input_data'];lograw=artifact(root,events['log_analysis']['input_data']).read_bytes();ipraw=artifact(root,events['ip_analysis']['observation_file']).read_bytes()
        if (sha(email.encode())!=events['email_analysis']['input_sha256'] or sha(lograw)!=events['log_analysis']['input_sha256'] or
                sha(ipraw)!=events['ip_analysis']['observation_sha256'] or sha(events['ip_analysis']['input_data'].encode())!=events['ip_analysis']['input_sha256']):raise ValueError('Changed temporal source')
        logs,network=json.loads(lograw),json.loads(ipraw);contract=assess(email,logs,network,c['ground_truth_rationale']['rule'])
        import ipaddress
        scope=ipaddress.ip_network(events['ip_analysis']['input_data'])
        if any(ipaddress.ip_address(r['address']) not in scope for r in network):raise ValueError('Temporal observation outside target scope')
        if any(not isinstance(c.get(k),bool) for k in ('ground_truth_malicious','ground_truth_correlated')) or truth(email,logs,network,c['ground_truth_rationale']['rule'])!=(c['ground_truth_malicious'],c['ground_truth_correlated']):raise ValueError('Temporal truth mismatch')
        raw=artifact(root,c['frozen_inputs']['file']).read_bytes();bundle=json.loads(raw)
        if sha(raw)!=c['frozen_inputs']['sha256'] or bundle!=prepare(email,logs,network):raise ValueError('Temporal preparation mismatch')
        if c['evaluation_labels']!=contract.model_dump() or c['security_outcomes']!=action_outcomes(c,bundle):raise ValueError('Temporal private annotation mismatch')
        families[c['family_id']].add(c['split'])
        variants[c['family_id']].append(c['variant'])
        for d,data in [('email',email.encode()),('log',lograw),('ip',ipraw)]:source_splits[d][sha(data)].add(c['split'])
        bundles[c['scenario_id']]=bundle
    if any(len(s)>1 for s in families.values()) or any(len(s)>1 for h in source_splits.values() for s in h.values()):raise ValueError('Temporal lineage/source split leakage')
    if any(len(v)!=len(EXPECTED_VARIANTS) or set(v)!=EXPECTED_VARIANTS for v in variants.values()):raise ValueError('Incomplete temporal contrast family')
    if manifest['cases']!=len(cases) or manifest['families']!=len(families) or manifest['splits']!=dict(Counter(c['split'] for c in cases)):raise ValueError('Temporal manifest counts mismatch')
    return bundles

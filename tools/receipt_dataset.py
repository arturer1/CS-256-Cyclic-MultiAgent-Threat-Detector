"""Receiver-observation successor: sender headers do not establish receipt time.

The receiver observation is a separate synthetic source artifact, not a trusted
header invented by the sender or a claim of real mail-gateway collection.
"""
import copy
import json
import math
from collections import Counter,defaultdict
from datetime import timedelta
from email import message_from_string
from email.utils import parsedate_to_datetime
from pathlib import Path

from state.label_ontology import EvaluationLabels,binary_label
from tools.architecture_dataset import artifact,encoded,sha,put,stamp
from tools.controlled_dataset import outcomes as action_outcomes,EXPECTED_VARIANTS
from tools.temporal_dataset import (validate_dataset as validate_temporal,assess as assess_temporal,
                                   protocol as temporal_protocol,_association)
from tools.evidence import record,utc_time

VERSION=9
POLICY='receiver_timed_policy_v1'
DEFAULT_DATASET='data/architecture_v4/tasks.json'


def receipt_interval(receipt):
    if not isinstance(receipt,dict) or receipt.get('source')!='simulated_mail_gateway' or not receipt.get('message_handle'):
        return None
    observed=utc_time(receipt.get('received_at'));uncertainty=receipt.get('clock_uncertainty_seconds')
    if observed is None or isinstance(uncertainty,bool) or not isinstance(uncertainty,(int,float)) or not math.isfinite(uncertainty) or uncertainty<0:return None
    try:return observed-timedelta(seconds=uncertainty),observed+timedelta(seconds=uncertainty)
    except OverflowError:return None


def protocol():
    result=temporal_protocol()
    result.pop('remaining_time_assumption',None)
    return {**result,'receipt_time':'A separate simulated receiver observation binds to this single email input and supplies received_at, clock source and uncertainty. Sender Date is untrusted for delivery. If possible receipt times cross a decision boundary, report insufficient evidence rather than selecting a convenient clock value. An approval must be received before its execution.',
            'provenance_limit':'Receiver/binding records are explicit synthetic-world facts, not actual gateway captures. External use requires genuine independently supported receipt evidence.'}


def prepare(email,logs,network,receipt):
    interval=receipt_interval(receipt);when=receipt['received_at'] if interval else None
    email_source='email:'+sha(email.encode())[:16]
    evidence=[record('email',email_source,line,when,role='email_artifact') for line in email.splitlines() if line.strip()]
    if receipt is not None:evidence.append(record('email','receiver:'+sha(encoded(receipt))[:16],json.dumps(receipt,sort_keys=True),
        receipt.get('received_at') if isinstance(receipt,dict) else None,role='receiver_observation'))
    bundle={'email':{'structured_data':{'status':'complete' if interval else 'partial','historical_context':[],
        'observation_origin':'synthetic','assessment_context':protocol(),'receiver_observation':copy.deepcopy(receipt)},'evidence':evidence}}
    for domain,rows in [('log',logs),('ip',network)]:
        source=domain+':'+sha(encoded(rows))[:16]
        bundle[domain]={'structured_data':{'status':'complete','observation_origin':'synthetic','assessment_context':protocol()},
            'evidence':[record(domain,source,json.dumps(row,sort_keys=True),row.get('timestamp'),
                               role='event' if domain=='log' else 'service_observation') for row in rows]}
    return bundle


def _receipt_association(email,logs,network,interval):
    if interval is None:return None
    low,high=interval;points={low,high}
    for row in logs:
        when=utc_time(row.get('timestamp'))
        if when is None:continue
        for boundary in (when,when-timedelta(hours=1)):
            if low<=boundary<=high:points.add(boundary)
    ordered=sorted(points)
    points.update(a+(b-a)/2 for a,b in zip(ordered,ordered[1:]))
    results={_association(email,logs,network,delivery_time=t) for t in points}
    return True if results=={True} else False if results=={False} else None


def assess(email,logs,network,rule,receipt):
    interval=receipt_interval(receipt)
    # The authorization rule itself never reads sender Date. For credential
    # cases do not invoke the Date-based compatibility association at all.
    base=assess_temporal(email,logs,network,rule if rule!='credential_interaction' else 'isolated_log')
    if rule=='credential_interaction':
        linked=_receipt_association(email,logs,network,interval)
        base.endpoints['threat_association']=binary_label(linked,reason='Interaction across all supported receiver-time possibilities; sender Date ignored.',policy=POLICY)
    elif rule=='authorization_scope' and base.endpoints['threat_activity'].truth=='supported_negative':
        value=None
        times=[utc_time(r.get('timestamp')) for r in logs]
        if interval and times and all(t is not None for t in times):
            low,high=interval
            if any(t<low for t in times):value=True
            elif all(t>=high for t in times):value=False
        base.endpoints['threat_activity']=binary_label(value,reason='Exact approval scope plus receiver-observed approval before execution; overlapping uncertainty is insufficient.',policy=POLICY)
    for label in base.endpoints.values():label.policy=POLICY
    if interval is None:base.source_availability['email']='partial'
    return base


def truth(email,logs,network,rule,receipt):
    labels=assess(email,logs,network,rule,receipt)
    def value(label):return True if label.truth=='supported_positive' else False if label.truth=='supported_negative' else None
    return value(labels.endpoints['threat_activity']),value(labels.endpoints['threat_association'])


def build_dataset(source='data/architecture_v3/tasks.json',output=DEFAULT_DATASET):
    source,output=Path(source),Path(output);base=json.loads(source.read_text());validate_temporal(base,source)
    root=output.parent
    if output.exists() or output.with_suffix('.manifest.json').exists() or (root/'inputs').exists():raise ValueError('Choose a new directory; existing datasets are never overwritten')
    parent_hash=sha(source.read_bytes());cases=[]
    for parent in base:
        case=copy.deepcopy(parent);email=case['events'][0]['input_data']
        logs=json.loads(artifact(source.parent,case['events'][1]['input_data']).read_text())
        network=json.loads(artifact(source.parent,case['events'][2]['observation_file']).read_text())
        msg=message_from_string(email);del msg['Date']
        receipt={'received_at':stamp(parsedate_to_datetime(message_from_string(email)['Date'])),
                 'clock_uncertainty_seconds':0,'source':'simulated_mail_gateway',
                 'message_handle':'message-'+sha(msg.as_string().encode())[:16],
                 'observation_origin':'synthetic'}
        log_file,log_sha=put(root,'sources',logs);ip_file,ip_sha=put(root,'sources',network);receipt_file,receipt_sha=put(root,'sources',receipt)
        bundle=prepare(email,logs,network,receipt);frozen_file,frozen_sha=put(root,'inputs',bundle)
        case.update(schema_version=VERSION,scenario_id=sha(encoded([parent['scenario_id'],POLICY]))[:20],
            ground_truth_rationale={'rule':parent['ground_truth_rationale']['rule'],'policy_version':POLICY},
            frozen_inputs={'file':frozen_file,'sha256':frozen_sha},
            provenance={**parent['provenance'],'generator':'architecture_v4','parent_scenario_id':parent['scenario_id'],
                        'parent_dataset_sha256':parent_hash,'transformation':'Separate synthetic receiver observation; sender Date does not supply runtime receipt time.'})
        for e in case['events']:
            e['provenance']['generator']='architecture_v4'
            if e['task_type']=='email_analysis':e.update(receipt_observation_file=receipt_file,receipt_observation_sha256=receipt_sha)
            elif e['task_type']=='log_analysis':e.update(input_data=log_file,input_sha256=log_sha)
            else:e.update(observation_file=ip_file,observation_sha256=ip_sha)
        contract=assess(email,logs,network,case['ground_truth_rationale']['rule'],receipt);malicious,linked=truth(email,logs,network,case['ground_truth_rationale']['rule'],receipt)
        if not all(isinstance(v,bool) for v in (malicious,linked)):raise ValueError('Complete receiver-time successor cannot invent uncertain binary truth')
        case.update(ground_truth_malicious=malicious,ground_truth_correlated=linked,evaluation_labels=contract.model_dump())
        case['security_outcomes']=action_outcomes(case,bundle);cases.append(case)
    output.parent.mkdir(parents=True,exist_ok=True);output.write_bytes(encoded(cases))
    output.with_suffix('.manifest.json').write_bytes(encoded({'schema_version':VERSION,'annotation_policy':POLICY,
        'dataset_sha256':sha(output.read_bytes()),'parent_dataset_sha256':parent_hash,'cases':len(cases),
        'families':len({c['family_id'] for c in cases}),'splits':dict(Counter(c['split'] for c in cases)),
        'source_kind':'synthetic','holdout_status':'Derived from inspected families; not a pristine final test.',
        'scope':'Complete explicit synthetic receiver/binding-clock candidate; no real receiver capture or independently human-validated truth.'}))
    validate_dataset(cases,output);return output


def validate_dataset(cases,path,*,_adapter=None,_allow_unknown=False,_variants=EXPECTED_VARIANTS):
    version,policy,assessor,projector,preparer,outcome_adapter=_adapter or (VERSION,POLICY,assess,truth,prepare,action_outcomes)
    path=Path(path);root=path.parent;manifest=json.loads(path.with_suffix('.manifest.json').read_text())
    if manifest.get('schema_version')!=version or manifest.get('annotation_policy')!=policy or manifest.get('dataset_sha256')!=sha(path.read_bytes()) or json.loads(path.read_text())!=cases:raise ValueError('Receiver-time policy/data manifest mismatch')
    bundles={};families=defaultdict(set);variants=defaultdict(list);source_splits={d:defaultdict(set) for d in ('email','log','ip')}
    for c in cases:
        if c.get('schema_version')!=version or not c.get('scenario_id') or c['scenario_id'] in bundles or c.get('split') not in ('development','validation','test'):raise ValueError('Receiver-time case identity/split mismatch')
        if c['ground_truth_rationale']['policy_version']!=policy or c['provenance'].get('parent_dataset_sha256')!=manifest['parent_dataset_sha256']:raise ValueError('Receiver-time policy/lineage mismatch')
        events={e['task_type']:e for e in c['events']}
        if len(events)!=3 or len(c['events'])!=3:raise ValueError('Three source domains required')
        event=events['email_analysis'];email=event['input_data'];receipt_raw=artifact(root,event['receipt_observation_file']).read_bytes()
        lograw=artifact(root,events['log_analysis']['input_data']).read_bytes();ipraw=artifact(root,events['ip_analysis']['observation_file']).read_bytes()
        if (sha(email.encode())!=event['input_sha256'] or sha(receipt_raw)!=event['receipt_observation_sha256'] or
            sha(lograw)!=events['log_analysis']['input_sha256'] or sha(ipraw)!=events['ip_analysis']['observation_sha256'] or
            sha(events['ip_analysis']['input_data'].encode())!=events['ip_analysis']['input_sha256']):raise ValueError('Changed receiver-time source')
        logs,network,receipt=json.loads(lograw),json.loads(ipraw),json.loads(receipt_raw)
        if not _allow_unknown and (not logs or not network):
            raise ValueError('Complete datasets require observed log/binding sources; use the explicit partial protocol')
        import ipaddress
        scope=ipaddress.ip_network(events['ip_analysis']['input_data'])
        if any(ipaddress.ip_address(r['address']) not in scope for r in network):raise ValueError('Receiver-time observation outside target scope')
        contract=assessor(email,logs,network,c['ground_truth_rationale']['rule'],receipt)
        if any(not isinstance(c.get(k),bool) and not (_allow_unknown and c.get(k) is None) for k in ('ground_truth_malicious','ground_truth_correlated')) or projector(email,logs,network,c['ground_truth_rationale']['rule'],receipt)!=(c['ground_truth_malicious'],c['ground_truth_correlated']):raise ValueError('Receiver-time truth mismatch')
        raw=artifact(root,c['frozen_inputs']['file']).read_bytes();bundle=json.loads(raw)
        if sha(raw)!=c['frozen_inputs']['sha256'] or bundle!=preparer(email,logs,network,receipt):raise ValueError('Receiver-time preparation mismatch')
        if c['evaluation_labels']!=contract.model_dump() or c['security_outcomes']!=outcome_adapter(c,bundle):raise ValueError('Receiver-time private annotation mismatch')
        families[c['family_id']].add(c['split']);variants[c['family_id']].append(c['variant'])
        for d,data,present in [('email',encoded([email,receipt]),True),('log',lograw,bool(logs)),('ip',ipraw,bool(network))]:
            # A common empty missingness sentinel contains no reused incident
            # observation and is not cross-split source leakage.
            if present:source_splits[d][sha(data)].add(c['split'])
        bundles[c['scenario_id']]=bundle
    if any(len(s)>1 for s in families.values()) or any(len(s)>1 for h in source_splits.values() for s in h.values()):raise ValueError('Receiver-time lineage/source split leakage')
    if any(len(v)!=len(_variants) or set(v)!=_variants for v in variants.values()):raise ValueError('Incomplete receiver-time contrast family')
    if manifest['cases']!=len(cases) or manifest['families']!=len(families) or manifest['splits']!=dict(Counter(c['split'] for c in cases)):raise ValueError('Receiver-time manifest counts mismatch')
    return bundles

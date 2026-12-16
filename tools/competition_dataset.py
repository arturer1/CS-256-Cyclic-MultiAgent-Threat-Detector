"""Source-only multi-event and historical-binding competition successor."""
import copy
import ipaddress
import json
import random
import re
from collections import Counter
from datetime import timedelta
from pathlib import Path
from tools.architecture_dataset import artifact,encoded,sha,put,stamp
from tools.evidence import utc_time
from tools import raw_observation_dataset as raw

TRANSFORMATION='competing_events_and_historical_bindings_v1'
DEFAULT_DATASET='data/architecture_v7/tasks.json'


def other_address(address):
    # Parent session addresses are the two usable IPv4 hosts in one /30.
    value=int(ipaddress.IPv4Address(address))
    if value%4 not in (1,2):raise ValueError('Competition transform requires the parent two-host /30 grammar')
    return str(ipaddress.IPv4Address(value^3))


def other_user(user,offset):
    match=re.fullmatch(r'(.*?)(\d+)',user)
    if not match:raise ValueError('Unsupported synthetic account grammar')
    return match[1]+str(int(match[2])+100+offset)


def competing_logs(rows):
    """No email, network, case ID, label or architecture argument."""
    raw.validate_raw(rows)
    if len(rows)!=1:raise ValueError('Start from the single-event raw parent')
    if rows[0].get('authorization_id'):
        # One approval covers exact requests; unrelated authorized sessions
        # need their own explicit approvals, not silent background assumptions.
        return copy.deepcopy(rows)
    base=rows[0];result=[copy.deepcopy(base)]
    repeated=copy.deepcopy(base);repeated['timestamp']=stamp(utc_time(base['timestamp'])+timedelta(seconds=10))
    result.append(repeated)
    for index in range(14):
        row=copy.deepcopy(base)
        if index%4==0:
            row['user_id']=other_user(base['user_id'],index)
        elif index%4==1:
            row['path']=base['path']+'/section-'+str(index)
            row['request']=base['request'].replace(base['path'],row['path'],1)
        elif index%4==2:
            row['timestamp']=stamp(utc_time(base['timestamp'])-timedelta(days=2+index))
        else:
            row['destination_ip']=other_address(base['destination_ip'])
            row['user_id']=other_user(base['user_id'],index)
        result.append(row)
    for row in result[1:]:
        material={k:v for k,v in row.items() if k!='response_status'}
        row['response_status']=(200,403,429,500)[int(sha(encoded(material))[:8],16)%4]
    random.Random(int(sha(encoded(rows))[:16],16)).shuffle(result)
    raw.validate_raw(result)
    return result


def competing_bindings(network):
    """Historical facts do not supersede the event-time binding by position."""
    result=[]
    for parent in network:
        current=copy.deepcopy(parent);current['dns_observation']='Simulated DNS interval assertion'
        result.append(current)
        for days in (7,30):
            historical=copy.deepcopy(current);at=utc_time(parent['timestamp'])-timedelta(days=days)
            historical.update(timestamp=stamp(at),binding_valid_from=stamp(at-timedelta(minutes=5)),
                binding_valid_until=stamp(at+timedelta(hours=1)),
                address=other_address(parent['address']) if days==7 else parent['address'])
            result.append(historical)
    random.Random(int(sha(encoded(network))[:16],16)).shuffle(result)
    return result


def build_dataset(source='data/architecture_v6/tasks.json',output=DEFAULT_DATASET):
    source,output=Path(source),Path(output);root=output.parent
    parents=json.loads(source.read_text());raw.validate_dataset(parents,source)
    if output.exists() or output.with_suffix('.manifest.json').exists() or (root/'inputs').exists():
        raise ValueError('Choose a new competition directory; previous datasets are immutable')
    parent_hash=sha(source.read_bytes());cases=[]
    for parent in parents:
        case=copy.deepcopy(parent);events={e['task_type']:e for e in case['events']}
        email=events['email_analysis']['input_data']
        rows=competing_logs(json.loads(artifact(source.parent,events['log_analysis']['input_data']).read_text()))
        network=competing_bindings(json.loads(artifact(source.parent,events['ip_analysis']['observation_file']).read_text()))
        receipt=json.loads(artifact(source.parent,events['email_analysis']['receipt_observation_file']).read_text())
        bundle=raw.prepare(email,rows,network,receipt)
        log_file,log_hash=put(root,'sources',rows);net_file,net_hash=put(root,'sources',network)
        receipt_file,receipt_hash=put(root,'sources',receipt);frozen_file,frozen_hash=put(root,'inputs',bundle)
        events['log_analysis'].update(input_data=log_file,input_sha256=log_hash)
        events['ip_analysis'].update(observation_file=net_file,observation_sha256=net_hash)
        events['email_analysis'].update(receipt_observation_file=receipt_file,receipt_observation_sha256=receipt_hash)
        for event in case['events']:event['provenance']['generator']='architecture_v7'
        case.update(scenario_id=sha(encoded([parent['scenario_id'],TRANSFORMATION]))[:20],
            frozen_inputs={'file':frozen_file,'sha256':frozen_hash},
            provenance={**parent['provenance'],'generator':'architecture_v7','parent_scenario_id':parent['scenario_id'],
                'parent_dataset_sha256':parent_hash,'transformation':TRANSFORMATION})
        if raw.truth(email,rows,network,case['ground_truth_rationale']['rule'],receipt)!=(parent['ground_truth_malicious'],parent['ground_truth_correlated']):
            raise ValueError('Competition/background introduced a different policy target')
        case['evaluation_labels']=raw.assess(email,rows,network,case['ground_truth_rationale']['rule'],receipt).model_dump()
        case['security_outcomes']=raw.outcomes(case,bundle);cases.append(case)
    output.parent.mkdir(parents=True,exist_ok=True);output.write_bytes(encoded(cases))
    output.with_suffix('.manifest.json').write_bytes(encoded({'schema_version':raw.VERSION,'annotation_policy':raw.POLICY,
        'data_version':'architecture_v7','dataset_sha256':sha(output.read_bytes()),'parent_dataset_sha256':parent_hash,
        'cases':len(cases),'families':len({c['family_id'] for c in cases}),'splits':dict(Counter(c['split'] for c in cases)),
        'source_kind':'synthetic','holdout_status':'Source-only successor of inspected families, not unseen data.',
        'transformation':TRANSFORMATION,'nonapproval_log_records':16,'authorization_log_records':1,
        'network_records_per_case':6,
        'scope':'Two repeated interaction candidates plus user/resource/time/infrastructure competitors and historical bindings. Approval sessions remain exact single-request controls. Context/budget validation required before default registration.'}))
    raw.validate_dataset(cases,output)
    from tools.semantic_validation import check_dataset
    report=check_dataset(output)
    if not report['passed']:raise ValueError('Separate competition source validation failed: '+report['issues'][0]['reason'])
    return output

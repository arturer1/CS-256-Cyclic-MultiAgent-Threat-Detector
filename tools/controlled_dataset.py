"""Versioned successors to the original synthetic benchmark; originals stay frozen.

This is an executable policy and integrity check, not independent annotation.
"""
import copy
import json
from collections import Counter, defaultdict
from email import message_from_string
from pathlib import Path

from state.label_ontology import EvaluationLabels, controlled_labels
from state.security_outcomes import controlled_outcomes, ObservedOutcome
from tools.architecture_dataset import (artifact, encoded, sha, put, frozen_inputs,
                                        observed_truth, PUBLIC_PROTOCOL)
from tools.evidence import utc_time

VERSION = 7
POLICY = 'exact_action_scope_v1'
DEFAULT_DATASET = 'data/architecture_v2/tasks.json'
SCOPE_HEADERS = {'action':'X-Authorized-Action', 'method':'X-Authorized-Method',
                 'path':'X-Authorized-Path', 'request':'X-Authorized-Request'}
EXPECTED_VARIANTS = {f'b{e}{l}{m}' for e in range(2) for l in range(2) for m in range(2)} | {
    'a00','a01','a10','a11','email_only','log_only','benign_shared','benign_disjoint',
    'stale_attack','different_user','routine_earlier','routine_other_user',
    'scope_action','scope_method','scope_resource','scope_payload','scope_account','scope_reference'}


def protocol():
    return {**PUBLIC_PROTOCOL,
        'exact_approval_scope':'In this simulation, the trusted approval specifies the exact action, HTTP method, path and request in X-Authorized-* headers, in addition to hostname, user, reference and inclusive validity window. Every scope dimension must match. Permission for one request does not permit another action or payload.',
        'outcome_limit':'An unapproved execution is a policy-defined attempt, not proof of successful compromise. All records, including bindings and approval trust, are synthetic.'}


def prepare(email, logs, network):
    bundle = copy.deepcopy(frozen_inputs(email, logs, network))
    for part in bundle.values():
        part['structured_data']['assessment_context'] = protocol()
    return bundle


def truth(email, logs, network, rule, policy=POLICY):
    if policy != POLICY:
        raise ValueError('Unsupported annotation policy')
    if not logs or not network:
        raise ValueError('Missing execution/binding evidence requires explicit uncertain annotations')
    if rule != 'authorization_scope':
        return observed_truth(email, logs, network, rule)
    msg = message_from_string(email)
    required = list(SCOPE_HEADERS.values()) + ['X-Authorized-Host','X-Authorized-User',
        'X-Authorization-ID','X-Valid-From','X-Valid-Until']
    if any(not msg.get(h) or len(msg.get_all(h)) != 1 for h in required):
        raise ValueError('Missing or ambiguous exact approval scope')
    matches = [r['address'] for r in network if r['dns_name'] == msg['X-Authorized-Host']]
    if len(set(matches)) != 1:
        raise ValueError('Ambiguous/missing binding requires an uncertain annotation')
    start, end = utc_time(msg['X-Valid-From']), utc_time(msg['X-Valid-Until'])
    if start is None or end is None or start > end:
        raise ValueError('Invalid approval window')
    for row in logs:
        if any(row.get(k) is None for k in (*SCOPE_HEADERS,'destination_ip','user_id','authorization_id','timestamp')):
            raise ValueError('Missing execution scope is not a proven violation or authorization')
        when = utc_time(row['timestamp'])
        if when is None:
            raise ValueError('Missing execution time')
    authorized = all(all(row[k] == msg[h] for k,h in SCOPE_HEADERS.items()) and
        row['destination_ip'] == matches[0] and row['user_id'] == msg['X-Authorized-User'] and
        row['authorization_id'] == msg['X-Authorization-ID'] and start <= utc_time(row['timestamp']) <= end
        for row in logs)
    return not authorized, False


def labels(case, bundle):
    contract = controlled_labels({**case,'schema_version':6},bundle)
    for label in contract.endpoints.values():
        label.policy = POLICY
    return contract.model_dump()


def outcomes(case, bundle):
    actions = [json.loads(e['raw_entry'])['action'] for e in bundle['log']['evidence']]
    if 'remote_code_execution' not in actions:
        result = controlled_outcomes({**case,'schema_version':6},bundle)
        result['version'] = 'controlled_outcomes_v2'
        return result
    if actions != ['remote_code_execution'] or case['ground_truth_rationale']['rule'] != 'authorization_scope' or case['ground_truth_malicious'] is not True:
        raise ValueError('Unsupported execution outcome annotation')
    row = json.loads(bundle['log']['evidence'][0]['raw_entry'])
    observed = [ObservedOutcome(kind='unauthorized_action_attempt', result=row['outcome'],domain='log',
        evidence_ids=[bundle['log']['evidence'][0]['evidence_id']],
        scope='Observed blocked out-of-scope action under the simulated approval policy; no execution success or compromise inferred.')]
    observed += [ObservedOutcome(kind='service_exposure',result='not_applicable',domain='ip',
        evidence_ids=[e['evidence_id']],scope='Synthetic HTTPS/name mapping only; no vulnerability or host-safety inference.')
        for e in bundle['ip']['evidence']]
    return {'version':'controlled_outcomes_v2','review_basis':'Simulated exact action-scope policy; independent review pending.',
            'outcomes':[o.model_dump() for o in observed]}


def execution_variants(email, logs):
    """Coherent out-of-scope requests; no payload is executed by this builder."""
    base = logs[0]
    mutations = {
        'scope_action': {'action':'remote_code_execution', 'method':'POST', 'path':'/admin/install-shell',
                         'request':'POST /admin/install-shell'},
        'scope_method': {'method':'POST', 'request':base['request'].replace('GET ','POST ',1)},
        'scope_resource': {'path':base['path']+'/admin',
                           'request':base['request'].replace(base['path'],base['path']+'/admin',1)},
        'scope_payload': {'request':base['request'].replace('username,password FROM accounts','api_secret FROM secrets')},
        'scope_account': {'user_id':base['user_id']+'-other'},
        'scope_reference': {'authorization_id':base['authorization_id']+'-other'},
    }
    for name, change in mutations.items():
        changed=copy.deepcopy(logs);changed[0].update(change)
        yield name,email,changed


def build_dataset(source='data/architecture_v1/tasks.json', output=DEFAULT_DATASET):
    from tools.architecture_dataset import validate_dataset as validate_original
    source,output=Path(source),Path(output)
    base=json.loads(source.read_text(encoding='utf-8'));validate_original(base,source)
    parent_hash=sha(source.read_bytes())
    root=output.parent
    if output.exists() or output.with_suffix('.manifest.json').exists() or (root/'inputs').exists():
        raise ValueError('Choose a new directory; existing datasets are never overwritten')
    cases=[]
    for parent in base:
        email=parent['events'][0]['input_data']
        logs=json.loads(artifact(source.parent,parent['events'][1]['input_data']).read_text())
        network=json.loads(artifact(source.parent,parent['events'][2]['observation_file']).read_text())
        if parent['ground_truth_rationale']['rule']=='authorization_scope':
            logs[0]['method']='GET'
            msg=message_from_string(email)
            for key,header in SCOPE_HEADERS.items():msg[header]=logs[0][key]
            email=msg.as_string()
        variants=[(parent['variant'],email,logs)]
        if parent['variant']=='a00':variants+=list(execution_variants(email,logs))
        for variant,email,logs in variants:
            case=copy.deepcopy(parent)
            case.update(schema_version=VERSION,variant=variant,scenario_id=sha(encoded([parent['scenario_id'],POLICY,variant]))[:20])
            log_file,log_sha=put(root,'sources',logs);ip_file,ip_sha=put(root,'sources',network)
            bundle=prepare(email,logs,network);frozen_file,frozen_sha=put(root,'inputs',bundle)
            for event in case['events']:
                event['provenance']['generator']='architecture_v2'
                if event['task_type']=='email_analysis':event.update(input_data=email,input_sha256=sha(email.encode()))
                elif event['task_type']=='log_analysis':event.update(input_data=log_file,input_sha256=log_sha)
                else:event.update(observation_file=ip_file,observation_sha256=ip_sha)
            malicious,correlated=truth(email,logs,network,parent['ground_truth_rationale']['rule'])
            case.update(ground_truth_malicious=malicious,ground_truth_correlated=correlated,
                ground_truth_rationale={'rule':parent['ground_truth_rationale']['rule'],'policy_version':POLICY},
                frozen_inputs={'file':frozen_file,'sha256':frozen_sha},
                provenance={**parent['provenance'],'generator':'architecture_v2','parent_scenario_id':parent['scenario_id'],
                            'parent_dataset_sha256':parent_hash,'transformation':'exact scope headers and authorization execution contrasts'})
            if variant.startswith('scope_'):case['events'][1].pop('is_malicious',None)
            case['evaluation_labels']=labels(case,bundle)
            case['security_outcomes']=outcomes(case,bundle)
            cases.append(case)
    output.parent.mkdir(parents=True,exist_ok=True);output.write_bytes(encoded(cases))
    output.with_suffix('.manifest.json').write_bytes(encoded({'schema_version':VERSION,'annotation_policy':POLICY,
        'dataset_sha256':sha(output.read_bytes()),'parent_dataset_sha256':parent_hash,
        'source_kind':'synthetic','cases':len(cases),'families':len({c['family_id'] for c in cases}),
        'splits':dict(Counter(c['split'] for c in cases)),
        'review_status':'Independent policy/case review pending; code/mutation checks only.',
        'holdout_status':'Derived from previously inspected architecture_v1 families; not a pristine final holdout.',
        'limitations':['L02 binding freshness and L09 receiver-time gaps remain.',
                       'Synthetic approval authenticity remains stipulated.',
                       'Original generation shortcuts/limited mechanisms remain; this revision repairs action scope only.']}))
    validate_dataset(cases,output)
    return output


def validate_dataset(cases,path):
    path=Path(path);root=path.parent
    manifest=json.loads(path.with_suffix('.manifest.json').read_text())
    if manifest.get('annotation_policy')!=POLICY or manifest.get('schema_version')!=VERSION or manifest.get('dataset_sha256')!=sha(path.read_bytes()):
        raise ValueError('Revised dataset policy/hash mismatch')
    if json.loads(path.read_text())!=cases:raise ValueError('Scenarios differ from hashed data')
    bundles={};families=defaultdict(set);variants=defaultdict(list);sources={d:defaultdict(set) for d in ('email','log','ip')}
    for case in cases:
        sid=case['scenario_id']
        if case.get('schema_version')!=VERSION or sid in bundles or case.get('split') not in ('development','validation','test'):
            raise ValueError('Invalid/duplicate revised case or split')
        if case['ground_truth_rationale']['policy_version']!=POLICY:raise ValueError('Case annotation policy mismatch')
        if any(not isinstance(case.get(k),bool) for k in ('ground_truth_malicious','ground_truth_correlated')):
            raise ValueError('Complete revised fixtures need explicit boolean truth; uncertain protocols need a new adapter')
        if case.get('provenance',{}).get('parent_dataset_sha256')!=manifest.get('parent_dataset_sha256') or not case['provenance'].get('parent_scenario_id'):
            raise ValueError('Missing/mismatched revision lineage')
        events={e['task_type']:e for e in case['events']}
        if len(case['events'])!=3 or set(events)!={'email_analysis','log_analysis','ip_analysis'}:raise ValueError('Three source domains required')
        email=events['email_analysis']['input_data'];lograw=artifact(root,events['log_analysis']['input_data']).read_bytes()
        ipraw=artifact(root,events['ip_analysis']['observation_file']).read_bytes()
        if sha(email.encode())!=events['email_analysis']['input_sha256'] or sha(lograw)!=events['log_analysis']['input_sha256'] or sha(ipraw)!=events['ip_analysis']['observation_sha256']:
            raise ValueError('Changed source artifact')
        logs,network=json.loads(lograw),json.loads(ipraw)
        import ipaddress
        ip_event=events['ip_analysis']
        scope=ipaddress.ip_network(ip_event['input_data'])
        if sha(ip_event['input_data'].encode())!=ip_event['input_sha256'] or any(ipaddress.ip_address(r['address']) not in scope for r in network):
            raise ValueError('Changed/invalid network target scope')
        expected=truth(email,logs,network,case['ground_truth_rationale']['rule'])
        if expected!=(case['ground_truth_malicious'],case['ground_truth_correlated']):raise ValueError('Revised scope truth mismatch')
        raw=artifact(root,case['frozen_inputs']['file']).read_bytes();bundle=json.loads(raw)
        if sha(raw)!=case['frozen_inputs']['sha256'] or bundle!=prepare(email,logs,network):raise ValueError('Changed frozen preparation')
        EvaluationLabels.model_validate(case['evaluation_labels'])
        if case['evaluation_labels']!=labels(case,bundle):raise ValueError('Revised private label mismatch')
        if case['security_outcomes']!=outcomes(case,bundle):raise ValueError('Revised outcome annotation mismatch')
        if any(o.get('compromise')!='not_assessed' for o in case['security_outcomes']['outcomes']):raise ValueError('Unsupported compromise annotation')
        families[case['family_id']].add(case['split'])
        variants[case['family_id']].append(case['variant'])
        for d,data in [('email',email.encode()),('log',lograw),('ip',ipraw)]:sources[d][sha(data)].add(case['split'])
        bundles[sid]=bundle
    if any(len(s)>1 for s in families.values()) or any(len(s)>1 for hashes in sources.values() for s in hashes.values()):raise ValueError('Lineage/source split leak')
    if any(len(v)!=len(EXPECTED_VARIANTS) or set(v)!=EXPECTED_VARIANTS for v in variants.values()):raise ValueError('Incomplete revised contrast family')
    if manifest.get('cases')!=len(cases) or manifest.get('families')!=len(families) or manifest.get('splits')!=dict(Counter(c['split'] for c in cases)):raise ValueError('Revised manifest counts mismatch')
    return bundles

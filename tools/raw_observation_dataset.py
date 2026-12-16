"""Complete synthetic HTTP-observation successor, without upstream threat labels."""
import copy
import json
import ipaddress
from collections import Counter
from email import message_from_string
from pathlib import Path
from urllib.parse import urlsplit
from tools.architecture_dataset import artifact,encoded,sha,put
from tools import receipt_dataset as receiver
from state.security_outcomes import ObservedOutcome

VERSION=10
POLICY='raw_http_policy_v1'
DEFAULT_DATASET='data/architecture_v6/tasks.json'
CREDENTIAL_FIELDS=frozenset(('password','mfa_code','otp','totp','authenticator_code','backup_code',
    'recovery_code','private_key','ssh_private_key','session_cookie','session_export',
    'api_secret','api_token','session_access_token'))
ALLOWED_RECEIVERS=('192.0.2.250',)
RAW_KEYS=frozenset(('action','method','path','request','source_ip','destination_ip','timestamp',
    'user_id','submitted_fields','response_status','authorization_id'))


def protocol():
    return {**receiver.protocol(),
        'approval_assumption':'Authenticated internal approvals are trusted simulation records for the exact HTTP request, host, account, reference and interval. Requests outside that scope are policy violations. This does not authenticate real emails or infer real operator intent.',
        'detection_scope':'A request to disclose work authentication material in the supplied external email is policy-defined threat activity. HTTP requests carrying credential form fields outside the complete trusted receiver allowlist are attempted policy violations. Exact authorized HTTP assessment requests are permitted. Preserve isolated activity; neither shared infrastructure nor HTTP response status establishes compromise.',
        'raw_http_policy':{'version':POLICY,'action':'http_request','credential_field_names':sorted(CREDENTIAL_FIELDS),
            'allowed_credential_receivers':list(ALLOWED_RECEIVERS),
            'response_semantics':'HTTP response status is independent telemetry. 200 is transport delivery, not successful authentication, exploitation or compromise.'}}


def raw_request(row):
    """Source-only translation; gold, other domains and architecture are absent."""
    method=row.get('method') or (row.get('request') or 'GET').split(' ',1)[0]
    result={k:copy.deepcopy(row[k]) for k in ('source_ip','destination_ip','timestamp','user_id','path','authorization_id') if k in row}
    fields=row.get('submitted_fields','')
    if not isinstance(fields,str):raise ValueError('Unsupported parent form field representation')
    result.update(action='http_request',method=method,request=row.get('request') or method+' '+row['path'],
        submitted_fields=sorted(set(fields.split(','))) if fields else [])
    # Old blocked/success outcomes are construction-correlated. This new raw
    # response is an explicitly synthesized source-only independent factor.
    result['response_status']=(200,403,429,500)[int(sha(encoded(result))[:8],16)%4]
    return result


def validate_raw(rows):
    if not isinstance(rows,list) or not rows:raise ValueError('Complete raw component requires observations')
    for row in rows:
        if not isinstance(row,dict) or set(row)-RAW_KEYS or RAW_KEYS-{'authorization_id'}-set(row):
            raise ValueError('Unsupported raw HTTP fields or missing observation')
        fields=row['submitted_fields']
        if (row['action']!='http_request' or not isinstance(fields,list) or
            any(not isinstance(f,str) or not f for f in fields) or len(set(fields))!=len(fields)):
            raise ValueError('Raw HTTP action/form representation is invalid')
        if not isinstance(row['response_status'],int) or isinstance(row['response_status'],bool) or not 100<=row['response_status']<=599:
            raise ValueError('Raw response status is invalid')
        request=row['request'].split(' ',2)
        if len(request)<2 or request[0]!=row['method'] or urlsplit(request[1]).path!=row['path']:
            raise ValueError('Raw request method/path disagree')
        if any(not isinstance(row[k],str) or not row[k] for k in ('source_ip','destination_ip','user_id','timestamp','method','path')):
            raise ValueError('Raw interaction fields are invalid')
        ipaddress.ip_address(row['source_ip']);ipaddress.ip_address(row['destination_ip'])


def secret_attempt(row):
    return bool(set(row['submitted_fields'])&CREDENTIAL_FIELDS) and row['destination_ip'] not in ALLOWED_RECEIVERS


def _policy_rows(email,rows):
    validate_raw(rows)
    authorization=bool(message_from_string(email).get('X-Authorization-ID'))
    if authorization and any(r['submitted_fields'] for r in rows):
        raise ValueError('Combined approval/credential policies require a separate annotation adapter')
    result=copy.deepcopy(rows)
    if not authorization:
        for row in result:row['action']='blocked_secret_submission' if secret_attempt(row) else 'document_fetch'
    return result


def prepare(email,rows,network,receipt):
    validate_raw(rows)
    result=receiver.prepare(email,rows,network,receipt)
    for part in result.values():part['structured_data']['assessment_context']=protocol()
    return result


def assess(email,rows,network,rule,receipt):
    result=receiver.assess(email,_policy_rows(email,rows),network,rule,receipt)
    for label in result.endpoints.values():label.policy=POLICY
    return apply_email_gate(result,email,rows,rule)


def apply_email_gate(labels,email,rows,rule):
    """A known failed email gate excludes association, not independent activity."""
    from tools.native_email import excludes_credential_link
    from state.label_ontology import binary_label
    if rule=='credential_interaction' and excludes_credential_link(email):
        for endpoint,value in [('threat_association',False),('threat_activity',any(secret_attempt(r) for r in rows))]:
            labels.endpoints[endpoint]=binary_label(value,
                reason='Known email target exclusion; independent observed protected submissions remain activity.',
                policy=labels.endpoints[endpoint].policy)
    return labels


def truth(email,rows,network,rule,receipt):
    labels=assess(email,rows,network,rule,receipt)
    convert=lambda l:True if l.truth=='supported_positive' else False if l.truth=='supported_negative' else None
    return convert(labels.endpoints['threat_activity']),convert(labels.endpoints['threat_association'])


def outcomes(case,bundle):
    result=[]
    if case['ground_truth_rationale']['rule']=='credential_interaction':
        result.append(ObservedOutcome(kind='credential_disclosure_request',result='not_applicable',domain='email',
            evidence_ids=[e['evidence_id'] for e in bundle['email']['evidence']],scope='Simulated work-authentication disclosure request; no successful disclosure/compromise inferred.'))
    for item in bundle['log']['evidence']:
        row=json.loads(item['raw_entry'])
        if case['ground_truth_rationale']['rule']=='authorization_scope':
            kind='unauthorized_request_attempt' if case['ground_truth_malicious'] else 'authorized_request'
        else:kind='secret_submission_attempt' if secret_attempt(row) else 'routine_document_access'
        observed='success' if row['response_status']==200 else 'blocked' if row['response_status'] in (403,429) else 'unknown'
        result.append(ObservedOutcome(kind=kind,result=observed,domain='log',evidence_ids=[item['evidence_id']],
            scope='Raw HTTP attempt and policy status; outcome summarizes HTTP response only, never authentication, exploit success or compromise.'))
    for item in bundle['ip']['evidence']:
        result.append(ObservedOutcome(kind='service_exposure',result='not_applicable',domain='ip',evidence_ids=[item['evidence_id']],
            scope='Synthetic HTTPS/binding observation; no vulnerability/host safety inference.'))
    return {'version':'raw_http_outcomes_v1','review_basis':'Declared synthetic raw HTTP policy and separate executable validation; no human review.',
        'outcomes':[o.model_dump() for o in result]}


def validate_dataset(cases,path):
    return receiver.validate_dataset(cases,path,_adapter=(VERSION,POLICY,assess,truth,prepare,outcomes))


def build_dataset(source='data/architecture_v5/tasks.json',output=DEFAULT_DATASET):
    source,output=Path(source),Path(output);root=output.parent
    base=json.loads(source.read_text());receiver.validate_dataset(base,source)
    if output.exists() or output.with_suffix('.manifest.json').exists() or (root/'inputs').exists():
        raise ValueError('Choose a new raw-observation directory; existing data is immutable')
    parent_hash=sha(source.read_bytes());cases=[]
    for parent in base:
        case=copy.deepcopy(parent);events={e['task_type']:e for e in case['events']}
        email=events['email_analysis']['input_data'].replace('X-Authorized-Action: sql_injection_probe','X-Authorized-Action: http_request')
        rows=[raw_request(r) for r in json.loads(artifact(source.parent,events['log_analysis']['input_data']).read_text())]
        network=json.loads(artifact(source.parent,events['ip_analysis']['observation_file']).read_text())
        receipt=json.loads(artifact(source.parent,events['email_analysis']['receipt_observation_file']).read_text())
        msg=message_from_string(email);del msg['Date'];receipt['message_handle']='message-'+sha(msg.as_string().encode())[:16]
        bundle=prepare(email,rows,network,receipt);frozen_file,frozen_hash=put(root,'inputs',bundle)
        log_file,log_hash=put(root,'sources',rows);net_file,net_hash=put(root,'sources',network);receipt_file,receipt_hash=put(root,'sources',receipt)
        events['email_analysis'].update(input_data=email,input_sha256=sha(email.encode()),receipt_observation_file=receipt_file,receipt_observation_sha256=receipt_hash)
        events['log_analysis'].update(input_data=log_file,input_sha256=log_hash)
        events['ip_analysis'].update(observation_file=net_file,observation_sha256=net_hash)
        for event in case['events']:event['provenance']['generator']='architecture_v6'
        case.update(schema_version=VERSION,scenario_id=sha(encoded([parent['scenario_id'],POLICY]))[:20],
            ground_truth_rationale={'rule':parent['ground_truth_rationale']['rule'],'policy_version':POLICY},
            frozen_inputs={'file':frozen_file,'sha256':frozen_hash},
            provenance={**parent['provenance'],'generator':'architecture_v6','parent_scenario_id':parent['scenario_id'],
                'parent_dataset_sha256':parent_hash,'transformation':'raw_http_observations_v1; response status independently synthesized from source content, no gold input.'})
        contract=assess(email,rows,network,case['ground_truth_rationale']['rule'],receipt)
        if truth(email,rows,network,case['ground_truth_rationale']['rule'],receipt)!=(parent['ground_truth_malicious'],parent['ground_truth_correlated']):
            raise ValueError('Raw observation successor changed the declared activity/association target')
        case['evaluation_labels']=contract.model_dump();case['security_outcomes']=outcomes(case,bundle);cases.append(case)
    output.parent.mkdir(parents=True,exist_ok=True);output.write_bytes(encoded(cases))
    output.with_suffix('.manifest.json').write_bytes(encoded({'schema_version':VERSION,'annotation_policy':POLICY,
        'data_version':'architecture_v6','dataset_sha256':sha(output.read_bytes()),'parent_dataset_sha256':parent_hash,
        'cases':len(cases),'families':len({c['family_id'] for c in cases}),'splits':dict(Counter(c['split'] for c in cases)),
        'source_kind':'synthetic','holdout_status':'Inspected lineage, not an unseen holdout.',
        'response_status_origin':'Source-only deterministic synthetic assignment, not preserved parent sensor outcome.',
        'scope':'Complete raw HTTP observation policy; no empirical telemetry or independent human label validity.'}))
    validate_dataset(cases,output)
    from tools.semantic_validation import check_dataset
    checked=check_dataset(output)
    if not checked['passed']:raise ValueError('Separate raw-source validation failed: '+checked['issues'][0]['reason'])
    return output

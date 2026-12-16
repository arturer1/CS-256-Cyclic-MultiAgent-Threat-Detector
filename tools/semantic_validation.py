"""Second implementation of the declared receiver-timed synthetic policy.

Only standard-library imports: no generator, preparation, oracle or detector.
This reduces shared coding errors; it is authored by the same project assistant
and is NOT independent human validation or evidence of real-world correctness.
"""
import hashlib
import itertools
import ipaddress
import json
import re
from collections import Counter,defaultdict
from datetime import datetime,timedelta,timezone
from email import message_from_string
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit

SPECIFICATION='receiver_policy_semantics_v1'
PRIVATE={'ground_truth_malicious','ground_truth_correlated','ground_truth_rationale',
         'evaluation_labels','security_outcomes','scenario_id','scenario_type','family_id','variant','split','expected_result'}


def _time(raw):
    if not isinstance(raw,str):return None
    try:
        value=datetime.fromisoformat(raw.replace('Z','+00:00'))
        return value.astimezone(timezone.utc) if value.tzinfo is not None else None
    except (ValueError,TypeError):return None


def _digest(raw):return hashlib.sha256(raw).hexdigest()


def _read(root,name):
    path=(root/name).resolve()
    if not path.is_relative_to(root):raise ValueError('Source artifact escapes bundle')
    return path.read_bytes()


def _address(records,host,at):
    applicable=[]
    for r in records:
        if r.get('dns_name','').lower().rstrip('.')!=host.lower().rstrip('.'):continue
        capture,first,last=map(_time,(r.get('timestamp'),r.get('binding_valid_from'),r.get('binding_valid_until')))
        if capture is None or first is None or last is None or not first<=capture<=last:return None
        if first<=at<=last and capture<=at:applicable.append(r.get('address'))
    distinct=set(applicable)
    return distinct.pop() if len(distinct)==1 and None not in distinct else None


def _clock(receipt):
    import math
    if receipt.get('source')!='simulated_mail_gateway' or not receipt.get('message_handle'):return None
    instant=_time(receipt.get('received_at'));error=receipt.get('clock_uncertainty_seconds')
    if instant is None or isinstance(error,bool) or not isinstance(error,(int,float)) or not math.isfinite(error) or error<0:return None
    try:return instant-timedelta(seconds=error),instant+timedelta(seconds=error)
    except OverflowError:return None


def _submission(row,raw_policy=False):
    if not raw_policy:return row.get('action')=='blocked_secret_submission'
    fields=row.get('submitted_fields')
    protected={'password','mfa_code','otp','totp','authenticator_code','backup_code','recovery_code',
        'private_key','ssh_private_key','session_cookie','session_export','api_secret','api_token','session_access_token'}
    return (row.get('action')=='http_request' and isinstance(fields,list) and
            any(isinstance(f,str) and f in protected for f in fields) and row.get('destination_ip')!='192.0.2.250')


def _association(msg,rows,network,clock,raw_policy=False):
    if clock is None or not rows:return None
    body=msg.get_payload();links=re.findall(r'https://[^\s]+',body) if isinstance(body,str) else []
    if len(links)!=1:return None
    link=urlsplit(links[0].rstrip('.'));account=parseaddr(msg.get('To',''))[1].split('@')[0]
    if not account or not link.hostname:return None
    low,high=clock;possibilities=[]
    for r in rows:
        if any(r.get(k) is None for k in ('action','destination_ip','user_id','path','timestamp')):
            possibilities.append(None);continue
        event=_time(r['timestamp'])
        if event is None:possibilities.append(None);continue
        if not _submission(r,raw_policy) or r['user_id']!=account or r['path']!=link.path:
            possibilities.append(False);continue
        # Analytical interval intersection, separate from the production rule's
        # boundary/interior enumeration. Receipt must lie in [event-1h,event].
        earliest=event-timedelta(hours=1)
        if high<earliest or low>event:possibilities.append(False);continue
        address=_address(network,link.hostname,event)
        if address is None:possibilities.append(None)
        elif address!=r['destination_ip']:possibilities.append(False)
        elif earliest<=low<=high<=event:possibilities.append(True)
        else:possibilities.append(None)
    return True if True in possibilities else None if None in possibilities else False


def _authorization(msg,rows,network,clock):
    headers=['X-Authorized-Action','X-Authorized-Method','X-Authorized-Path','X-Authorized-Request',
             'X-Authorized-Host','X-Authorized-User','X-Authorization-ID','X-Valid-From','X-Valid-Until']
    if not rows or any(len(msg.get_all(h,[]))!=1 or not msg[h] for h in headers):return None
    first,last=_time(msg['X-Valid-From']),_time(msg['X-Valid-Until'])
    if first is None or last is None or first>last:return None
    statuses=[]
    for r in rows:
        keys=['action','method','path','request','destination_ip','user_id','authorization_id','timestamp']
        if any(r.get(k) is None for k in keys):statuses.append(None);continue
        event=_time(r['timestamp'])
        if event is None:statuses.append(None);continue
        permitted=[r['action']==msg['X-Authorized-Action'],r['method']==msg['X-Authorized-Method'],
                   r['path']==msg['X-Authorized-Path'],r['request']==msg['X-Authorized-Request'],
                   r['user_id']==msg['X-Authorized-User'],r['authorization_id']==msg['X-Authorization-ID'],
                   first<=event<=last]
        if not all(permitted):statuses.append(True);continue
        address=_address(network,msg['X-Authorized-Host'],event)
        if address is None:statuses.append(None);continue
        if address!=r['destination_ip']:statuses.append(True);continue
        if clock is None:statuses.append(None)
        elif event<clock[0]:statuses.append(True)
        elif event>=clock[1]:statuses.append(False)
        else:statuses.append(None)
    return True if True in statuses else None if None in statuses else False


def source_targets(email,rows,network,receipt,*,raw_policy=False):
    """Infer the supported fixture grammar from source content, not case labels."""
    msg=message_from_string(email);body=msg.get_payload()
    if not isinstance(body,str):raise ValueError('Unspecified multipart grammar')
    issues=[];clock=_clock(receipt)
    # The simulated gateway's deterministic handle binds this artifact to the
    # message independently of sender Date; no real attestation is implied.
    without_date=message_from_string(email);del without_date['Date']
    expected_handle='message-'+_digest(without_date.as_string().encode())[:16]
    if receipt.get('message_handle')!=expected_handle:issues.append('Receiver handle does not identify the supplied message')
    for r in rows:
        if raw_policy:
            required={'action','method','path','request','source_ip','destination_ip','timestamp','user_id','submitted_fields','response_status'}
            if not required<=set(r) or set(r)-required-{'authorization_id'}:
                issues.append('Raw HTTP fields missing or include upstream conclusions')
            fields=r.get('submitted_fields')
            if not isinstance(fields,list) or any(not isinstance(f,str) or not f for f in fields) or len(fields)!=len(set(fields)):
                issues.append('Unsupported raw form field observations')
            status=r.get('response_status')
            if isinstance(status,bool) or not isinstance(status,int) or not 100<=status<=599:
                issues.append('Unsupported raw HTTP response status')
            try:
                ipaddress.ip_address(r.get('source_ip'));ipaddress.ip_address(r.get('destination_ip'))
            except ValueError:issues.append('Invalid raw HTTP source/destination address')
        request=r.get('request')
        if isinstance(request,str):
            pieces=request.split(' ',2)
            if len(pieces)<2:issues.append('Malformed request observation')
            else:
                if r.get('method') is not None and pieces[0]!=r['method']:issues.append('Observed method contradicts request method')
                if urlsplit(pieces[1]).path!=r.get('path'):issues.append('Observed path contradicts request resource')
    if msg.get('X-Authorization-ID'):
        if raw_policy and any(r.get('submitted_fields') for r in rows):issues.append('Combined approval/credential policy outside reviewed grammar')
        mode='authorization_scope';malicious=_authorization(msg,rows,network,clock);linked=False
        links=[urlsplit(u.rstrip('.')) for u in re.findall(r'https://[^\s]+',body)]
        if not links or any(u.hostname!=msg.get('X-Authorized-Host') or u.path!=msg.get('X-Authorized-Path') for u in links):
            issues.append('Approval body and authoritative header scope disagree')
        if msg['X-Authorization-ID'] not in body or msg.get('X-Authorized-User','') not in body:
            issues.append('Approval account/reference absent from supplied approval text')
    else:
        # This deliberately bounded source grammar is part of the policy study,
        # not a generally validated phishing classifier. Unrecognized benign
        # language is unsupported rather than silently assigned benign truth.
        sensitive=bool(re.search(r'password|mfa|authenticator|access token|authenticated browser cookie|session.*(?:cookie|export|token)|private.*key|api (?:token|secret)',body,re.I))
        routine='published schedule and document revision history' in body.lower()
        if not sensitive and not routine:issues.append('Email meaning is outside the independently specified fixture grammar')
        external=parseaddr(msg.get('From',''))[1].rsplit('@',1)[-1].casefold()!='organization.example'
        if sensitive and external and not routine:mode='credential_interaction';malicious=True;linked=_association(msg,rows,network,clock,raw_policy)
        elif any(_submission(r,raw_policy) for r in rows):mode='isolated_log';malicious=True;linked=False
        else:mode='benign_activity';malicious=False;linked=False
    if any(r.get('action') not in (('http_request',) if raw_policy else ('blocked_secret_submission','sql_injection_probe','document_fetch','remote_code_execution')) for r in rows):
        issues.append('Observed action is outside the independent policy grammar')
    return {'detected':malicious,'associated':linked,'mode':mode,'issues':issues,
            'scope':'Source-derived fixture semantics only; no human security validation.'}


def check_dataset(path):
    path=Path(path);root=path.parent.resolve();raw=path.read_bytes();cases=json.loads(raw)
    if cases and all(c.get('schema_version')==13 for c in cases):
        from tools.presentation_semantics import check_dataset as check_presentation
        return check_presentation(path)
    if cases and all(c.get('schema_version')==12 for c in cases):
        from tools.generalization_semantics import check_dataset as check_native
        return check_native(path)
    report={'specification':SPECIFICATION,'dataset_sha256':_digest(raw),
            'checker_sha256':_digest(Path(__file__).read_bytes()),'checked_cases':len(cases),'issues':[],
            'human_review':False,'independent_authorship':False,
            'scope':'Separate source-derived algorithm and semantic invariants, authored by the same project assistant; conditional on the declared synthetic grammar/trust policy. Not expert review or real-world label validation.'}
    partial=bool(cases) and all(c.get('schema_version')==11 for c in cases)
    raw_policy=partial or (bool(cases) and all(c.get('schema_version')==10 for c in cases))
    if not cases or (not raw_policy and any(c.get('schema_version')!=9 for c in cases)):
        raise ValueError('This checker supports homogeneous complete receiver-timed schema 9 or raw HTTP schema 10')
    if raw_policy:report['specification']='raw_http_policy_semantics_v1'
    if partial:report['specification']='raw_http_uncertainty_semantics_v1'
    manifest=json.loads(path.with_suffix('.manifest.json').read_text())
    if manifest.get('dataset_sha256')!=_digest(raw):report['issues'].append({'scope':'manifest','reason':'Dataset digest differs'})
    families=defaultdict(set);variants=defaultdict(list);source_groups=defaultdict(lambda:defaultdict(set));public={};context_hashes=set()
    for c in cases:
        sid=c['scenario_id'];local=[]
        try:
            events={e['task_type']:e for e in c['events']};event=events['email_analysis'];email=event['input_data']
            lograw=_read(root,events['log_analysis']['input_data']);netraw=_read(root,events['ip_analysis']['observation_file']);receipt_raw=_read(root,event['receipt_observation_file'])
            for content,expected in [(email.encode(),event['input_sha256']),(lograw,events['log_analysis']['input_sha256']),
                                     (netraw,events['ip_analysis']['observation_sha256']),(receipt_raw,event['receipt_observation_sha256'])]:
                if _digest(content)!=expected:local.append('Source hash mismatch')
            rows,network,receipt=map(json.loads,(lograw,netraw,receipt_raw))
            derived=source_targets(email,rows,network,receipt,raw_policy=raw_policy);local.extend(derived['issues'])
            if derived['mode']!=c['ground_truth_rationale']['rule']:local.append('Private task/rule disagrees with source-derived meaning')
            for key,field,endpoint in [('detected','ground_truth_malicious','threat_activity'),('associated','ground_truth_correlated','threat_association')]:
                expected=derived[key]
                if expected is not c[field]:local.append(field+' disagrees with separate source-derived policy')
                label=c['evaluation_labels']['endpoints'][endpoint]
                state='supported_positive' if expected is True else 'supported_negative' if expected is False else 'insufficient_evidence'
                if label['truth']!=state or label['answerability']!=('answerable' if expected is not None else 'unanswerable'):
                    local.append(endpoint+' truth/answerability contract disagrees')
            for endpoint in ('causation','vulnerability_applicability'):
                if c['evaluation_labels']['endpoints'][endpoint]['truth']!='out_of_scope':local.append('Unsupported '+endpoint+' target')
            if any(o.get('compromise')!='not_assessed' for o in c['security_outcomes']['outcomes']):local.append('Unsupported compromise assertion')
            if any(e.get('provenance',{}).get('kind')!='synthetic' for e in c['events']) or receipt.get('observation_origin')!='synthetic':
                local.append('Synthetic observations promoted to an unsupported origin')
            frozen_raw=_read(root,c['frozen_inputs']['file']);bundle=json.loads(frozen_raw)
            if _digest(frozen_raw)!=c['frozen_inputs']['sha256']:local.append('Frozen hash mismatch')
            for domain,expected in [('log',rows),('ip',network)]:
                if [json.loads(e['raw_entry']) for e in bundle[domain]['evidence']]!=expected:local.append('Prepared '+domain+' changes raw source meaning')
            email_lines=[e['raw_entry'] for e in bundle['email']['evidence'] if e.get('role')=='email_artifact']
            if email_lines!=[line for line in email.splitlines() if line.strip()]:local.append('Prepared email omits/changes source lines')
            receivers=[json.loads(e['raw_entry']) for e in bundle['email']['evidence'] if e.get('role')=='receiver_observation']
            if receivers!=[receipt] or bundle['email']['structured_data'].get('receiver_observation')!=receipt:local.append('Prepared receiver observation differs from source')
            def private_keys(value):
                if isinstance(value,dict):return bool(set(value)&PRIVATE) or any(private_keys(v) for v in value.values())
                return any(private_keys(v) for v in value) if isinstance(value,list) else False
            if private_keys(bundle):local.append('Private annotation key reaches public preparation')
            for part in bundle.values():context_hashes.add(_digest(json.dumps(part['structured_data']['assessment_context'],sort_keys=True).encode()))
            if partial:
                nominal=_time(receipt.get('received_at'))
                quality='unavailable' if not network else 'partial' if any(_address(network,r.get('dns_name',''),nominal) is None for r in network) else 'complete'
                expected_status={'email':'complete' if _clock(receipt) else 'partial','log':'complete' if rows else 'unavailable','ip':quality}
                for domain,value in expected_status.items():
                    if bundle[domain]['structured_data'].get('status')!=value or c['evaluation_labels']['source_availability'].get(domain)!=value:
                        local.append('Partial source status disagrees with observed coverage/quality')
                if not rows and isinstance(events['log_analysis'].get('is_malicious'),bool):
                    local.append('Withheld source retains hidden parent stage truth')
                if not all(part['structured_data']['assessment_context'].get('uncertainty_policy') for part in bundle.values()):
                    local.append('Partial evidence lacks its public uncertainty policy')
                view=c['variant'].split(':')[-1]
                row_count=0 if view=='missing_log' else 1
                binding_count=0 if view=='missing_bindings' else 4 if view=='conflicting_binding' else 2
                if len(rows)!=row_count or len(network)!=binding_count or receipt['clock_uncertainty_seconds']!=(180 if view=='receiver_clock_overlap' else 0):
                    local.append('Evidence-view name disagrees with source observations')
                at=_time(rows[0]['timestamp']) if rows else nominal
                if view=='expired_binding':
                    if not all(_time(r['binding_valid_from'])<=_time(r['timestamp'])<=_time(r['binding_valid_until'])<at for r in network):
                        local.append('Expired view is not coherent historical evidence')
                elif view=='conflicting_binding':
                    names={r['dns_name'] for r in network}
                    if len(names)!=2 or any(len({r['address'] for r in network if r['dns_name']==host})!=2 for host in names):
                        local.append('Conflicting view lacks actual different-address alternatives')
                    if not all(_time(r['binding_valid_from'])<=_time(r['timestamp'])<=at<=_time(r['binding_valid_until']) for r in network):
                        local.append('Conflicting alternatives are not applicable at event time')
                elif network and any(_address(network,r['dns_name'],at) is None for r in network):
                    local.append('Nonconflicting view has unusable event-time bindings')
            if raw_policy:
                for part in bundle.values():
                    declared=part['structured_data']['assessment_context'].get('raw_http_policy',{})
                    expected={'password','mfa_code','otp','totp','authenticator_code','backup_code','recovery_code',
                        'private_key','ssh_private_key','session_cookie','session_export','api_secret','api_token','session_access_token'}
                    if (declared.get('version')!='raw_http_policy_v1' or declared.get('action')!='http_request' or
                        set(declared.get('credential_field_names',[]))!=expected or declared.get('allowed_credential_receivers')!=['192.0.2.250']):
                        local.append('Public raw HTTP policy differs from independently checked source semantics')
            families[c['family_id']].add(c['split']);variants[c['family_id']].append(c['variant']);public[sid]=bundle
            for domain,data in [('email',json.dumps([email,receipt],sort_keys=True).encode()),('log',lograw),('ip',netraw)]:
                if domain=='email' or json.loads(data):source_groups[domain][_digest(data)].add(c['split'])
        except (ValueError,TypeError,KeyError,IndexError,AttributeError) as error:
            local.append('Unsupported or inconsistent source structure: '+str(error))
        report['issues'].extend({'scenario_id':sid,'reason':reason} for reason in local)
    if len({c['scenario_id'] for c in cases})!=len(cases):report['issues'].append({'scope':'identity','reason':'Duplicate case IDs'})
    if len(context_hashes)!=1:report['issues'].append({'scope':'preparation','reason':'Operational context varies across cases/domains'})
    if any(len(s)>1 for s in families.values()) or any(len(s)>1 for groups in source_groups.values() for s in groups.values()):report['issues'].append({'scope':'lineage','reason':'Cross-split lineage/source overlap'})
    if partial:
        expected_views=('complete','missing_log','missing_bindings','expired_binding','conflicting_binding','receiver_clock_overlap')
        expected_variants={f'b{a}{b}{c}:'+view for a in range(2) for b in range(2) for c in range(2) for view in expected_views}
        if any(len(v)!=48 or set(v)!=expected_variants for v in variants.values()):
            report['issues'].append({'scope':'contrasts','reason':'Incomplete/duplicate partial-evidence contrast group'})
    elif any(len(v)!=26 or len(set(v))!=26 for v in variants.values()):report['issues'].append({'scope':'contrasts','reason':'Incomplete/duplicate contrast group'})
    ceilings={}
    for domains in itertools.chain(itertools.combinations(('email','log','ip'),1),itertools.combinations(('email','log','ip'),2)):
        buckets=defaultdict(Counter);binding=[c for c in cases if c['scenario_type']=='binding']
        for c in binding:
            if c['scenario_id'] not in public:continue
            key=json.dumps({d:public[c['scenario_id']][d] for d in domains},sort_keys=True)
            buckets[key][c['ground_truth_correlated']]+=1
        value=100*sum(max(v.values()) for v in buckets.values())/len(binding) if binding else None
        ceilings['+'.join(domains)]=value
        if not partial and value!=50:report['issues'].append({'scope':'binding','reason':'Source-subset shortcut: '+str(domains)})
    report.update(families=len(families),source_subset_ceiling_percent=ceilings,
                  source_subset_check='not_applicable_to_uncertainty_views' if partial else 'balanced_complete_binding_contrasts',
                  passed=not report['issues'],real_model_calls=0,live_tool_calls=0)
    return report

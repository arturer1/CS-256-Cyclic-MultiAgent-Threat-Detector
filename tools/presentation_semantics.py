"""Separate source-level checks of bounded presentation equivalence.

Uses the separately implemented raw policy, never the transform/preparer or
annotation oracle. Same assistant authorship is not independent human review.
"""
import hashlib
import json
import re
from collections import Counter,defaultdict
from email import message_from_string
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit
from tools.semantic_validation import source_targets,check_dataset as check_parent,PRIVATE as PRIVATE_LABEL_KEYS


def _sha(raw):return hashlib.sha256(raw).hexdigest()


def _restore(value,inverse):
    if isinstance(value,str):
        for new,old in sorted(inverse.items(),key=lambda pair:len(pair[0]),reverse=True):value=value.replace(new,old)
        return value
    if isinstance(value,list):return [_restore(v,inverse) for v in value]
    if isinstance(value,dict):return {k:_restore(v,inverse) for k,v in value.items()}
    return value


def _message(value):
    msg=message_from_string(value)
    if msg.is_multipart() or not isinstance(msg.get_payload(),str):raise ValueError('Unsupported presentation message grammar')
    return sorted(msg.items()),msg.get_payload()


def _bag(values):return Counter(json.dumps(v,sort_keys=True) for v in values)


def check_dataset(path):
    path=Path(path);root=path.parent.resolve()
    report={'specification':'presentation_equivalence_v1','dataset_sha256':_sha(path.read_bytes()),
        'checker_sha256':_sha(Path(__file__).read_bytes()),'checked_cases':0,'families':0,'issues':[],
        'source_subset_ceiling_percent':None,'source_subset_check':'Not applicable to a predeclared paired-presentation subset.',
        'human_review':False,'independent_authorship':False,'real_model_calls':0,'live_tool_calls':0}
    def read(folder,name,expected=None):
        location=(folder/name).resolve()
        if not location.is_relative_to(root):raise ValueError('Presentation artifact escapes portable bundle')
        value=location.read_bytes()
        if expected is not None and _sha(value)!=expected:raise ValueError('Presentation artifact hash mismatch')
        return value
    def observations(case,folder):
        events={e['task_type']:e for e in case['events']}
        if len(events)!=3 or len(case['events'])!=3:raise ValueError('Presentation requires three sources')
        em,lo,ne=(events[k] for k in ('email_analysis','log_analysis','ip_analysis'))
        if Path(lo['input_data']).suffix.lower()!='.json':raise ValueError('Unsupported presentation JSON log filename')
        if _sha(em['input_data'].encode())!=em['input_sha256'] or _sha(ne['input_data'].encode())!=ne['input_sha256']:
            raise ValueError('Message or scope hash mismatch')
        return (em['input_data'],json.loads(read(folder,lo['input_data'],lo['input_sha256'])),
            json.loads(read(folder,ne['observation_file'],ne['observation_sha256'])),
            json.loads(read(folder,em['receipt_observation_file'],em['receipt_observation_sha256'])),ne['input_data'])
    try:
        cases=json.loads(path.read_text());manifest=json.loads(path.with_suffix('.manifest.json').read_text())
        if manifest.get('schema_version')!=13 or manifest.get('annotation_policy')!='raw_http_policy_v1' or manifest.get('dataset_sha256')!=report['dataset_sha256']:
            raise ValueError('Presentation manifest identity mismatch')
        parent_path=(root/manifest['parent_dataset_path']).resolve()
        parent_raw=read(root,manifest['parent_dataset_path'],manifest['parent_dataset_sha256'])
        checked=check_parent(parent_path)
        if not checked['passed']:raise ValueError('Separate original-parent semantics failed')
        parents={c['scenario_id']:c for c in json.loads(parent_raw)}
        base_names={'b000','b001','a00','a01','benign_shared','log_only'}
        views={'base','record_order','field_order','identifiers','phrasing','extra_identity'}
        expected={(c['scenario_id'],v) for c in parents.values() if c['variant'] in base_names for v in views}
        pairs=set();ids=set();families=defaultdict(set);hashes={d:defaultdict(set) for d in ('email','log','ip')}
        logical_edge_preservation=0;contexts=set()
        for case in cases:
            try:
                sid=case['scenario_id'];annotation=case['presentation'];key=(annotation['parent_scenario_id'],annotation['view'])
                if case.get('schema_version')!=13 or sid in ids or key in pairs or key not in expected:raise ValueError('Invalid/duplicate parent-view identity')
                ids.add(sid);pairs.add(key);parent=parents[key[0]];view=key[1]
                if (case['family_id'],case['split'],case['scenario_type'])!=(parent['family_id'],parent['split'],parent['scenario_type']) or annotation['base_variant']!=parent['variant']:
                    raise ValueError('Derivative changes original family/split/capability')
                original=observations(parent,parent_path.parent);observed=observations(case,root)
                email,rows,network,receipt,scope=observed;pe,pr,pn,pc,ps=original
                if any(e.get('provenance',{}).get('kind')!='synthetic' for e in case['events']):raise ValueError('Synthetic source origin was promoted')
                inverse=annotation['inverse_identifiers']
                if len(inverse)!=len(set(inverse.values())) or any(a==b or not isinstance(a,str) or not isinstance(b,str) for a,b in inverse.items()):
                    raise ValueError('Identifier mapping is not a changed bijection')
                if (view=='identifiers')!=bool(inverse):raise ValueError('Identifier changes occur outside the declared view')
                if view=='identifiers':
                    message=message_from_string(pe)
                    urls=[urlsplit(u.rstrip('.')) for u in re.findall(r'https://[^\s]+',message.get_payload())]
                    allowed={r['user_id'] for r in pr}|{parseaddr(message['To'])[1].split('@')[0]}
                    allowed|={r['dns_name'] for r in pn}|{u.hostname for u in urls}|{u.path for u in urls}|{r['path'] for r in pr}
                    allowed|={r['authorization_id'] for r in pr if r.get('authorization_id')}
                    allowed|={r['address'] for r in pn if r['address'].startswith('198.51.100.')}
                    allowed|={r['destination_ip'] for r in pr if r['destination_ip'].startswith('198.51.100.')}
                    allowed|={message[k] for k in ('X-Authorized-User','X-Authorized-Path','X-Authorization-ID') if message.get(k)}
                    if set(inverse.values())!=allowed:raise ValueError('Renaming changes non-identifier facts or omits declared identifiers')
                restored_email=_restore(email,inverse);restored_rows=_restore(rows,inverse);restored_network=_restore(network,inverse)
                restored_scope=scope.replace('203.0.113.','198.51.100.') if view=='identifiers' else scope
                if restored_scope!=ps:raise ValueError('Identifier scope is not an equivalent documentation subnet')
                headers,body=_message(restored_email);old_headers,old_body=_message(pe)
                if headers!=old_headers:raise ValueError('Presentation changes header facts or trust/channel fields')
                if view=='phrasing':
                    replacements=(('The destination for the requested action is','Continue at'),('can be accessed at','is ready at'),
                                  ('is permitted to execute','may run'),('asks for','requires'))
                    for new,old in replacements:body=body.replace(new,old)
                if body!=old_body:raise ValueError('Wording changes more than the declared phrase substitutions')
                if {k:v for k,v in receipt.items() if k!='message_handle'}!={k:v for k,v in pc.items() if k!='message_handle'}:
                    raise ValueError('Receiver time/uncertainty changed during presentation')
                if _bag(restored_rows)!=_bag(pr):raise ValueError('Presentation changes observed HTTP facts')
                if view=='extra_identity':
                    names={r['dns_name'] for r in pn};added=[r for r in restored_network if r['dns_name'] not in names]
                    if len(added)!=1 or _bag([r for r in restored_network if r['dns_name'] in names])!=_bag(pn):
                        raise ValueError('Extra-identity view changes original identity assertions')
                    extra=added[0]
                    if extra['https_endpoint']!='https://'+extra['dns_name'] or extra['service']['certificate_dns_names']!=[extra['dns_name']]:
                        raise ValueError('Extra identity observation is internally inconsistent')
                    scrub=lambda row:{k:v for k,v in row.items() if k not in ('dns_name','https_endpoint','service')}
                    if not any(scrub(extra)==scrub(r) and {k:v for k,v in extra['service'].items() if k!='certificate_dns_names'}=={k:v for k,v in r['service'].items() if k!='certificate_dns_names'} for r in pn):
                        raise ValueError('Added context is not a coherent identity-only copy')
                elif _bag(restored_network)!=_bag(pn):raise ValueError('Presentation changes network assertion facts')
                if view=='record_order' and (restored_rows!=list(reversed(pr)) or restored_network!=list(reversed(pn))):
                    raise ValueError('Record-order view does not implement its declared permutation')
                if view=='field_order' and (list(rows[0])!=list(reversed(pr[0])) or list(network[0])!=list(reversed(pn[0]))):
                    raise ValueError('Field-order change was normalized away')
                if view not in ('record_order',) and restored_rows!=pr:raise ValueError('Unspecified log record permutation')
                derived=source_targets(email,rows,network,receipt,raw_policy=True)
                baseline=source_targets(pe,pr,pn,pc,raw_policy=True)
                if derived['issues'] or baseline['issues']:raise ValueError('Source grammar or internal observation constraints failed')
                if (derived['detected'],derived['associated'],derived['mode'])!=(baseline['detected'],baseline['associated'],baseline['mode']):
                    raise ValueError('Presentation does not preserve independently derived targets/mode')
                if (case['ground_truth_malicious'],case['ground_truth_correlated'])!=(derived['detected'],derived['associated']):
                    raise ValueError('Presentation annotation differs from independent source truth')
                bundle=json.loads(read(root,case['frozen_inputs']['file'],case['frozen_inputs']['sha256']))
                for domain,values in (('log',rows),('ip',network)):
                    if [e['raw_entry'] for e in bundle[domain]['evidence']]!=[json.dumps(r,sort_keys=False) for r in values]:
                        raise ValueError('Model-visible field order/facts differ from source')
                if [e['raw_entry'] for e in bundle['email']['evidence'] if e.get('role')=='email_artifact']!=[line for line in email.splitlines() if line.strip()]:
                    raise ValueError('Model-visible header order or wording differs from source')
                lookup=annotation['log_alignment']
                if set(lookup)!={e['evidence_id'] for e in bundle['log']['evidence']} or sorted(lookup.values())!=list(range(len(pr))):
                    raise ValueError('Logical-event alignment is not a complete bijection')
                parent_edges=set();derived_edges=set()
                for i,row in enumerate(pr):
                    if source_targets(pe,[row],pn,pc,raw_policy=True)['associated'] is True:parent_edges.add(i)
                for row,item,restored in zip(rows,bundle['log']['evidence'],restored_rows):
                    index=lookup[item['evidence_id']]
                    if restored!=pr[index]:raise ValueError('Event alignment changes which logical event was observed')
                    if source_targets(email,[row],network,receipt,raw_policy=True)['associated'] is True:derived_edges.add(index)
                if parent_edges!=derived_edges:raise ValueError('Presentation preserves boolean but changes exact interaction events')
                logical_edge_preservation+=1
                for endpoint,value in (('threat_activity',derived['detected']),('threat_association',derived['associated'])):
                    label=case['evaluation_labels']['endpoints'][endpoint]
                    if label['truth']!=('supported_positive' if value else 'supported_negative') or label['answerability']!='answerable':
                        raise ValueError('Presentation endpoint/answerability annotation mismatch')
                if any(case['evaluation_labels']['endpoints'][e]['truth']!='out_of_scope' for e in ('causation','vulnerability_applicability')) or any(o['compromise']!='not_assessed' for o in case['security_outcomes']['outcomes']):
                    raise ValueError('Presentation promotes unsupported security outcomes')
                def private(value):
                    if isinstance(value,dict):return bool(set(value)&(PRIVATE_LABEL_KEYS|{'presentation','inverse_identifiers','log_alignment','parent_scenario_id'})) or any(private(v) for v in value.values())
                    return any(private(v) for v in value) if isinstance(value,list) else False
                if private(bundle):raise ValueError('Private perturbation metadata reaches model evidence')
                for part in bundle.values():contexts.add(json.dumps(part['structured_data']['assessment_context'],sort_keys=True))
                families[case['family_id']].add(case['split'])
                for domain,data in (('email',[email,receipt]),('log',rows),('ip',network)):
                    hashes[domain][_sha(json.dumps(data,sort_keys=True).encode())].add(case['split'])
                report['checked_cases']+=1
            except (ValueError,KeyError,TypeError,IndexError,AttributeError) as error:
                report['issues'].append({'scenario_id':case.get('scenario_id'),'reason':str(error)})
        if pairs!=expected:raise ValueError('Missing parent/view pairs')
        if len(contexts)!=1:raise ValueError('Public task context changes across views')
        if any(len(s)>1 for s in families.values()) or any(len(s)>1 for values in hashes.values() for s in values.values()):
            raise ValueError('Presentation derivatives or source copies cross splits')
        if manifest['cases']!=len(cases) or manifest['families']!=len(families) or manifest['base_scenarios']!=len(expected)//6:
            raise ValueError('Presentation population counts mismatch')
        report.update(families=len(families),base_scenarios=len(expected)//6,logical_edge_preservation_cases=logical_edge_preservation,
                      views=sorted(views),paired_derivatives_are_independent=False)
    except (ValueError,KeyError,TypeError,IndexError,OSError) as error:
        report['issues'].append({'scope':'dataset','reason':str(error)})
    report['passed']=not report['issues'] and report['checked_cases']>0
    return report

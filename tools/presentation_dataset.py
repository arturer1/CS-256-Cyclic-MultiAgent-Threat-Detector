"""Paired, source-preserving views of retained raw HTTP cases; no new incidents."""
import copy
import json
import re
from collections import Counter
from email import message_from_string
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit

from tools import raw_observation_dataset as raw
from tools import receipt_dataset as receiver
from tools.architecture_dataset import artifact,encoded,sha,put
from tools.evidence import record

VERSION=13
POLICY=raw.POLICY
DEFAULT_DATASET='data/architecture_presentation_v2/tasks.json'
BASE_VARIANTS=('b000','b001','a00','a01','benign_shared','log_only')
VIEWS=('base','record_order','field_order','identifiers','phrasing','extra_identity')
VARIANTS={base+':'+view for base in BASE_VARIANTS for view in VIEWS}
PHRASES=(('Continue at','The destination for the requested action is'),
         ('is ready at','can be accessed at'),('may run','is permitted to execute'),('requires','asks for'))


def prepare(email,rows,network,receipt):
    """Keep source key order in model-visible JSON rather than re-sorting it."""
    bundle=raw.prepare(email,rows,network,receipt)
    for domain,values in (('log',rows),('ip',network)):
        source=domain+':'+sha(encoded(values))[:16]
        bundle[domain]['evidence']=[record(domain,source,json.dumps(row,sort_keys=False),row.get('timestamp'),
            role='event' if domain=='log' else 'service_observation') for row in values]
    return bundle


def _reverse_keys(value):
    if isinstance(value,dict):return {k:_reverse_keys(v) for k,v in reversed(list(value.items()))}
    if isinstance(value,list):return [_reverse_keys(v) for v in value]
    return value


def _replace(value,mapping):
    if isinstance(value,str):
        for old,new in sorted(mapping.items(),key=lambda pair:len(pair[0]),reverse=True):
            value=value.replace(old,new)
        return value
    if isinstance(value,list):return [_replace(v,mapping) for v in value]
    if isinstance(value,dict):return {k:_replace(v,mapping) for k,v in value.items()}
    return value


def identifier_map(email,rows,network):
    msg=message_from_string(email)
    users={r['user_id'] for r in rows}|{parseaddr(msg['To'])[1].split('@')[0]}
    if msg.get('X-Authorized-User'):users.add(msg['X-Authorized-User'])
    hosts={r['dns_name'] for r in network}
    urls=[urlsplit(u.rstrip('.')) for u in re.findall(r'https://[^\s]+',msg.get_payload())]
    hosts.update(u.hostname for u in urls)
    paths={r['path'] for r in rows}|{u.path for u in urls}
    if msg.get('X-Authorized-Path'):paths.add(msg['X-Authorized-Path'])
    references={r['authorization_id'] for r in rows if r.get('authorization_id')}
    if msg.get('X-Authorization-ID'):references.add(msg['X-Authorization-ID'])
    addresses={r['destination_ip'] for r in rows}|{r['address'] for r in network}
    mapping={v:'member_'+sha(v.encode())[:12] for v in users}
    mapping.update({v:'endpoint-'+sha(v.encode())[:12]+'.example' for v in hosts})
    mapping.update({v:'/resource/'+sha(v.encode())[:12] for v in paths})
    mapping.update({v:'AUTH-'+sha(v.encode())[:12] for v in references})
    mapping.update({v:v.replace('198.51.100.','203.0.113.') for v in addresses if v.startswith('198.51.100.')})
    if len(set(mapping.values()))!=len(mapping) or any(a==b for a,b in mapping.items()):
        raise ValueError('Presentation identifier mapping must be a changed bijection')
    return mapping


def transform(email,rows,network,receipt,scope,view):
    """Source-only transform; labels, architecture, case IDs and results absent."""
    email,rows,network,receipt=copy.deepcopy((email,rows,network,receipt))
    indices=list(range(len(rows)));inverse={}
    if view=='record_order':
        rows.reverse();network.reverse();indices.reverse()
    elif view=='field_order':
        rows=_reverse_keys(rows);network=_reverse_keys(network)
        headers,body=email.split('\n\n',1)
        if any(line.startswith((' ','\t')) for line in headers.splitlines()):
            raise ValueError('Folded header ordering requires a separately specified transform')
        email='\n'.join(reversed(headers.splitlines()))+'\n\n'+body
    elif view=='identifiers':
        mapping=identifier_map(email,rows,network)
        email,rows,network=(_replace(v,mapping) for v in (email,rows,network))
        scope=scope.replace('198.51.100.','203.0.113.')
        inverse={new:old for old,new in mapping.items()}
    elif view=='phrasing':
        headers,body=email.split('\n\n',1);original=body
        for old,new in PHRASES:
            if new in original:raise ValueError('Phrase substitution collides with original wording')
            body=body.replace(old,new)
        if original==body:raise ValueError('Selected phrase view makes no change')
        email=headers+'\n\n'+body
    elif view=='extra_identity':
        extra=copy.deepcopy(network[0]);name='context-'+sha(encoded(network))[:12]+'.example'
        if name in {r['dns_name'] for r in network}:raise ValueError('Additional identity collides')
        extra['dns_name']=name;extra['https_endpoint']='https://'+name
        extra['service']['certificate_dns_names']=[name]
        network.append(extra)
    elif view!='base':
        raise ValueError('Unknown presentation view')
    # A changed message gets a new content-bound simulated receiver handle;
    # receiver time/uncertainty and every other observation remain unchanged.
    msg=message_from_string(email);del msg['Date']
    receipt['message_handle']='message-'+sha(msg.as_string().encode())[:16]
    return email,rows,network,receipt,scope,indices,inverse


def _put_ordered(root,values):
    text=json.dumps(values,ensure_ascii=False,indent=2)
    content=text.encode('utf-8');digest=sha(content)
    path=root/'sources'/(digest+'.json');path.parent.mkdir(parents=True,exist_ok=True)
    if path.exists() and path.read_bytes()!=content:raise ValueError('Ordered JSON artifact collision')
    if not path.exists():path.write_bytes(content)
    return path.relative_to(root).as_posix(),digest


def sources(case,path):
    root=Path(path).parent;events={e['task_type']:e for e in case['events']}
    email=events['email_analysis']['input_data']
    logs=json.loads(artifact(root,events['log_analysis']['input_data']).read_text())
    network=json.loads(artifact(root,events['ip_analysis']['observation_file']).read_text())
    receipt=json.loads(artifact(root,events['email_analysis']['receipt_observation_file']).read_text())
    return email,logs,network,receipt,events['ip_analysis']['input_data']


def parent_dataset(path):
    path=Path(path);manifest=json.loads(path.with_suffix('.manifest.json').read_text())
    parent=artifact(path.parent,manifest['parent_dataset_path'])
    if sha(parent.read_bytes())!=manifest['parent_dataset_sha256']:
        raise ValueError('Presentation parent corpus changed')
    return parent


def validate_dataset(cases,path):
    path=Path(path);parent=parent_dataset(path);parents=json.loads(parent.read_text())
    raw.validate_dataset(parents,parent)
    original={c['scenario_id']:c for c in parents}
    bundles=receiver.validate_dataset(cases,path,_adapter=(VERSION,POLICY,raw.assess,raw.truth,prepare,raw.outcomes),_variants=VARIANTS)
    expected={(c['scenario_id'],v) for c in parents if c['variant'] in BASE_VARIANTS for v in VIEWS}
    actual=set()
    for case in cases:
        log_event=next(e for e in case['events'] if e['task_type']=='log_analysis')
        if Path(log_event['input_data']).suffix.lower()!='.json':
            raise ValueError('Presentation JSON logs require the dispatcher-supported .json filename')
        annotation=case['presentation'];sid=annotation['parent_scenario_id'];view=annotation['view']
        if (sid,view) in actual or (sid,view) not in expected:raise ValueError('Unexpected/duplicate presentation pair')
        actual.add((sid,view));base=original[sid]
        if case['family_id']!=base['family_id'] or case['split']!=base['split'] or case['scenario_type']!=base['scenario_type']:
            raise ValueError('Presentation derivatives cannot change ancestral grouping or capability')
        email,rows,network,receipt,scope,indices,inverse=transform(*sources(base,parent),view)
        if sources(case,path)!=(email,rows,network,receipt,scope):raise ValueError('Presentation view changes undeclared source facts')
        alignment={e['evidence_id']:i for e,i in zip(bundles[case['scenario_id']]['log']['evidence'],indices)}
        if annotation!={'parent_scenario_id':sid,'view':view,'base_variant':base['variant'],'log_alignment':alignment,'inverse_identifiers':inverse}:
            raise ValueError('Presentation identity/event alignment mismatch')
        if (case['ground_truth_malicious'],case['ground_truth_correlated'])!=(base['ground_truth_malicious'],base['ground_truth_correlated']):
            raise ValueError('Presentation altered parent targets')
        if view=='base':
            original_bundle=json.loads(artifact(parent.parent,base['frozen_inputs']['file']).read_text())
            if bundles[case['scenario_id']]!=original_bundle:raise ValueError('Base view differs from the retained source preparation')
    if actual!=expected:raise ValueError('Presentation suite omits planned parent/view pairs')
    manifest=json.loads(path.with_suffix('.manifest.json').read_text())
    if manifest.get('views')!=list(VIEWS) or manifest.get('base_variants')!=list(BASE_VARIANTS) or manifest.get('base_scenarios')!=len(expected)//len(VIEWS):
        raise ValueError('Presentation design/population manifest mismatch')
    return bundles


def build_dataset(source='data/architecture_v7/tasks.json',output=DEFAULT_DATASET):
    source,output=Path(source),Path(output);root=output.parent
    parents=json.loads(source.read_text());raw.validate_dataset(parents,source)
    if output.exists() or (root.exists() and any(root.iterdir())):
        raise ValueError('Presentation bundles are immutable; choose an empty new directory')
    root.mkdir(parents=True,exist_ok=True)
    # Copy only declared data artifacts, never unrelated files or environment.
    corpus=root/'parent';corpus.mkdir()
    (corpus/'tasks.json').write_bytes(source.read_bytes())
    (corpus/'tasks.manifest.json').write_bytes(source.with_suffix('.manifest.json').read_bytes())
    paths=set()
    for c in parents:
        paths.add(c['frozen_inputs']['file'])
        for event in c['events']:
            for key in ('receipt_observation_file','observation_file'):
                if event.get(key):paths.add(event[key])
            if event['task_type']=='log_analysis':paths.add(event['input_data'])
    for name in paths:
        src=artifact(source.parent,name);destination=artifact(corpus,name)
        destination.parent.mkdir(parents=True,exist_ok=True);destination.write_bytes(src.read_bytes())
    parent_hash=sha(source.read_bytes());cases=[]
    for base in parents:
        if base['variant'] not in BASE_VARIANTS:continue
        for view in VIEWS:
            email,rows,network,receipt,scope,indices,inverse=transform(*sources(base,source),view)
            case=copy.deepcopy(base);events={e['task_type']:e for e in case['events']}
            log_file,log_hash=_put_ordered(root,rows);net_file,net_hash=_put_ordered(root,network);clock_file,clock_hash=put(root,'sources',receipt)
            bundle=prepare(email,rows,network,receipt);frozen_file,frozen_hash=put(root,'inputs',bundle)
            events['email_analysis'].update(input_data=email,input_sha256=sha(email.encode()),receipt_observation_file=clock_file,receipt_observation_sha256=clock_hash)
            events['log_analysis'].update(input_data=log_file,input_sha256=log_hash)
            events['ip_analysis'].update(input_data=scope,input_sha256=sha(scope.encode()),observation_file=net_file,observation_sha256=net_hash)
            for event in case['events']:event['provenance']['generator']='architecture_presentation_v1'
            case.update(schema_version=VERSION,scenario_id=sha(encoded([base['scenario_id'],view,'presentation_v1']))[:20],
                variant=base['variant']+':'+view,frozen_inputs={'file':frozen_file,'sha256':frozen_hash},
                provenance={**base['provenance'],'generator':'architecture_presentation_v1','parent_dataset_sha256':parent_hash,'parent_scenario_id':base['scenario_id'],'transformation':view},
                presentation={'parent_scenario_id':base['scenario_id'],'view':view,'base_variant':base['variant'],
                    'log_alignment':{e['evidence_id']:i for e,i in zip(bundle['log']['evidence'],indices)},'inverse_identifiers':inverse})
            case['evaluation_labels']=raw.assess(email,rows,network,base['ground_truth_rationale']['rule'],receipt).model_dump()
            case['security_outcomes']=raw.outcomes(case,bundle)
            if raw.truth(email,rows,network,base['ground_truth_rationale']['rule'],receipt)!=(base['ground_truth_malicious'],base['ground_truth_correlated']):
                raise ValueError('Source transform did not preserve the parent labels')
            cases.append(case)
    output.write_bytes(encoded(cases))
    output.with_suffix('.manifest.json').write_bytes(encoded({'schema_version':VERSION,'annotation_policy':POLICY,
        'data_version':root.name,'transformation_protocol':'paired_presentation_v1',
        'dataset_sha256':sha(output.read_bytes()),'parent_dataset_path':'parent/tasks.json','parent_dataset_sha256':parent_hash,
        'cases':len(cases),'families':len({c['family_id'] for c in cases}),'splits':dict(Counter(c['split'] for c in cases)),
        'base_scenarios':len(cases)//len(VIEWS),'base_variants':list(BASE_VARIANTS),'views':list(VIEWS),'source_kind':'synthetic',
        'scope':'Paired finite presentation robustness over a predeclared retained-case subset. Derivatives remain in original ancestral groups; not additional independent incidents or deployment prevalence.'}))
    validate_dataset(cases,output)
    from tools.presentation_semantics import check_dataset
    checked=check_dataset(output)
    if not checked['passed']:raise ValueError('Separate presentation validation failed: '+str(checked['issues'][:1]))
    return output

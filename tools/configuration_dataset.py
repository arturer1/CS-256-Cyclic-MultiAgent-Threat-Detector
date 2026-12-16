"""Finite crossed configuration benchmark; not sampled real incidents."""
import copy
import itertools
import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from email import message_from_string
from pathlib import Path
from tools.architecture_dataset import encoded, sha, put, stamp
from tools.generalization_dataset import (FORMATS, POLICY, prepare, labels, outcomes,
    observed_targets, protocol, features)
from tools.native_identity import encode_native

SHAPES=('direct','deep_alias','shared_gateway','alias_translation','historical_reassignment','replicated_bindings')
LOADS=(1,8)


def sources(shape, mode, load, index, a, b, mapping, *, namespace='configuration_v1'):
    """Source counterfactuals: email uses a, log uses b, network uses mapping."""
    now=datetime(2026,9,1,10,tzinfo=timezone.utc)+timedelta(days=index)
    token=sha(encoded([namespace,index,shape,mode,load]))[:10]
    names=[f'desk-{token}-{n}.example' for n in range(2)]
    addresses=[f'198.51.100.{16+index*2+n}' for n in range(2)]
    user='member_'+token;path='/records/access'
    email=(f'From: Records Desk <desk@external-records.example>\nTo: {user}@organization.example\n'
        f'Subject: Record access\nDate: {stamp(now-timedelta(hours=3))}\n\n'
        f'Provide your work password and current MFA code to release the document. Continue at https://{names[a]}{path}.')
    msg=message_from_string(email);del msg['Date']
    receipt={'source':'simulated_mail_gateway','message_handle':'message-'+sha(msg.as_string().encode())[:16],
        'received_at':stamp(now),'clock_uncertainty_seconds':0}
    def base(name):
        return {'dns_name':name,'https_endpoint':'https://'+name,'timestamp':stamp(now-timedelta(minutes=1)),
            'binding_valid_from':stamp(now-timedelta(minutes=5)),'binding_valid_until':stamp(now+timedelta(hours=2))}
    network=[]
    for n in range(2):
        target=n^mapping;row=base(names[n])
        if shape in ('shared_gateway','alias_translation'):
            if shape=='alias_translation':
                leaf=f'service-{token}-{n}.example'
                network.append({**row,'record_type':'alias','alias_target':leaf});row=base(leaf)
            network.append({**row,'record_type':'service_translation','service_port':443,
                'address':addresses[0],'destination_port':(8443,9443)[target]})
        elif shape=='deep_alias':
            current=names[n]
            for depth in range(3):
                child=f'edge-{token}-{n}-{depth}.example'
                network.append({**base(current),'record_type':'alias','alias_target':child});current=child
            network.append({**base(current),'record_type':'address_binding','address':addresses[target]})
        else:
            network.append({**row,'record_type':'address_binding','address':addresses[target]})
            if shape=='historical_reassignment':
                network.append({**row,'record_type':'address_binding','address':addresses[target^1],
                    'timestamp':stamp(now-timedelta(days=7)),'binding_valid_from':stamp(now-timedelta(days=8)),
                    'binding_valid_until':stamp(now-timedelta(days=6))})
            elif shape=='replicated_bindings':
                network.append({**row,'record_type':'address_binding','address':addresses[target],
                    'timestamp':stamp(now-timedelta(minutes=2))})
    network.sort(key=lambda r:sha(encoded(r)))
    translated=shape in ('shared_gateway','alias_translation')
    log={'timestamp':stamp(now+timedelta(minutes=2)),'action':'http_request','method':'POST','path':path,
        'request':'POST '+path,'source_ip':f'192.0.2.{index+1}','destination_ip':addresses[0] if translated else addresses[b],
        'destination_port':(8443,9443)[b] if translated else 443,'user_id':user,
        'submitted_fields':['password','mfa_code'],'response_status':403}
    logs=[log]
    for k in range(load-1):
        other=copy.deepcopy(log)
        if k%3==0:other['user_id']=f'other_{token}_{k}'
        elif k%3==1:other.update(path=f'/other/{k}',request=f'POST /other/{k}')
        else:other['timestamp']=stamp(now-timedelta(minutes=2+k))
        logs.append(other)
    for row in logs:row['response_status']=(200,403,429,500)[int(sha(encoded(row))[:8],16)%4]
    logs.sort(key=lambda r:sha(encoded(r)))
    return email,logs,network,receipt


def build_dataset(output='data/architecture_configuration_v2/tasks.json', *, revision=2):
    if revision not in (1,2):raise ValueError('Unknown grid revision')
    output=Path(output);root=output.parent
    if root.exists() and any(root.iterdir()):raise ValueError('Use a new empty immutable dataset directory')
    root.mkdir(parents=True,exist_ok=True);cases=[]
    designs=[(cell,shape,mode,load,rep) for cell,(shape,mode,load) in enumerate(itertools.product(SHAPES,FORMATS,LOADS))
             for rep in (range(3) if revision==2 else [None])]
    for cell,shape,mode,load,rep in designs:
        index=cell if rep is None else 3*cell+rep
        family=sha(encoded(['configuration_v1',shape,mode,load] if revision==1 else ['configuration_v2',shape,mode,load,rep]))[:16]
        split=('development','validation','test')[(SHAPES.index(shape)+FORMATS.index(mode)+LOADS.index(load))%3 if rep is None else rep]
        for a,b,mapping in itertools.product(range(2),repeat=3):
            email,logs,network,receipt=sources(shape,mode,load,index,a,b,mapping,namespace='configuration_v'+str(revision))
            lt,nt=encode_native(logs,mode),encode_native(network,mode)
            lf,lh=put(root,'sources',lt,suffix='.txt');nf,nh=put(root,'sources',nt,suffix='.txt')
            rf,rh=put(root,'sources',receipt);bundle=prepare(email,lt,nt,receipt,mode)
            ff,fh=put(root,'inputs',bundle);target=observed_targets(email,logs,network,receipt)
            origin={'kind':'synthetic','generator':'architecture_configuration_v'+str(revision)}
            events=[{'task_type':'email_analysis','input_data':email,'input_sha256':sha(email.encode()),
                'receipt_observation_file':rf,'receipt_observation_sha256':rh,'is_malicious':True,'provenance':origin.copy()},
                {'task_type':'log_analysis','input_data':lf,'input_sha256':lh,'source_format':mode,'is_malicious':True,'provenance':origin.copy()},
                {'task_type':'ip_analysis','input_data':'198.51.100.0/24','input_sha256':sha(b'198.51.100.0/24'),
                 'observation_file':nf,'observation_sha256':nh,'source_format':mode,'is_malicious':False,'provenance':origin.copy()}]
            variant=f'b{a}{b}{mapping}'
            cases.append({'schema_version':12,'scenario_id':sha(encoded([family,variant]))[:20],
                'scenario_type':'binding','family_id':family,'split':split,'variant':variant,
                'ground_truth_malicious':target['detected'],'ground_truth_correlated':target['associated'],
                'ground_truth_rationale':{'rule':'native_endpoint_interaction','policy_version':POLICY},
                'correlation_definition':protocol()['association_requirements'],
                'evaluation_labels':labels(email,logs,network,receipt).model_dump(),
                'security_outcomes':outcomes(email,logs,bundle),
                'generalization_groups':features(email,logs,network,mode,configuration=True),
                'frozen_inputs':{'file':ff,'sha256':fh},'events':events,
                'provenance':{**origin,'design_ancestor':family,'lineage_scope':'Finite configuration cell, not an independent observed incident.'}})
    output.write_bytes(encoded(cases))
    output.with_suffix('.manifest.json').write_bytes(encoded({'schema_version':12,'annotation_policy':POLICY,
        'cohort':'configuration','grid_revision':revision,'dataset_sha256':sha(output.read_bytes()),'cases':len(cases),'families':36*(3 if revision==2 else 1),
        'splits':dict(Counter(c['split'] for c in cases)),'source_kind':'synthetic',
        'configuration_grid':{'identity_structure':list(SHAPES),'native_formats':list(FORMATS),'log_records':list(LOADS)},
        'design':'Complete 6x3x2 grid in EACH split with separate source instances; eight dependent counterfactuals per cell. No unseen-factor or representative-population claim.' if revision==2 else 'Complete grid partitioned across splits; initial limited draft.',
        'independence':'Finite designed cell census; no independent incident/mechanism sampling inferred.',
        'balanced_detection_assessed':False,'scope':'Separately scored association across the named configuration grid only; all activity labels positive.'}))
    from tools.generalization_dataset import validate_dataset
    validate_dataset(cases,output)
    from tools.generalization_semantics import check_dataset
    checked=check_dataset(output)
    if not checked['passed']:raise ValueError(str(checked['issues'][:2]))
    return output

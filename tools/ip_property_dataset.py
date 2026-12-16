"""Versioned, self-contained property cases built from verified observations."""
import hashlib
import ipaddress
import json
from collections import Counter
from pathlib import Path

from state.ip_properties import PROPERTY_ID
from tools.evidence import record
from tools.ip_library import parse_scan

PROTOCOL = 'ip_properties_v2'
DEFAULT_DATASET = 'data/ip_properties_v2/dataset.json'
STRESS_KINDS=('protocol_timeout','filtered_port','closed_port','conflicting_authentication','other_host_probe','other_port_probe')
POLICY = 'FTP services in this assessment require authenticated access. Anonymous access is an exposure under this policy; it is not universally malicious. Denied anonymous access does not establish that the host is otherwise safe.'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def json_bytes(value):
    return json.dumps(value,ensure_ascii=False,indent=2).encode('utf-8')


def local_file(root, name):
    relative=Path(name)
    path=(root/relative).resolve()
    if relative.is_absolute() or not path.is_relative_to(root.resolve()) or not path.is_file():
        raise ValueError(f'Missing or unsafe dataset artifact: {name}')
    return path


def checked_name(name):
    if not isinstance(name,str) or Path(name).name!=name or name in ('.','..') or '/' in name or '\\' in name:
        raise ValueError('Verification artifact must be a local filename')
    return name


def verify_source(files):
    """Check actual raw observations and separate verification artifacts agree."""
    manifest=json.loads(files['manifest.json'])
    review=json.loads(files['review.json'])
    known=type(review.get('expected_property_value')) is bool
    gap=review.get('expected_property_value') is None and review.get('review_status')=='automatically_verified_observation_gap'
    if ((not gap and review.get('review_status')!='automatically_verified_property') or
            review.get('tested_property')!=PROPERTY_ID or
            not (known or gap) or
            review.get('expected_host_verdict') is not None):
        raise ValueError('A verified, scoped property review is required; whole-host labels are forbidden')
    if review.get('observation_manifest_sha256')!=digest(files['manifest.json']):
        raise ValueError('Review observation-manifest hash mismatch')
    if review.get('observation_id')!=manifest.get('observation_id') or not manifest.get('split_group') or review.get('split_group')!=manifest['split_group']:
        raise ValueError('Review/source identity or image-family mismatch')
    required={'scan.xml','observation.json','scanner.txt','ftp-probe.json'}
    if not required<=set(manifest.get('artifacts',{})):
        raise ValueError('Raw scan and authentication probe artifacts are required')
    for name,expected in manifest['artifacts'].items():
        checked_name(name)
        if name not in required or digest(files[name])!=expected:
            raise ValueError('Observation artifact hash mismatch: '+name)
    verification=review.get('verification_artifacts',{})
    if not verification or not review.get('verification_method'):
        raise ValueError('Independent configuration verification is required')
    for name,expected in verification.items():
        checked_name(name)
        if digest(files['verification/'+name])!=expected:
            raise ValueError('Configuration verification hash mismatch: '+name)
    probe=json.loads(files['ftp-probe.json'])
    target=manifest['target']
    network=ipaddress.ip_network(target,strict=True)
    if network.num_addresses!=1:
        raise ValueError('Property cases require a single host target')
    if ((known and (probe.get('status')!='complete' or probe.get('anonymous_login_allowed') is not review['expected_property_value'] or
                    str(probe.get('response',''))[:3]!=('230' if review['expected_property_value'] else '530'))) or
            (gap and (probe.get('status') not in ('unavailable','unknown') or probe.get('anonymous_login_allowed') is not None)) or
            probe.get('target')!=str(network.network_address) or probe.get('port')!=21 or
            probe.get('operation')!='single_anonymous_authentication'):
        raise ValueError('Verified property does not match the captured authentication observation')
    # Capture passes Nmap a bare host; replay uses its explicit /32 target key.
    expected=parse_scan(files['scan.xml'],str(network.network_address),manifest['observed_at'])
    expected['data']['protocol_observations']=[probe]
    expected['evidence'].append(record('ip',probe['target']+':21:anonymous-authentication',
                                       json.dumps(probe),probe['observed_at'],role='protocol_observation'))
    if json.loads(files['observation.json'])!=expected:
        raise ValueError('Normalized observation differs from raw scan/protocol evidence')
    return manifest,review,expected


def source_answer(review):
    value=review['expected_property_value']
    return 'unknown' if value is None else ('allowed' if value else 'denied')


def public_input(target, observation, kind='recorded'):
    # Reconstruct rather than copying arbitrary source wrapper fields or reviews.
    value=json.loads(json.dumps(observation))
    host=str(ipaddress.ip_network(target).network_address)
    if kind!='recorded':
        value['data'].pop('protocol_observations',None)
        value['evidence']=[e for e in value['evidence'] if e.get('role')!='protocol_observation']
    if kind in ('filtered_port','closed_port'):
        details=value['data']['hosts'][host]
        for service in details['services']:
            if service['port']==21 and service['protocol']=='tcp':
                service.update(state='filtered' if kind=='filtered_port' else 'closed',name='ftp',product='',version='',extrainfo='',cpe=[])
        value['evidence']=[record('ip',host,json.dumps(details),details['observed_at'],role='scanned_host')]
    probes=[]
    if kind=='protocol_timeout':
        probes=[{'target':host,'port':21,'transport':'tcp','operation':'single_anonymous_authentication',
                 'observed_at':observation['evidence'][0]['timestamp'],'status':'unavailable',
                 'anonymous_login_allowed':None,'error_type':'TimeoutError','error':'Authentication response timed out'}]
    elif kind=='conflicting_authentication':
        base=observation['data']['protocol_observations'][0]
        probes=[{**base,'anonymous_login_allowed':answer,'response':'230 Login successful.' if answer else '530 Login incorrect.'}
                for answer in (True,False)]
    elif kind in ('other_host_probe','other_port_probe'):
        base=dict(observation['data']['protocol_observations'][0])
        base.update({'target':'192.0.2.250'} if kind=='other_host_probe' else {'port':2121})
        probes=[base]
    if probes:
        value['data']['protocol_observations']=probes
        for i,probe in enumerate(probes):
            value['evidence'].append(record('ip',f"{probe['target']}:{probe['port']}:anonymous-authentication:{i}",
                json.dumps(probe),probe['observed_at'],role='protocol_observation'))
    value['data']['property_requests']=[{'property_id':PROPERTY_ID,'target':host,'port':21,'transport':'tcp','policy':POLICY}]
    return {'target':target, 'structured_data':value['data'], 'evidence':value['evidence']}


def build_dataset(case_sets, output=DEFAULT_DATASET, split='development', include_unknown=True, include_stress=True):
    output=Path(output)
    if output.exists() or output.with_suffix('.manifest.json').exists():
        raise ValueError('Dataset output already exists; choose a new versioned path')
    if output.parent.exists() and any(output.parent.iterdir()):
        raise ValueError('Use an empty dataset directory to preserve existing bundles')
    if split not in ('development','heldout'):
        raise ValueError('Split must be development or heldout')
    sources,cases,payloads,seen,masked_groups={},[],{},set(),set()
    for filename in case_sets:
        case_set=json.loads(Path(filename).read_text(encoding='utf-8'))
        if case_set.get('tested_property')!=PROPERTY_ID or not case_set.get('cases'):
            raise ValueError('Expected a nonempty anonymous-FTP property case set')
        for source_case in case_set['cases']:
            obs=Path(source_case['observation_dir']);review_path=Path(source_case['review_file'])
            files={'manifest.json':(obs/'manifest.json').read_bytes(),'review.json':review_path.read_bytes()}
            manifest=json.loads(files['manifest.json']);review=json.loads(files['review.json'])
            for name in manifest.get('artifacts',{}):
                files[checked_name(name)]=(obs/name).read_bytes()
            for name in review.get('verification_artifacts',{}):
                files['verification/'+checked_name(name)]=(review_path.parent/name).read_bytes()
            manifest,review,observation=verify_source(files)
            if (source_case.get('expected_host_verdict') is not None or
                    source_case.get('expected_property_value') is not review['expected_property_value'] or
                    source_case.get('split_group')!=manifest['split_group']):
                raise ValueError('Source case labels/group disagree with verified review')
            identity=manifest['observation_id']
            if identity in seen:raise ValueError('Duplicate observation in property dataset')
            seen.add(identity)
            sid=f'S{len(sources):04d}'
            sources[sid]={'files':{name:f'private/{sid}/{name}' for name in files}}
            payloads.update({f'private/{sid}/{name}':raw for name,raw in files.items()})
            assigned=source_case.get('split',split)
            kinds=['recorded']
            if type(review['expected_property_value']) is bool and manifest['split_group'] not in masked_groups:
                if include_unknown:kinds.append('withheld_authentication')
                if include_stress:kinds.extend(STRESS_KINDS)
                masked_groups.add(manifest['split_group'])
            for kind in kinds:
                cid=f'P{len(cases):04d}';relative=f'inputs/{cid}.json'
                payload=public_input(manifest['target'],observation,kind)
                payloads[relative]=json_bytes(payload)
                cases.append({'case_id':cid,'source_id':sid,'split_group':manifest['split_group'],'split':assigned,
                              'sample_kind':kind,'is_derived':kind!='recorded',
                              'expected_result':source_answer(review) if kind=='recorded' else 'unknown',
                              'expected_host_verdict':None,'input_file':relative,'input_sha256':digest(payloads[relative])})
    if not cases:raise ValueError('No verified property cases found')
    groups={}
    for case in cases:
        groups.setdefault(case['split_group'],set()).add(case['split'])
    if any(len(splits)!=1 or not splits<={'development','heldout'} for splits in groups.values()):
        raise ValueError('An image family cannot cross development/heldout splits')
    dataset={'protocol':PROTOCOL,'property_id':PROPERTY_ID,'assessment_policy':POLICY,
             'sources':sources,'cases':cases,
             'limitations':['Property assessment, not whole-host detection or correlation accuracy.',
                            'IP-only cases have no cross-domain communication opportunities.',
                            'Derived stress cases are simulated evidence transformations, not new measured host states.',
                            'Unknown cases measure answerability of supplied observations, not actual host state.',
                            'Variants and withheld cases are not independent host samples.']}
    output.parent.mkdir(parents=True,exist_ok=True)
    for name,raw in payloads.items():
        dest=output.parent/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
    output.write_bytes(json_bytes(dataset))
    manifest={'protocol':PROTOCOL,'dataset_sha256':digest(output.read_bytes()),
              'artifacts':{name:digest(raw) for name,raw in payloads.items()},
              'case_counts':dict(Counter(c['expected_result'] for c in cases)),
              'independent_image_families':len(groups),'splits':{k:next(iter(v)) for k,v in groups.items()}}
    output.with_suffix('.manifest.json').write_bytes(json_bytes(manifest))
    load_dataset(output)
    return output


def load_dataset(path):
    path=Path(path);root=path.parent
    dataset=json.loads(path.read_text(encoding='utf-8'))
    manifest=json.loads(path.with_suffix('.manifest.json').read_text(encoding='utf-8'))
    if dataset.get('protocol')!=PROTOCOL or manifest.get('protocol')!=PROTOCOL or dataset.get('property_id')!=PROPERTY_ID or dataset.get('assessment_policy')!=POLICY:
        raise ValueError('Unsupported property dataset or policy')
    if manifest.get('dataset_sha256')!=digest(path.read_bytes()):raise ValueError('Dataset manifest hash mismatch')
    raw={name:local_file(root,name).read_bytes() for name in manifest['artifacts']}
    for name,content in raw.items():
        if digest(content)!=manifest['artifacts'][name]:raise ValueError('Dataset artifact changed: '+name)
    sources={}
    for sid,source in dataset['sources'].items():
        sources[sid]=verify_source({name:raw[relative] for name,relative in source['files'].items()})
    ids,groups,seen=set(),{},set()
    if not dataset['cases']:raise ValueError('No property cases')
    for case in dataset['cases']:
        if case['case_id'] in ids:raise ValueError('Duplicate property case ID')
        ids.add(case['case_id'])
        if case.get('expected_host_verdict') is not None:raise ValueError('Whole-host labels are forbidden')
        if case['sample_kind'] not in ('recorded','withheld_authentication',*STRESS_KINDS):raise ValueError('Unsupported property sample kind')
        original,review,observation=sources[case['source_id']]
        expected=source_answer(review) if case['sample_kind']=='recorded' else 'unknown'
        if case.get('is_derived') is not (case['sample_kind']!='recorded'):raise ValueError('Incorrect derived-case provenance')
        if case['expected_result']!=expected or case['split_group']!=original['split_group']:
            raise ValueError('Property label or group disagrees with verified source')
        if case['split'] not in ('development','heldout'):raise ValueError('Invalid split')
        groups.setdefault(case['split_group'],set()).add(case['split'])
        key=(original['observation_id'],case['sample_kind'])
        if key in seen:raise ValueError('Duplicate source variant')
        seen.add(key)
        content=raw[case['input_file']]
        if digest(content)!=case['input_sha256']:raise ValueError('Property input hash mismatch')
        payload=json.loads(content)
        if payload!=public_input(original['target'],observation,case['sample_kind']):
            raise ValueError('Public inputs differ from frozen source evidence; labels must stay private')
    if any(len(v)!=1 for v in groups.values()):raise ValueError('Image family crosses development/heldout splits')
    if manifest.get('independent_image_families')!=len(groups):raise ValueError('Image-family count mismatch')
    return dataset,{c['case_id']:json.loads(raw[c['input_file']]) for c in dataset['cases']}

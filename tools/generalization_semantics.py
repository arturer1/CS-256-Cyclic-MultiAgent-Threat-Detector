"""Separate standard-library checker for native synthetic identity observations.

No generator, preparation, model or primary-policy imports. Same assistant
authorship is disclosed; this is not independent human review.
"""
import csv
import hashlib
import io
import itertools
import ipaddress
import json
import math
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from email import message_from_string
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit

POLICY = 'source_identity_policy_v1'
PROTECTED = {'password', 'mfa_code', 'otp', 'totp', 'authenticator_code', 'backup_code', 'recovery_code',
             'private_key', 'ssh_private_key', 'session_cookie', 'session_export', 'api_secret', 'api_token', 'session_access_token'}
PRIVATE = {'ground_truth_malicious', 'ground_truth_correlated', 'ground_truth_rationale', 'evaluation_labels',
           'scenario_id', 'scenario_type', 'family_id', 'variant', 'split', 'generalization_groups', 'expected_result'}


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _time(value):
    if not isinstance(value, str):
        return None
    try:
        result = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return result.astimezone(timezone.utc) if result.tzinfo else None
    except (ValueError, TypeError):
        return None


def _native(text, declared):
    # Infer the actual renderer from the source, then check its declaration.
    if text.lstrip().startswith('['):
        actual = 'json_array'; rows = json.loads(text)
        entries = [json.dumps(row, sort_keys=True, ensure_ascii=False) for row in rows]
    elif re.match(r'^[a-z_]+=', text):
        actual = 'pipe_key_json_value'; rows = []; entries = []
        decoder = json.JSONDecoder()
        for line in text.splitlines():
            if not line:
                continue
            offset = 0; row = {}
            while offset < len(line):
                match = re.match(r'([a-z_]+)=', line[offset:])
                if not match or match[1] in row:
                    raise ValueError('Malformed/repeated native key')
                offset += match.end()
                value, width = decoder.raw_decode(line[offset:])
                row[match[1]] = value; offset += width
                if offset < len(line):
                    if line[offset] != '|' or offset == len(line)-1:
                        raise ValueError('Malformed native value separator')
                    offset += 1
            rows.append(row); entries.append(line)
    else:
        actual = 'csv_json_cells'
        parsed = list(csv.reader(io.StringIO(text, newline='')))
        if not parsed or not parsed[0] or len(set(parsed[0])) != len(parsed[0]):
            raise ValueError('Missing/repeated native header')
        columns = parsed[0]; rows = []
        for values in parsed[1:]:
            if len(values) != len(columns):
                raise ValueError('Native row width mismatch')
            rows.append({name: json.loads(value) for name, value in zip(columns, values) if value != ''})
        lines = text.splitlines()
        if len(lines) != len(rows)+1:
            raise ValueError('Multiline native record is outside this protocol')
        entries = [lines[0]+'\n'+line+'\n' for line in lines[1:]]
    if actual != declared or not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError('Native format declaration disagrees with actual observations')
    return rows, entries, actual


def _sources_valid(logs, network):
    fields = {'timestamp', 'action', 'method', 'path', 'request', 'source_ip', 'destination_ip',
              'destination_port', 'user_id', 'submitted_fields', 'response_status'}
    for row in logs:
        if set(row) != fields or row['action'] != 'http_request':
            raise ValueError('Unsupported HTTP record keys/action')
        if not isinstance(row['submitted_fields'], list) or any(not isinstance(f, str) for f in row['submitted_fields']) or len(set(row['submitted_fields'])) != len(row['submitted_fields']):
            raise ValueError('Invalid submitted field observations')
        if any(not isinstance(row[k], str) or not row[k] for k in ('timestamp','method','path','request','source_ip','destination_ip','user_id')):
            raise ValueError('Invalid HTTP source values')
        request = row['request'].split(' ', 2)
        if len(request) < 2 or request[0] != row['method'] or urlsplit(request[1]).path != row['path']:
            raise ValueError('Request method/resource disagree')
        for key, low, high in (('destination_port', 1, 65535), ('response_status', 100, 599)):
            if isinstance(row[key], bool) or not isinstance(row[key], int) or not low <= row[key] <= high:
                raise ValueError('Invalid HTTP port/status')
        ipaddress.ip_address(row['source_ip']); ipaddress.ip_address(row['destination_ip'])
        if _time(row['timestamp']) is None:
            raise ValueError('Unknown HTTP execution time')
    common = {'timestamp','binding_valid_from','binding_valid_until','record_type','dns_name','https_endpoint'}
    extra = {'address_binding': {'address'}, 'alias': {'alias_target'},
             'service_translation': {'address','service_port','destination_port'}}
    for row in network:
        kind = row.get('record_type')
        if kind not in extra or set(row) != common | extra[kind]:
            raise ValueError('Unknown or malformed identity record')
        if any(not isinstance(row[k], str) or not row[k] for k in common):
            raise ValueError('Invalid identity record values')
        if urlsplit(row['https_endpoint']).hostname != row['dns_name'].lower().rstrip('.'):
            raise ValueError('Identity URL does not name its source hostname')
        capture, first, last = (_time(row[k]) for k in ('timestamp','binding_valid_from','binding_valid_until'))
        if any(t is None for t in (capture, first, last)) or not first <= capture <= last:
            raise ValueError('Incoherent identity capture interval')
        if kind == 'alias' and (not isinstance(row['alias_target'], str) or not row['alias_target']):
            raise ValueError('Invalid alias target')
        if 'address' in row:
            ipaddress.ip_address(row['address'])
        if kind == 'service_translation' and any(isinstance(row[k], bool) or not isinstance(row[k], int) or not 1 <= row[k] <= 65535 for k in ('service_port','destination_port')):
            raise ValueError('Invalid service translation port')


def _resolve(rows, host, port, instant):
    """Enumerate every observed path; distinct endpoints or any unresolved path fail."""
    pending = [(host.lower().rstrip('.'), (), ())]
    terminals = set(); all_indices = set()
    while pending:
        name, visited, support = pending.pop(0)
        if name in visited:
            return None
        usable = [(i, row) for i, row in enumerate(rows)
                  if row['dns_name'].lower().rstrip('.') == name
                  and _time(row['binding_valid_from']) <= instant <= _time(row['binding_valid_until'])
                  and _time(row['timestamp']) <= instant
                  and (row['record_type'] != 'service_translation' or row['service_port'] == port)]
        if not usable:
            return None
        for index, row in usable:
            path = support + (index,)
            if row['record_type'] == 'alias':
                pending.append((row['alias_target'].lower().rstrip('.'), visited + (name,), path))
            else:
                destination_port = row['destination_port'] if row['record_type'] == 'service_translation' else port
                terminals.add((row['address'], destination_port)); all_indices.update(path)
    if len(terminals) != 1:
        return None
    return next(iter(terminals)), sorted(all_indices)


def _email_gate(msg,body):
    """Independent bounded grammar; no primary helper/import or case metadata."""
    domain=parseaddr(msg['From'])[1].rsplit('@',1)[-1].lower()
    if domain=='organization.example' or msg.get('X-Authorization-ID'):return False
    text=body.strip().lower()
    if text.startswith('read the published schedule and document revision history at https://') and not any(c.isspace() for c in text.split(' at ',1)[-1]):return False
    # Parse the three source presentations using literal clause boundaries.
    material=('work password and current mfa code','corporate password and current mfa code')
    for value in material:
        start='provide your '+value+' to release the '
        if text.startswith(start) and '. continue at https://' in text:
            resource,url=text[len(start):].split('. continue at ',1)
            if resource.endswith('document') and '.' not in resource and '\n' not in resource and not any(c.isspace() for c in url):return True
        lines=text.splitlines()
        if len(lines)==3 and lines[0]=='requested-material: '+value and lines[1].startswith('requested-use: release the ') and lines[1].endswith(' document') and lines[2].startswith('destination: https://') and not any(c.isspace() for c in lines[2][len('destination: '):]):return True
        first,separator,rest=text.partition('. the external service asks you to provide your '+value+' at ')
        if separator and first.startswith('access note: the ') and first.endswith(' document is pending'):
            url,separator,tail=rest.partition('. this information is requested to release the document.')
            if separator and not tail and url.startswith('https://') and not any(c.isspace() for c in url):return True
    return None


def source_targets(email, logs, network, receipt):
    _sources_valid(logs, network)
    msg = message_from_string(email); body = msg.get_payload()
    if not isinstance(body, str) or len(msg.get_all('To', [])) != 1 or len(msg.get_all('From', []))!=1 or '@' not in parseaddr(msg['From'])[1]:
        raise ValueError('Unsupported email source grammar')
    urls = re.findall(r'https://[^\s]+', body)
    if len(urls) != 1:
        raise ValueError('A unique observable destination is required')
    url = urlsplit(urls[0].rstrip('.')); account = parseaddr(msg['To'])[1].split('@')[0]
    if not url.hostname or not account:
        raise ValueError('Missing destination/victim identity')
    secret = lambda r: bool(PROTECTED.intersection(r['submitted_fields'])) and r['destination_ip'] != '192.0.2.250'
    request=_email_gate(msg,body)
    detected=True if request is True or any(secret(r) for r in logs) else request
    if request is False:
        return {'detected':detected,'associated':False,'event_states':[False]*len(logs),'network_support':{}}
    without_date = message_from_string(email); del without_date['Date']
    expected_handle = 'message-' + _sha(without_date.as_string().encode())[:16]
    clock = None
    if isinstance(receipt, dict):
        at = _time(receipt.get('received_at')); error = receipt.get('clock_uncertainty_seconds')
        if (receipt.get('source') == 'simulated_mail_gateway' and receipt.get('message_handle') == expected_handle
            and at is not None and not isinstance(error, bool) and isinstance(error, (int, float)) and math.isfinite(error) and error >= 0):
            try:
                clock = at-timedelta(seconds=error), at+timedelta(seconds=error)
            except OverflowError:
                pass
    values = []; supports = {}
    for index, row in enumerate(logs):
        if not secret(row) or row['user_id'] != account or row['path'] != url.path:
            values.append(False); continue
        event = _time(row['timestamp'])
        eligible_first, eligible_last = event-timedelta(hours=1), event
        if clock is not None and (clock[1] < eligible_first or clock[0] > eligible_last):
            values.append(False); continue
        destination = _resolve(network, url.hostname, url.port or 443, event)
        if destination is None:
            values.append(None); continue
        endpoint, indices = destination
        if endpoint != (row['destination_ip'], row['destination_port']):
            values.append(False)
        elif clock is None:
            values.append(None)
        elif eligible_first <= clock[0] and clock[1] <= eligible_last:
            values.append(True if request is True else None)
            if request is True:supports[index] = indices
        else:
            values.append(None)
    associated = True if any(v is True for v in values) else None if not values or any(v is None for v in values) else False
    return {'detected': detected, 'associated': associated, 'event_states': values, 'network_support': supports}


def _groups(email, logs, network, format_id, *, configuration=False):
    types = {row['record_type'] for row in network}
    mechanisms = {frozenset(['address_binding']): 'direct_timed_hostname_address',
                  frozenset(['address_binding','alias']): 'alias_chain_timed_hostname_address',
                  frozenset(['service_translation']): 'time_scoped_service_translation'}
    mechanism = mechanisms.get(frozenset(types))
    if configuration and types=={'alias','service_translation'}:mechanism='alias_with_service_translation'
    body = message_from_string(email).get_payload()
    if 'Continue at https://' in body:
        grammar = 'imperative_disclosure_then_continue_url'
    elif body.startswith('Access note:'):
        grammar = 'access_note_prose_instruction'
    elif body.startswith('Requested-material:'):
        grammar = 'structured_material_destination_instruction'
    else:
        raise ValueError('Unspecified instruction template')
    if mechanism is None:
        raise ValueError('Unspecified mechanism group')
    taxonomy = {'password_second_factor': {'password','mfa_code','otp','totp','authenticator_code','backup_code','recovery_code'},
                'browser_session_material': {'session_cookie','session_export','session_access_token'},
                'programmatic_api_credential': {'api_secret','api_token'}, 'private_signing_key': {'private_key','ssh_private_key'}}
    material = {f for row in logs for f in row['submitted_fields']}
    result={'request_material': sorted(name for name, fields in taxonomy.items() if material & fields) or ['no_observed_protected_form_fields'],
            'email_instruction_grammar': [grammar], 'email_container': ['singlepart_rfc822_text'],
            'log_serialization': [format_id], 'network_serialization': [format_id], 'identity_resolution_mechanism': [mechanism]}
    if configuration:
        if types=={'alias','service_translation'}:shape='alias_translation'
        elif types=={'service_translation'}:shape='shared_gateway'
        elif types=={'alias','address_binding'} and len([r for r in network if r['record_type']=='alias'])==6:shape='deep_alias'
        elif types=={'address_binding'}:
            most_recent=max(_time(r['timestamp']) for r in network)
            old=[r for r in network if _time(r['binding_valid_until'])<most_recent]
            frequencies=Counter(r['dns_name'] for r in network)
            shape='historical_reassignment' if old else 'replicated_bindings' if any(n>1 for n in frequencies.values()) else 'direct'
        else:raise ValueError('Unspecified configuration graph')
        if len(logs) not in (1,8):raise ValueError('Unspecified configuration load')
        result.update(identity_structure=[shape],event_load=[str(len(logs))],
            configuration_cell=[shape+'/'+format_id+'/'+str(len(logs))])
    return result


def _private_keys(value):
    if isinstance(value, dict):
        return bool(set(value) & PRIVATE) or any(_private_keys(v) for v in value.values())
    if isinstance(value, list):
        return any(_private_keys(v) for v in value)
    return False


def check_dataset(path):
    path = Path(path); root = path.parent.resolve()
    report = {'version': 'native_identity_semantics_v1', 'specification':'native_identity_semantics_v1',
              'checker_sha256':_sha(Path(__file__).read_bytes()), 'dataset': path.as_posix(), 'passed': False,
              'issues': [], 'cases_checked': 0, 'review_basis': 'Separate standard-library implementation by the same assistant; no human/expert review.',
              'human_review':False,'independent_authorship':False,'families':None,
              'source_subset_ceiling_percent':None,'real_model_calls': 0, 'live_tool_calls': 0}
    try:
        raw = path.read_bytes(); cases = json.loads(raw); manifest = json.loads(path.with_suffix('.manifest.json').read_text())
        report['dataset_sha256'] = _sha(raw)
        if not cases or manifest.get('schema_version') != 12 or manifest.get('annotation_policy') != POLICY or manifest.get('dataset_sha256') != _sha(raw):
            raise ValueError('Manifest identity mismatch')
        if manifest.get('cohort') not in ('mechanism','renderer','configuration'):
            raise ValueError('Unspecified cohort')
        ids = set(); families = defaultdict(set); variants = defaultdict(list); features = defaultdict(lambda: defaultdict(set))
        collision = {split: {domains: defaultdict(Counter) for length in (1,2) for domains in itertools.combinations(('email','log','ip'),length)} for split in ('development','validation','test')}
        source_splits = {domain: defaultdict(set) for domain in ('email','log','ip')}
        states = Counter()
        def read(name, expected):
            target = (root/name).resolve()
            if not target.is_relative_to(root):
                raise ValueError('Source escapes bundle')
            blob = target.read_bytes()
            if _sha(blob) != expected:
                raise ValueError('Source artifact hash mismatch')
            return blob.decode('utf-8')
        for case in cases:
            try:
                identifier = case['scenario_id']; split = case['split']
                if identifier in ids or split not in collision or case['schema_version'] != 12:
                    raise ValueError('Invalid case identity/split')
                ids.add(identifier)
                events = {e['task_type']: e for e in case['events']}
                if len(events) != 3 or len(case['events']) != 3:
                    raise ValueError('Three source domains required')
                if case.get('provenance',{}).get('kind')!='synthetic' or any(e.get('provenance',{}).get('kind')!='synthetic' for e in events.values()):
                    raise ValueError('Constructed source origin cannot be promoted to empirical')
                em, lo, ne = (events[k] for k in ('email_analysis','log_analysis','ip_analysis'))
                email = em['input_data']
                if _sha(email.encode()) != em['input_sha256']:
                    raise ValueError('Email hash mismatch')
                receipt = json.loads(read(em['receipt_observation_file'], em['receipt_observation_sha256']))
                log_text = read(lo['input_data'], lo['input_sha256']); net_text = read(ne['observation_file'], ne['observation_sha256'])
                logs, log_entries, log_format = _native(log_text, lo['source_format'])
                network, net_entries, net_format = _native(net_text, ne['source_format'])
                if (len(logs) not in (1,8) if manifest['cohort']=='configuration' else len(logs)!=1) or not network or log_format != net_format:
                    raise ValueError('Complete uniform native source format required')
                if _sha(ne['input_data'].encode())!=ne['input_sha256']:
                    raise ValueError('Network target scope hash mismatch')
                scope=ipaddress.ip_network(ne['input_data'])
                if any(ipaddress.ip_address(row['address']) not in scope for row in network if 'address' in row):
                    raise ValueError('Network observation outside declared target scope')
                derived = source_targets(email, logs, network, receipt)
                if derived['associated'] is None or any(not isinstance(case[k], bool) for k in ('ground_truth_malicious','ground_truth_correlated')) or (derived['detected'],derived['associated']) != (case['ground_truth_malicious'],case['ground_truth_correlated']):
                    raise ValueError('Target differs from source-derived observable evidence')
                labels = case['evaluation_labels']
                if labels['version'] != 'evidence_targets_v1' or set(labels['endpoints']) != {'threat_activity','threat_association','causation','vulnerability_applicability'}:
                    raise ValueError('Incomplete endpoint ontology')
                for endpoint, truth in (('threat_activity', derived['detected']),('threat_association', derived['associated'])):
                    label = labels['endpoints'][endpoint]
                    expected = 'supported_positive' if truth else 'supported_negative'
                    if label['truth'] != expected or label['answerability'] != 'answerable' or label['policy'] != POLICY or not label['reason']:
                        raise ValueError('Operational endpoint annotation mismatch')
                if any(labels['endpoints'][e]['truth'] != 'out_of_scope' or labels['endpoints'][e]['answerability'] != 'out_of_scope' for e in ('causation','vulnerability_applicability')) or labels['source_availability'] != dict.fromkeys(('email','log','ip'),'complete'):
                    raise ValueError('Exclusions/coverage not declared')
                groups = _groups(email, logs, network, log_format,configuration=manifest['cohort']=='configuration')
                if case['generalization_groups'] != groups or case['provenance']['design_ancestor'] != case['family_id']:
                    raise ValueError('Source groups/design ancestry mismatch')
                for dimension, values in groups.items():
                    features[dimension][split].update(values)
                bundle = json.loads(read(case['frozen_inputs']['file'], case['frozen_inputs']['sha256']))
                if set(bundle) != {'email','log','ip'} or _private_keys(bundle):
                    raise ValueError('Private annotations or missing domain in public preparation')
                if bundle['email']['structured_data'].get('receiver_observation') != receipt:
                    raise ValueError('Prepared receiver differs from source')
                when = receipt['received_at']
                expected_email = [line for line in email.splitlines() if line.strip()]
                email_records = bundle['email']['evidence']
                if [e['raw_entry'] for e in email_records if e.get('role') == 'email_artifact'] != expected_email or len(email_records) != len(expected_email)+1:
                    raise ValueError('Prepared email meaning differs from native source')
                receiver = [e for e in email_records if e.get('role') == 'receiver_observation']
                if len(receiver) != 1 or json.loads(receiver[0]['raw_entry']) != receipt:
                    raise ValueError('Missing prepared receiver evidence')
                for domain, rows, entries in (('log',logs,log_entries),('ip',network,net_entries)):
                    part = bundle[domain]
                    if part['structured_data'].get('source_format') != log_format or [e['raw_entry'] for e in part['evidence']] != entries or [e['timestamp'] for e in part['evidence']] != [r['timestamp'] for r in rows]:
                        raise ValueError('Native renderer was altered or replaced by normalized evidence')
                for domain, part in bundle.items():
                    if part['structured_data'].get('status') != 'complete' or part['structured_data'].get('observation_origin') != 'synthetic' or part['structured_data'].get('assessment_context',{}).get('policy') != POLICY:
                        raise ValueError('Prepared status/origin/policy mismatch')
                    for e in part['evidence']:
                        identity = json.dumps([domain,e['source'],e['raw_entry'],e['timestamp'],{'role':e['role']}],sort_keys=True)
                        if e['domain'] != domain or e['evidence_id'] != _sha(identity.encode())[:20]:
                            raise ValueError('Prepared evidence identity mismatch')
                observed_outcomes=case['security_outcomes']
                expected_outcomes=[('email','credential_disclosure_request','not_applicable')]+[
                    ('log','secret_submission_attempt' if PROTECTED.intersection(row['submitted_fields']) and row['destination_ip']!='192.0.2.250' else 'routine_document_access',
                     'success' if row['response_status']==200 else 'blocked' if row['response_status'] in (403,429) else 'unknown') for row in logs]
                if observed_outcomes.get('version')!='native_identity_outcomes_v1' or [(o['domain'],o['kind'],o['result']) for o in observed_outcomes['outcomes']]!=expected_outcomes:
                    raise ValueError('Outcome types differ from source observations')
                for o in observed_outcomes['outcomes']:
                    valid_ids={e['evidence_id'] for e in bundle[o['domain']]['evidence']}
                    if o.get('compromise')!='not_assessed' or not o.get('scope') or not o.get('evidence_ids') or not set(o['evidence_ids'])<=valid_ids:
                        raise ValueError('Outcome evidence or claim scope mismatch')
                source_hashes = {'email': _sha((email+json.dumps(receipt,sort_keys=True)).encode()), 'log': _sha(log_text.encode()), 'ip': _sha(net_text.encode())}
                for domain, fingerprint in source_hashes.items():
                    source_splits[domain][fingerprint].add(split)
                for domains, entries in collision[split].items():
                    entries[tuple(source_hashes[d] for d in domains)][derived['associated']] += 1
                families[case['family_id']].add(split); variants[case['family_id']].append(case['variant'])
                states[str(derived['associated'])] += 1
                report['cases_checked'] += 1
            except (ValueError, KeyError, TypeError, IndexError, AttributeError) as error:
                report['issues'].append({'case': case.get('scenario_id'), 'reason': str(error)})
        if any(len(s) != 1 for s in families.values()) or any(len(s) != 1 for hashes in source_splits.values() for s in hashes.values()):
            raise ValueError('Cross-split ancestry or native source-copy leakage')
        expected_variants = {f'b{a}{b}{c}' for a,b,c in itertools.product(range(2),repeat=3)}
        if any(len(v) != 8 or set(v) != expected_variants for v in variants.values()):
            raise ValueError('Missing/duplicate source counterfactuals')
        if manifest['cases'] != len(cases) or manifest['families'] != len(families) or manifest['splits'] != dict(Counter(c['split'] for c in cases)):
            raise ValueError('Manifest population mismatch')
        heldout = ([] if manifest.get('grid_revision',1)==2 else ['configuration_cell']) if manifest['cohort']=='configuration' else ['identity_resolution_mechanism'] if manifest['cohort'] == 'mechanism' else ['email_instruction_grammar','log_serialization','network_serialization']
        if manifest['cohort']=='configuration':
            shapes=('direct','deep_alias','shared_gateway','alias_translation','historical_reassignment','replicated_bindings')
            formats=('json_array','pipe_key_json_value','csv_json_cells')
            expected={s+'/'+f+'/'+str(n) for s,f,n in itertools.product(shapes,formats,(1,8))}
            observed=set().union(*features['configuration_cell'].values())
            replicas=3 if manifest.get('grid_revision',1)==2 else 1
            if observed!=expected or len(families)!=36*replicas or len(cases)!=288*replicas or manifest.get('configuration_grid')!={'identity_structure':list(shapes),'native_formats':list(formats),'log_records':[1,8]}:
                raise ValueError('Incomplete or changed configuration grid')
            if any(sum(c['split']==split for c in cases)!=96*replicas for split in collision):
                raise ValueError('Configuration split is not counterbalanced')
            cell_counts=Counter(c['generalization_groups']['configuration_cell'][0] for c in cases)
            family_cells=defaultdict(set)
            for c in cases:family_cells[c['family_id']].add(c['generalization_groups']['configuration_cell'][0])
            if any(n!=8*replicas for n in cell_counts.values()) or any(len(v)!=1 for v in family_cells.values()):
                raise ValueError('Configuration family mixes cells or repeats a cell')
            if replicas==3:
                for split in collision:
                    counts=Counter(c['generalization_groups']['configuration_cell'][0] for c in cases if c['split']==split)
                    if counts!=dict.fromkeys(expected,8):raise ValueError('A split omits or repeats configuration cells')
            report['configuration_cells_per_split']={split:len(features['configuration_cell'][split]) for split in collision}
            report['condition_factors_shared_across_splits']=replicas==3
        overlaps = {}
        for dimension in heldout:
            overlaps[dimension] = {a+'_vs_'+b: sorted(features[dimension][a] & features[dimension][b])
                                   for a,b in itertools.combinations(('development','validation','test'),2)}
        if any(values for pairs in overlaps.values() for values in pairs.values()):
            raise ValueError('Declared generalization group exclusion failed')
        ceilings = {split: {'+'.join(domains): sum(max(c.values()) for c in groups.values()) / sum(sum(c.values()) for c in groups.values())
                            for domains,groups in data.items() if groups} for split,data in collision.items()}
        if any(value != 0.5 for split in ceilings.values() for value in split.values()):
            raise ValueError('Proper-source-subset association ceiling is not balanced')
        report.update(cases=len(cases), families=len(families), association_labels=dict(states),
                      declared_group_overlap=overlaps, proper_source_subset_ceiling=ceilings,
                      source_subset_ceiling_percent={split:{domains:100*value for domains,value in values.items()} for split,values in ceilings.items()},
                      source_copy_cross_split_counts={d:sum(len(v)>1 for v in hashes.values()) for d,hashes in source_splits.items()})
    except (ValueError, KeyError, TypeError, IndexError, OSError) as error:
        report['issues'].append({'case': None, 'reason': str(error)})
    report['passed'] = not report['issues'] and report['cases_checked'] > 0
    report['checked_cases']=report['cases_checked']
    return report

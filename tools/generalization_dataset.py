"""Synthetic source mechanisms and native renderers for separate transfer cohorts.

All policy, preparation and annotation functions consume observations only.
The separate semantic implementation does not import this module.
"""
import copy
import itertools
import ipaddress
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from email import message_from_string
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit

from tools.native_identity import encode_native, decode_native, native_entries, hostname, resolve_endpoint
from state.label_ontology import EvaluationLabels, EndpointLabel, binary_label
from state.security_outcomes import ObservedOutcome
from tools.architecture_dataset import artifact, encoded, sha, put, stamp
from tools.evidence import record, utc_time
from tools.raw_observation_dataset import CREDENTIAL_FIELDS, ALLOWED_RECEIVERS
from tools.native_email import credential_request
from tools.receipt_dataset import receipt_interval

VERSION = 12
POLICY = 'source_identity_policy_v1'
FORMATS = ('json_array', 'pipe_key_json_value', 'csv_json_cells')
MECHANISMS = ('direct_timed_hostname_address', 'alias_chain_timed_hostname_address', 'time_scoped_service_translation')
VARIANTS = {f'b{a}{b}{c}' for a, b, c in itertools.product(range(2), repeat=3)}
THEMES = ('facilities', 'library', 'parking', 'mentoring', 'wellness', 'seminar',
          'inventory', 'laboratory', 'membership', 'maintenance', 'reception', 'scheduling',
          'printing', 'outreach', 'visitors', 'workshop', 'licensing', 'donations')


def protocol():
    return {
        'policy': POLICY,
        'source_origin': 'All observations are constructed synthetic records; no real DNS, gateway, receiver or incident capture is asserted.',
        'detection_scope': 'External untrusted requests to disclose work authentication material and HTTP requests carrying protected form fields outside the complete trusted receiver allowlist are policy violations. A response code does not establish authentication, exploitation or compromise.',
        'credential_field_names': sorted(CREDENTIAL_FIELDS),
        'allowed_credential_receivers': list(ALLOWED_RECEIVERS),
        'association_requirements': 'An eligible protected-field request must match the email recipient account, URL path and resolved destination address AND port. It must occur within one hour after receiver-observed delivery. An address alone is insufficient when translation ports differ. A supported interaction is association, not causation.',
        'identity_resolution': 'Use only mappings captured by execution and valid at execution. address_binding maps a hostname to an address with the requested service port. alias maps a hostname to alias_target and requires every edge and final binding. service_translation maps dns_name/service_port to observed address/destination_port. Every applicable path must resolve coherently to the same endpoint; a cycle, missing required edge, conflicting endpoint or unavailable mapping is insufficient. Historical rows outside the interval do not override current mappings.',
        'receipt_time': 'The separate simulated_mail_gateway observation binds to the email independently of sender Date. Require the association for all times in the receiver uncertainty interval; a boundary overlap is insufficient unless another necessary condition definitely fails.',
        'native_formats': 'json_array is an array of raw record objects. pipe_key_json_value has one record per line, key=JSON-value pairs separated by | (embedded separators/newlines are unsupported). csv_json_cells has a header and one record per line; each nonempty cell is a JSON value, with an empty cell meaning the field is absent. Native rows, including CSV column names, are supplied as source evidence. Formats encode observations, not verdicts.',
        'uncertainty': 'Missing or contradictory required observations are not supported negatives. Preserve activity detection independently. These bounded, single-candidate sessions do not define partially known multi-edge graph completion.'}












def email_request(email):
    msg = message_from_string(email)
    body = msg.get_payload()
    if not isinstance(body, str):
        return None
    links = re.findall(r'https://[^\s]+', body)
    if len(links) != 1:
        return None
    url = urlsplit(links[0].rstrip('.'))
    user = parseaddr(msg.get('To', ''))[1].split('@')[0]
    return (url.hostname, url.port or 443, url.path, user) if url.hostname and user else None


def protected_request(row):
    return bool(set(row.get('submitted_fields', [])) & CREDENTIAL_FIELDS) and row.get('destination_ip') not in ALLOWED_RECEIVERS


def observed_targets(email, logs, network, receipt):
    """Operational targets, independent of scenario metadata and generation flags."""
    request = email_request(email)
    msg = message_from_string(email)
    body = msg.get_payload()
    disclosure=credential_request(email)
    detected = True if disclosure is True or any(protected_request(row) for row in logs) else disclosure
    if disclosure is False:
        return {'detected':detected,'associated':False,'event_states':[False]*len(logs),'network_support':{}}
    interval = receipt_interval(receipt)
    without_date = message_from_string(email); del without_date['Date']
    if not isinstance(receipt, dict) or receipt.get('message_handle') != 'message-' + sha(without_date.as_string().encode())[:16]:
        interval = None
    states = []; supports = {}
    for index, row in enumerate(logs):
        if request is None:
            states.append(None); continue
        host, port, path, user = request
        if not protected_request(row) or row.get('user_id') != user or row.get('path') != path:
            states.append(False); continue
        at = utc_time(row.get('timestamp'))
        if at is None:
            states.append(None); continue
        if interval is not None and (interval[1] < at - timedelta(hours=1) or interval[0] > at):
            states.append(False); continue
        resolved = resolve_endpoint(network, host, port, at)
        if resolved is None:
            states.append(None); continue
        endpoint, indices = resolved
        if endpoint != (row.get('destination_ip'), row.get('destination_port')):
            states.append(False)
        elif interval is None:
            states.append(None)
        elif at - timedelta(hours=1) <= interval[0] <= interval[1] <= at:
            states.append(True if disclosure is True else None)
            if disclosure is True:supports[index] = indices
        else:
            states.append(None)
    associated = True if True in states else None if not logs or None in states else False
    return {'detected': detected, 'associated': associated, 'event_states': states, 'network_support': supports}


def labels(email, logs, network, receipt):
    target = observed_targets(email, logs, network, receipt)
    excluded = EndpointLabel(truth='out_of_scope', answerability='out_of_scope', policy=POLICY,
                             reason='No independent causal or vulnerability-applicability observations are supplied.')
    return EvaluationLabels(source_availability={'email': 'complete' if receipt_interval(receipt) else 'partial',
                                                 'log': 'complete' if logs else 'unavailable',
                                                 'ip': 'complete' if network else 'unavailable'}, endpoints={
        'threat_activity': binary_label(target['detected'], policy=POLICY, reason='Observed external disclosure request or protected-field attempt, not compromise.'),
        'threat_association': binary_label(target['associated'], policy=POLICY, reason='All required receiver, account/resource and time-scoped endpoint/port observations under the supplied identity policy.'),
        'causation': excluded, 'vulnerability_applicability': excluded})


def prepare(email, log_text, network_text, receipt, format_id):
    when = receipt.get('received_at')
    email_source = 'email:' + sha(email.encode())[:16]
    evidence = [record('email', email_source, line, when, role='email_artifact') for line in email.splitlines() if line.strip()]
    evidence.append(record('email', 'receiver:' + sha(encoded(receipt))[:16], json.dumps(receipt, sort_keys=True), when, role='receiver_observation'))
    bundle = {'email': {'structured_data': {'status': 'complete', 'observation_origin': 'synthetic',
                'assessment_context': protocol(), 'receiver_observation': copy.deepcopy(receipt)}, 'evidence': evidence}}
    for domain, text in (('log', log_text), ('ip', network_text)):
        rows, entries = native_entries(text, format_id)
        source = domain + ':' + sha(text.encode())[:16]
        bundle[domain] = {'structured_data': {'status': 'complete' if rows else 'unavailable',
            'observation_origin': 'synthetic', 'assessment_context': protocol(), 'source_format': format_id},
            'evidence': [record(domain, source, entry, row.get('timestamp'), role='event' if domain == 'log' else 'service_observation')
                         for row, entry in zip(rows, entries)]}
    return bundle


def features(email, logs, network, format_id, *, configuration=False):
    from tools.generalization import MATERIALS
    kinds = {r.get('record_type') for r in network}
    mechanism = MECHANISMS[0] if kinds == {'address_binding'} else MECHANISMS[1] if kinds == {'alias', 'address_binding'} else MECHANISMS[2] if kinds == {'service_translation'} else 'alias_with_service_translation' if configuration and kinds=={'alias','service_translation'} else None
    if mechanism is None:
        raise ValueError('Unsupported constructed resolution mechanism')
    body = message_from_string(email).get_payload()
    grammar = 'imperative_disclosure_then_continue_url' if isinstance(body, str) and 'Continue at https://' in body else 'access_note_prose_instruction' if isinstance(body, str) and body.startswith('Access note:') else 'structured_material_destination_instruction' if isinstance(body, str) and body.startswith('Requested-material:') else None
    if grammar is None or format_id not in FORMATS:
        raise ValueError('Unspecified native renderer/instruction grammar')
    fields = {f for row in logs for f in row['submitted_fields']}
    result={'request_material': sorted(k for k, v in MATERIALS.items() if fields & v) or ['no_observed_protected_form_fields'],
            'email_instruction_grammar': [grammar], 'email_container': ['singlepart_rfc822_text'],
            'log_serialization': [format_id], 'network_serialization': [format_id],
            'identity_resolution_mechanism': [mechanism]}
    if configuration:
        latest=max(utc_time(r['timestamp']) for r in network)
        historical=any(utc_time(r['binding_valid_until'])<latest for r in network)
        counts=Counter(r['dns_name'] for r in network)
        shape=('alias_translation' if kinds=={'alias','service_translation'} else
            'deep_alias' if kinds=={'alias','address_binding'} and sum(r['record_type']=='alias' for r in network)==6 else
            'shared_gateway' if kinds=={'service_translation'} else
            'historical_reassignment' if kinds=={'address_binding'} and historical else
            'replicated_bindings' if kinds=={'address_binding'} and max(counts.values())>1 else
            'direct' if kinds=={'address_binding'} else None)
        if shape is None or len(logs) not in (1,8):raise ValueError('Unspecified configuration structure/load')
        result.update(identity_structure=[shape],event_load=[str(len(logs))],
            configuration_cell=[shape+'/'+format_id+'/'+str(len(logs))])
    return result


def outcomes(email, logs, bundle):
    result = []
    msg = message_from_string(email); body = msg.get_payload()
    if credential_request(email) is True:
        result.append(ObservedOutcome(kind='credential_disclosure_request', result='not_applicable', domain='email',
            evidence_ids=[e['evidence_id'] for e in bundle['email']['evidence'] if e.get('role')=='email_artifact'],
            scope='Constructed request to disclose work authentication material; no successful disclosure or compromise observed.'))
    for row, item in zip(logs, bundle['log']['evidence']):
        result.append(ObservedOutcome(kind='secret_submission_attempt' if protected_request(row) else 'routine_document_access',
            result='success' if row['response_status']==200 else 'blocked' if row['response_status'] in (403,429) else 'unknown',
            domain='log', evidence_ids=[item['evidence_id']],
            scope='HTTP transport response only; not authentication, exploit success or compromise. Identity mappings do not supply a host-security outcome.'))
    return {'version':'native_identity_outcomes_v1','review_basis':'Explicit synthetic source policy; separate executable checking, no human/expert review.',
            'outcomes':[r.model_dump() for r in result]}


def source_case(case, path):
    root = Path(path).parent
    events = {e['task_type']: e for e in case['events']}
    email_event, log_event, ip_event = (events[k] for k in ('email_analysis', 'log_analysis', 'ip_analysis'))
    if len(events) != 3 or len(case['events']) != 3:
        raise ValueError('Generalization case requires exactly three sources')
    def read(name, expected):
        raw = artifact(root, name).read_bytes()
        if sha(raw) != expected:
            raise ValueError('Changed generalization source artifact')
        return raw.decode('utf-8')
    email = email_event['input_data']
    if sha(email.encode()) != email_event['input_sha256']:
        raise ValueError('Changed generalization email')
    log_text = read(log_event['input_data'], log_event['input_sha256'])
    network_text = read(ip_event['observation_file'], ip_event['observation_sha256'])
    receipt = json.loads(read(email_event['receipt_observation_file'], email_event['receipt_observation_sha256']))
    format_id = log_event['source_format']
    if ip_event['source_format'] != format_id:
        raise ValueError('Mixed source renderer needs a separately defined cohort')
    if sha(ip_event['input_data'].encode()) != ip_event['input_sha256']:
        raise ValueError('Changed generalization target scope')
    return email, log_text, network_text, receipt, format_id


def validate_dataset(cases, path):
    from tools.generalization import validate_holdout
    path = Path(path)
    manifest = json.loads(path.with_suffix('.manifest.json').read_text())
    if manifest.get('schema_version') != VERSION or manifest.get('annotation_policy') != POLICY or manifest.get('dataset_sha256') != sha(path.read_bytes()) or json.loads(path.read_text()) != cases:
        raise ValueError('Generalization manifest/source mismatch')
    cohort = manifest['cohort']
    if cohort not in ('mechanism', 'renderer','configuration'):
        raise ValueError('Unknown generalization cohort')
    bundles = {}; grouped = []; variants = defaultdict(set); family_cases = Counter()
    sources = {d: defaultdict(set) for d in ('email', 'log', 'ip')}
    for case in cases:
        if case.get('schema_version') != VERSION or not case.get('scenario_id') or case['scenario_id'] in bundles:
            raise ValueError('Invalid or duplicate generalization case')
        if case.get('provenance',{}).get('kind')!='synthetic' or any(e.get('provenance',{}).get('kind')!='synthetic' for e in case['events']):
            raise ValueError('Synthetic source origin cannot be promoted to empirical')
        email, log_text, network_text, receipt, format_id = source_case(case, path)
        logs, network = decode_native(log_text, format_id), decode_native(network_text, format_id)
        if (len(logs) not in (1,8) if cohort=='configuration' else len(logs)!=1) or not network:
            raise ValueError('Complete generalization cohort requires one candidate log and observed identity sources')
        scope=ipaddress.ip_network(next(e['input_data'] for e in case['events'] if e['task_type']=='ip_analysis'))
        if any(ipaddress.ip_address(row['address']) not in scope for row in network if 'address' in row):
            raise ValueError('Identity observation lies outside declared network scope')
        result = observed_targets(email, logs, network, receipt)
        if result['associated'] is None or (case['ground_truth_malicious'], case['ground_truth_correlated']) != (result['detected'], result['associated']):
            raise ValueError('Generalization target disagrees with available observations')
        if case['evaluation_labels'] != labels(email, logs, network, receipt).model_dump():
            raise ValueError('Generalization operational annotations changed')
        bundle = prepare(email, log_text, network_text, receipt, format_id)
        frozen = artifact(path.parent, case['frozen_inputs']['file']).read_bytes()
        if sha(frozen) != case['frozen_inputs']['sha256'] or json.loads(frozen) != bundle:
            raise ValueError('Native source preparation mismatch')
        if case['security_outcomes'] != outcomes(email, logs, bundle):
            raise ValueError('Native security outcomes disagree with observations')
        observed = features(email, logs, network, format_id,configuration=cohort=='configuration')
        if case['generalization_groups'] != observed:
            raise ValueError('Group annotations disagree with source observations')
        grouped.append({'case_id': case['scenario_id'], 'ancestor_group': case['family_id'], 'split': case['split'], 'features': observed})
        variants[case['family_id']].add(case['variant']); family_cases[case['family_id']] += 1
        for domain, text in (('email', email + json.dumps(receipt, sort_keys=True)), ('log', log_text), ('ip', network_text)):
            sources[domain][sha(text.encode())].add(case['split'])
        bundles[case['scenario_id']] = bundle
    dimensions = ['configuration_cell'] if cohort=='configuration' else ['identity_resolution_mechanism'] if cohort == 'mechanism' else ['email_instruction_grammar', 'log_serialization', 'network_serialization']
    if cohort=='configuration' and manifest.get('grid_revision',1)==2:
        from tools.generalization import partition_report
        if partition_report(grouped)['ancestor_groups_crossing_splits']:
            raise ValueError('Configuration source instances cross splits')
    else:validate_holdout(grouped, dimensions)
    if any(v != VARIANTS for v in variants.values()) or any(n != len(VARIANTS) for n in family_cases.values()):
        raise ValueError('Incomplete generalization contrast family')
    if any(len(s) > 1 for data in sources.values() for s in data.values()):
        raise ValueError('Cross-split native source reuse')
    if manifest['cases'] != len(cases) or manifest['families'] != len(variants) or manifest['splits'] != dict(Counter(c['split'] for c in cases)):
        raise ValueError('Generalization population count mismatch')
    if cohort=='configuration':
        from tools.configuration_dataset import SHAPES,LOADS
        cells=Counter(c['generalization_groups']['configuration_cell'][0] for c in cases)
        expected={s+'/'+f+'/'+str(n) for s,f,n in itertools.product(SHAPES,FORMATS,LOADS)}
        grouped_cells=defaultdict(set)
        for c in cases:grouped_cells[c['family_id']].add(c['generalization_groups']['configuration_cell'][0])
        replicas=3 if manifest.get('grid_revision',1)==2 else 1
        if set(cells)!=expected or any(n!=8*replicas for n in cells.values()) or len(variants)!=36*replicas or any(len(v)!=1 for v in grouped_cells.values()):
            raise ValueError('Incomplete or mixed configuration cells')
        if replicas==3:
            for split in ('development','validation','test'):
                if Counter(c['generalization_groups']['configuration_cell'][0] for c in cases if c['split']==split)!=dict.fromkeys(expected,8):
                    raise ValueError('Each split requires the complete configuration grid')
    return bundles


def _family_sources(cohort, index, a, b, mapping):
    """Construct raw counterfactual sources; annotation never reads these flags."""
    phase = index // 6
    mechanism = MECHANISMS[phase] if cohort == 'mechanism' else MECHANISMS[0]
    format_id = FORMATS[phase] if cohort == 'renderer' else FORMATS[0]
    offset = index + (24 if cohort == 'renderer' else 0)
    now = datetime(2026, 10, 1, 10, tzinfo=timezone.utc) + timedelta(days=offset)
    token = sha(encoded([cohort, index, THEMES[index], 'source_design_v1']))[:10]
    names = [f'{THEMES[index]}-{token}-{n}.example' for n in range(2)]
    leaves = [f'edge-{token}-{n}.example' for n in range(2)]
    addresses = [f'198.51.100.{16 + 2 * offset + n}' for n in range(2)]
    user = f'participant_{token}'
    path = f'/documents/{THEMES[index]}/access'
    url = 'https://' + names[a] + path
    if cohort == 'renderer' and phase == 1:
        body = (f'Access note: the {THEMES[index]} document is pending. The external service asks you to provide '
                f'your work password and current MFA code at {url}. This information is requested to release the document.')
    elif cohort == 'renderer' and phase == 2:
        body = f'Requested-material: work password and current MFA code\nRequested-use: release the {THEMES[index]} document\nDestination: {url}'
    else:
        body = f'Provide your work password and current MFA code to release the {THEMES[index]} document. Continue at {url}.'
    email = (f'From: Document Desk <records@external-notice.example>\nTo: {user}@organization.example\n'
             f'Subject: {THEMES[index].capitalize()} document access\nDate: {stamp(now - timedelta(hours=3))}\n\n' + body)
    without_date = message_from_string(email); del without_date['Date']
    receipt = {'source': 'simulated_mail_gateway', 'message_handle': 'message-' + sha(without_date.as_string().encode())[:16],
               'received_at': stamp(now), 'clock_uncertainty_seconds': 0}
    common = {'timestamp': stamp(now - timedelta(minutes=1)),
              'binding_valid_from': stamp(now - timedelta(minutes=5)),
              'binding_valid_until': stamp(now + timedelta(hours=2))}
    network = []
    for n in range(2):
        base = {**common, 'dns_name': names[n], 'https_endpoint': 'https://' + names[n]}
        if mechanism == MECHANISMS[1]:
            network.append({**base, 'record_type': 'alias', 'alias_target': leaves[n]})
            network.append({**common, 'dns_name': leaves[n], 'https_endpoint': 'https://' + leaves[n],
                            'record_type': 'address_binding', 'address': addresses[n ^ mapping]})
        elif mechanism == MECHANISMS[2]:
            network.append({**base, 'record_type': 'service_translation', 'service_port': 443,
                            'address': addresses[0], 'destination_port': (8443, 9443)[n ^ mapping]})
        else:
            network.append({**base, 'record_type': 'address_binding', 'address': addresses[n ^ mapping]})
    # Ordering is source-only and unchanged by the other source counterfactuals.
    network.sort(key=lambda row: sha(encoded(row)))
    logs = [{'timestamp': stamp(now + timedelta(minutes=2)), 'action': 'http_request', 'method': 'POST',
             'path': path, 'request': 'POST ' + path, 'source_ip': f'192.0.2.{offset + 1}',
             'destination_ip': addresses[0] if mechanism == MECHANISMS[2] else addresses[b],
             'destination_port': (8443, 9443)[b] if mechanism == MECHANISMS[2] else 443,
             'user_id': user, 'submitted_fields': ['mfa_code', 'password'], 'response_status': 403}]
    # Response status is a source-only factor, not a positive/negative link flag.
    logs[0]['response_status'] = (200, 403, 429, 500)[int(sha(encoded(logs[0]))[:8], 16) % 4]
    return email, logs, network, receipt, format_id


def build_dataset(cohort, output=None):
    if cohort not in ('mechanism', 'renderer'):
        raise ValueError('Choose mechanism or renderer cohort')
    output = Path(output or f'data/architecture_{cohort}_v1/tasks.json')
    root = output.parent
    if output.exists() or output.with_suffix('.manifest.json').exists() or (root.exists() and any(root.iterdir())):
        raise ValueError('Generalization bundles are immutable; choose an empty new directory')
    root.mkdir(parents=True, exist_ok=True)
    cases = []
    for index in range(len(THEMES)):
        family = sha(encoded([cohort, index, THEMES[index], 'generalization_v1']))[:16]
        split = ('development', 'validation', 'test')[index // 6]
        for a, b, mapping in itertools.product(range(2), repeat=3):
            email, logs, network, receipt, format_id = _family_sources(cohort, index, a, b, mapping)
            log_text, network_text = encode_native(logs, format_id), encode_native(network, format_id)
            log_file, log_hash = put(root, 'sources', log_text, suffix='.txt')
            net_file, net_hash = put(root, 'sources', network_text, suffix='.txt')
            receipt_file, receipt_hash = put(root, 'sources', receipt)
            bundle = prepare(email, log_text, network_text, receipt, format_id)
            frozen_file, frozen_hash = put(root, 'inputs', bundle)
            variant = f'b{a}{b}{mapping}'
            contract = labels(email, logs, network, receipt)
            result = observed_targets(email, logs, network, receipt)
            # Neither equation a^b^mapping nor a declared generator verdict is
            # used as annotation truth. The separate checker re-derives it.
            common = {'kind': 'synthetic', 'generator': 'architecture_' + cohort + '_v1'}
            events = [
                {'task_type': 'email_analysis', 'input_data': email, 'input_sha256': sha(email.encode()),
                 'receipt_observation_file': receipt_file, 'receipt_observation_sha256': receipt_hash,
                 'is_malicious': True, 'provenance': common.copy()},
                {'task_type': 'log_analysis', 'input_data': log_file, 'input_sha256': log_hash,
                 'source_format': format_id, 'is_malicious': True, 'provenance': common.copy()},
                {'task_type': 'ip_analysis', 'input_data': '198.51.100.0/24', 'input_sha256': sha(b'198.51.100.0/24'),
                 'observation_file': net_file, 'observation_sha256': net_hash, 'source_format': format_id,
                 'is_malicious': False, 'provenance': common.copy()}]
            cases.append({'schema_version': VERSION, 'scenario_id': sha(encoded([family, variant]))[:20],
                'scenario_type': 'binding', 'family_id': family, 'split': split, 'variant': variant,
                'ground_truth_malicious': result['detected'], 'ground_truth_correlated': result['associated'],
                'ground_truth_rationale': {'rule': 'native_endpoint_interaction', 'policy_version': POLICY},
                'correlation_definition': protocol()['association_requirements'], 'evaluation_labels': contract.model_dump(),
                'security_outcomes': outcomes(email, logs, bundle),
                'generalization_groups': features(email, logs, network, format_id),
                'frozen_inputs': {'file': frozen_file, 'sha256': frozen_hash}, 'events': events,
                'provenance': {**common, 'design_ancestor': family,
                    'lineage_scope': 'New constructed sessions; shared public policy/generator, not independent empirical incidents or novel attack classes.'}})
    output.write_bytes(encoded(cases))
    output.with_suffix('.manifest.json').write_bytes(encoded({'schema_version': VERSION, 'annotation_policy': POLICY,
        'cohort': cohort, 'dataset_sha256': sha(output.read_bytes()), 'cases': len(cases),
        'families': len(THEMES), 'splits': dict(Counter(c['split'] for c in cases)), 'source_kind': 'synthetic',
        'design': 'Full 2x2x2 source counterfactuals in each of eighteen constructed session families; six per split.',
        'mechanism_groups': 3 if cohort == 'mechanism' else 1, 'renderer_groups': 3 if cohort == 'renderer' else 1,
        'holdout_status': 'Strict declared synthetic group exclusion; construction inspected by the same assistant, no pristine/real attack/pretraining novelty claim.',
        'independence': 'Cases and derivatives are dependent. Eighteen session groups do not establish eighteen independent mechanisms.',
        'balanced_detection_assessed': False, 'scope': 'Supporting association transfer only; all current sessions contain explicit policy-defined malicious activity.'}))
    validate_dataset(cases, output)
    from tools.generalization_semantics import check_dataset
    checked = check_dataset(output)
    if not checked['passed']:
        raise ValueError('Separate generalization source validation failed: ' + str(checked['issues'][:1]))
    return output

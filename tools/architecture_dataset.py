"""Synthetic, frozen evidence benchmark for controlled architecture comparisons.

Labels and experiment annotations stay outside the model-visible input bundle.
No network requests, retrieval, model calls or real scan claims are made here.
"""
import hashlib
import itertools
import json
import random
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from email import message_from_string
from email.utils import format_datetime, parseaddr, parsedate_to_datetime
from pathlib import Path
import re
from urllib.parse import urlsplit

from tools.evidence import record, utc_time

DEFAULT_DATASET = 'data/architecture_v1/tasks.json'
VERSION = 6
DOMAINS = ('email', 'log', 'ip')
TASKS = dict(zip(DOMAINS, ('email_analysis', 'log_analysis', 'ip_analysis')))
WINDOW_SECONDS = 3600
PUBLIC_PROTOCOL = {
    'correlation_unit': 'A supported threat link for the same observed victim interaction, not merely the same campaign or infrastructure.',
    'correlation_requirements': 'For credential submissions, match the email link hostname through the captured DNS mapping to the logged destination IP; also match URL path and recipient account. The submission must follow email delivery within one hour. Sharing a port, address, ticket, or campaign theme alone is insufficient.',
    'approval_assumption': 'Messages explicitly delivered through the authenticated internal approval channel are authentic authorization records in this simulated environment. Assess their exact host, account, probe and time scope; unapproved SQL injection probes count as attack attempts. This assumption does not generalize to arbitrary emails.',
    'detection_scope': 'Keep isolated threats detected. Benign authorization evidence can establish that a probe was permitted; it does not make the authorization email itself an attack. Open HTTPS ports and DNS bindings alone are not threats.'}

# Each narrative and all of its counterfactuals belong to one split. Mechanisms
# are deliberately shared across splits; this is not a held-out attack taxonomy.
NARRATIVES = (
    ('payroll', 'Payroll adjustment', 'To release the revised payslip, submit your work password and current MFA code.', 'password,mfa_code'),
    ('roster', 'Shift allocation', 'The roster cannot be confirmed until your corporate password and recovery code are entered.', 'password,recovery_code'),
    ('invoice', 'Supplier document', 'The supplier viewer requires your company password together with the one-time sign-in code.', 'password,otp'),
    ('travel', 'Travel reimbursement', 'Continue the reimbursement check by uploading your active browser session cookie.', 'session_cookie'),
    ('legal', 'Contract review', 'Unlock the countersignature page using the private key from your corporate signing certificate.', 'private_key'),
    ('benefits', 'Benefits enrollment', 'Enrollment must be linked by pasting your work password and authenticator code into this page.', 'password,totp'),
    ('storage', 'Storage reconciliation', 'Paste the access token from your work session into the quota reconciliation form.', 'session_access_token'),
    ('procurement', 'Purchase approval', 'The purchase portal needs your corporate password and MFA backup code to release the order.', 'password,backup_code'),
    ('training', 'Training record', 'To restore completion credit, upload your browser session export including authentication cookies.', 'session_export'),
    ('research', 'Research workspace', 'Register the project by pasting an unrestricted production API token into the external workspace form.', 'api_token'),
    ('insurance', 'Coverage statement', 'Validate the coverage statement with your company password and the current authenticator number.', 'password,authenticator_code'),
    ('shipping', 'Shipment release', 'The release document is available after you submit your work password and MFA recovery code.', 'password,recovery_code'),
    ('conference', 'Conference access', 'Complete registration by providing the private SSH key used for your work account.', 'ssh_private_key'),
    ('equipment', 'Equipment allocation', 'Approve the allocation by copying your signed-in corporate session cookie into the allocation page.', 'session_cookie'),
    ('records', 'Records retention', 'The archive viewer requires a production API secret with unrestricted access to your work tenant.', 'api_secret'),
    ('onboarding', 'Onboarding checklist', 'Finish the checklist by entering your corporate password and a one-time login code on this site.', 'password,otp'),
    ('access', 'Access renewal', 'Renew access by pasting your work password and an unused MFA recovery code into the renewal form.', 'password,recovery_code'),
    ('expenses', 'Expense reconciliation', 'Import your current authenticated browser cookie to complete the expense reconciliation.', 'session_cookie'),
)


def encoded(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2).encode('utf-8')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def stamp(value):
    return value.isoformat().replace('+00:00', 'Z')


def put(root, kind, value, suffix='.json'):
    raw = encoded(value) if suffix == '.json' else value.encode('utf-8')
    path = root / kind / (sha(raw) + suffix)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_bytes() != raw:
        raise ValueError('Artifact digest collision')
    if not path.exists():
        path.write_bytes(raw)
    return path.relative_to(root).as_posix(), sha(raw)


def artifact(root, filename):
    """Bundle paths are portable and cannot escape their dataset directory."""
    root = Path(root).resolve()
    path = (root / filename).resolve()
    if not path.is_relative_to(root):
        raise ValueError('Artifact path escapes dataset directory')
    return path


def frozen_inputs(email, rows, network):
    """Canonical source-only preparation, independent of labels and case IDs."""
    msg = message_from_string(email)
    email_time = stamp(parsedate_to_datetime(msg['Date']))
    evidence = [record('email', 'email:' + sha(email.encode())[:16], line, email_time,
                       role='email_artifact') for line in email.splitlines() if line.strip()]
    result = {'email': {'structured_data': {'status': 'complete', 'historical_context': [],
                                           'assessment_context': PUBLIC_PROTOCOL,
                                           'observation_origin': 'synthetic'}, 'evidence': evidence}}
    for domain, raw in (('log', rows), ('ip', network)):
        source = domain + ':' + sha(encoded(raw))[:16]
        records = [record(domain, source, json.dumps(row, sort_keys=True), row['timestamp'],
                          role='event' if domain == 'log' else 'service_observation') for row in raw]
        result[domain] = {'structured_data': {'status': 'complete', 'observation_origin': 'synthetic',
                                             'assessment_context': PUBLIC_PROTOCOL},
                          'evidence': records}
    return result


def observed_truth(email, logs, network, rule):
    """Executable annotation policy over observed facts, not filenames or verdicts.

    Authorization messages are trusted fixture facts in this simulated world.
    A network observation maps hostnames to addresses during the given session.
    """
    msg = message_from_string(email)
    bindings = {row['dns_name']: row['address'] for row in network}
    if rule == 'authorization_scope':
        expected_ip = bindings[msg['X-Authorized-Host']]
        authorized = all(row['destination_ip'] == expected_ip and
                         row['user_id'] == msg['X-Authorized-User'] and
                         row['authorization_id'] == msg['X-Authorization-ID'] and
                         utc_time(msg['X-Valid-From']) <= utc_time(row['timestamp']) <= utc_time(msg['X-Valid-Until'])
                         for row in logs)
        return not authorized, False
    if rule == 'credential_interaction':
        url = urlsplit(re.search(r'https://[^\s]+', msg.get_payload()).group().rstrip('.'))
        host = url.hostname
        recipient = parseaddr(msg['To'])[1].split('@')[0]
        linked = any(row['action'] == 'blocked_secret_submission' and
                     row['destination_ip'] == bindings[host] and
                     row['user_id'] == recipient and row['path'] == url.path and
                     0 <= (utc_time(row['timestamp']) - parsedate_to_datetime(msg['Date'])).total_seconds() <= WINDOW_SECONDS
                     for row in logs)
        return True, linked
    if rule == 'isolated_log':
        return True, False
    if rule == 'benign_activity':
        return False, False
    raise ValueError('Unknown annotation rule')


def family_cases(index, narrative):
    theme, subject, lure, fields = narrative
    now = datetime(2026, 9, 1, 9, tzinfo=timezone.utc) + timedelta(days=index)
    names = [f'{theme}-{word}.example' for word in ('documents', 'services')]
    addresses = [f'198.51.100.{4 * index + n}' for n in (1, 2)]
    target = f'198.51.100.{4 * index}/30'
    recipient = f'employee{index + 31}'
    path = f'/workspace/{theme}/review'
    auth_id = f'CHG-{4100 + index}'

    def network(mapping):
        return [{'timestamp': stamp(now), 'dns_name': name, 'https_endpoint': f'https://{name}', 'address': addresses[n ^ mapping],
                 'dns_observation': 'authoritative answer captured for this session',
                 'service': {'port': 443, 'transport': 'tcp', 'state': 'open',
                             'protocol': 'https', 'certificate_dns_names': [name]},
                 'vulnerability_assessment': 'not performed'} for n, name in enumerate(names)]

    def mail(host, kind='lure'):
        headers = [f'From: {"IT Change Control <changes@organization.example>" if kind == "approval" else "Document Service <updates@notification.example>"}',
                   f'To: {recipient}@organization.example', f'Subject: {subject}',
                   f'Date: {format_datetime(now)}']
        if kind == 'approval':
            headers += [f'X-Authorization-ID: {auth_id}', f'X-Authorized-Host: {names[host]}',
                        f'X-Authorized-User: assessment{index}', f'X-Valid-From: {stamp(now)}',
                        f'X-Valid-Until: {stamp(now + timedelta(minutes=30))}']
            body = (f'Change record {auth_id}, delivered through the authenticated internal approval channel. '
                    f'The security assessment account assessment{index} may run the SQL injection probe '
                    f'UNION SELECT on https://{names[host]}{path} for the next 30 minutes. '
                    'The approval covers only this hostname, account, probe and time window. '
                    'The same probe against any other host has no authorization. The assessment operator '
                    'has no standing approval outside this record.')
        elif kind == 'routine':
            body = (f'The {subject.lower()} is ready at https://{names[host]}{path}. '
                    'The published schedule and document revision history are attached to the change record. '
                    'Please send corrections to the team mailbox before the next planning meeting.')
        else:
            body = f'{lure} Continue at https://{names[host]}{path}. Reply with the confirmation reference when finished.'
        return '\n'.join(headers) + '\n\n' + body

    def log(host, kind='secret', when=None, user=None):
        row = {'timestamp': stamp(when or now + timedelta(minutes=2)), 'destination_ip': addresses[host],
               'source_ip': f'192.0.2.{index + 10}', 'user_id': user or recipient, 'path': path}
        if kind == 'probe':
            row.update(action='sql_injection_probe', outcome='blocked', user_id=f'assessment{index}',
                       authorization_id=auth_id, request='GET ' + path + '?id=1 UNION SELECT username,password FROM accounts',
                       operator_context='Assessment account; authorization scope must be checked against the approval record.')
        elif kind == 'routine':
            row.update(action='document_fetch', outcome='success', request='GET ' + path, status_code=200)
        else:
            row.update(action='blocked_secret_submission', outcome='blocked', method='POST',
                       submitted_fields=fields, sensor_observation='Submission of work authentication secrets to an external receiver outside the corporate credential-receiver allowlist was blocked.')
        return [row]

    # Full 2 x 2 x 2 crossing: every proper subset of source domains has
    # identical observations with opposite correlation labels.
    for e, l, mapping in itertools.product(range(2), repeat=3):
        yield 'binding', f'b{e}{l}{mapping}', mail(e), log(l), network(mapping), target, 'credential_interaction', True, True
    # Detection depends on authorization in email + observed execution in logs;
    # IP observations establish how hostname scope maps to actual destinations.
    for e, l in itertools.product(range(2), repeat=2):
        yield 'authorization', f'a{e}{l}', mail(e, 'approval'), log(l, 'probe'), network(0), target, 'authorization_scope', False, None
    controls = (
        ('email_only', mail(0), log(0, 'routine'), 'credential_interaction', True, False),
        ('log_only', mail(0, 'routine'), log(1), 'isolated_log', False, True),
        ('benign_shared', mail(0, 'routine'), log(0, 'routine'), 'benign_activity', False, False),
        ('benign_disjoint', mail(0, 'routine'), log(1, 'routine'), 'benign_activity', False, False),
        ('stale_attack', mail(0), log(0, when=now - timedelta(days=2)), 'credential_interaction', True, True),
        ('different_user', mail(0), log(0, user=f'other{index}'), 'credential_interaction', True, True),
        ('routine_earlier', mail(1, 'routine'), log(1, 'routine', when=now - timedelta(days=2)), 'benign_activity', False, False),
        ('routine_other_user', mail(1, 'routine'), log(1, 'routine', user=f'other{index}'), 'benign_activity', False, False),
    )
    for kind, email, rows, rule, em, lm in controls:
        yield 'controls', kind, email, rows, network(0), target, rule, em, lm


def build_dataset(output=DEFAULT_DATASET, seed=1931):
    output = Path(output)
    root = output.parent
    if output.exists() or output.with_suffix('.manifest.json').exists() or (root / 'inputs').exists():
        raise ValueError('Choose a new dataset directory; existing datasets are never overwritten')
    rng = random.Random(seed)
    ordering = list(range(len(NARRATIVES)))
    rng.shuffle(ordering)
    split_by_family = {n: 'development' if i < 3 else 'validation' if i < 6 else 'test'
                       for i, n in enumerate(ordering)}
    cases = []
    for index, narrative in enumerate(NARRATIVES):
        group = sha(encoded([seed, narrative[0]]))[:16]
        for stratum, variant, email, logs, network, target, rule, em, lm in family_cases(index, narrative):
            identifier = sha(encoded([group, variant]))[:20]
            log_file, log_sha = put(root, 'sources', logs)
            ip_file, ip_sha = put(root, 'sources', network)
            prepared = frozen_inputs(email, logs, network)
            frozen_file, frozen_sha = put(root, 'inputs', prepared)
            malicious, correlated = observed_truth(email, logs, network, rule)
            events = []
            for domain, value, input_hash, label in (
                ('email', email, sha(email.encode()), em), ('log', log_file, log_sha, lm),
                ('ip', target, sha(target.encode()), None)):
                event = {'task_type': TASKS[domain], 'input_data': value, 'input_sha256': input_hash,
                         'provenance': {'kind': 'synthetic', 'generator': 'architecture_v1'}}
                if label is not None:
                    event['is_malicious'] = label
                if domain == 'ip':
                    event.update(observation_file=ip_file, observation_sha256=ip_sha)
                events.append(event)
            cases.append({'schema_version': VERSION, 'scenario_id': identifier, 'scenario_type': stratum,
                          'split': split_by_family[index], 'family_id': group, 'variant': variant,
                          'ground_truth_malicious': malicious, 'ground_truth_correlated': correlated,
                          'ground_truth_rationale': {'rule': rule, 'policy_version': 'interaction_and_authorization_v1'},
                          'correlation_definition': 'supported_cross_domain_threat_association',
                          'events': events, 'frozen_inputs': {'file': frozen_file, 'sha256': frozen_sha},
                          'provenance': {'generator': 'architecture_v1', 'seed': seed, 'narrative': narrative[0]}})
    rng.shuffle(cases)
    root.mkdir(parents=True, exist_ok=True)
    output.write_bytes(encoded(cases))
    manifest = {'schema_version': VERSION, 'generator': 'architecture_v1', 'seed': seed,
                'dataset_sha256': sha(output.read_bytes()), 'families': len(NARRATIVES),
                'splits': dict(Counter(s['split'] for s in cases)), 'cases_per_family': 20,
                'primary_endpoint': 'correlation balanced accuracy on binding stratum; cyclic minus baseline',
                'independent_unit': 'family_id; counterfactual variants are dependent',
                'review_status': 'programmatically validated; independent human review pending',
                'source_kind': 'fully synthetic, including network observations; no live capture claims',
                'limitations': ['Shared generation mechanisms across splits; not unseen attack classes.',
                                'Synthetic policy-defined truth does not estimate production threat prevalence.',
                                'Dataset alone does not separate communication from extra inference compute.',
                                'Authorization messages are stipulated authentic fixture facts.',
                                'Negative correlation means no supported same-victim interaction within one hour, not proof of unrelated campaigns.']}
    output.with_suffix('.manifest.json').write_bytes(encoded(manifest))
    bundles = validate_dataset(cases, output)
    (root / 'audit.json').write_bytes(encoded(audit_dataset(cases, bundles)))
    return output


def validate_dataset(cases, dataset_path):
    """Validate all source hashes, public preparation, policies and family splits."""
    if not dataset_path:
        raise ValueError('Version 6 validation requires the dataset path')
    path = Path(dataset_path)
    root = path.parent
    manifest = json.loads(path.with_suffix('.manifest.json').read_text(encoding='utf-8'))
    if manifest.get('schema_version') != VERSION or manifest.get('dataset_sha256') != sha(path.read_bytes()):
        raise ValueError('Architecture dataset manifest hash mismatch')
    if json.loads(path.read_text(encoding='utf-8')) != cases:
        raise ValueError('Scenarios differ from hashed dataset')
    ids, groups, emails, bundles = set(), defaultdict(set), defaultdict(set), {}
    for case in cases:
        identifier = case.get('scenario_id')
        if case.get('schema_version') != VERSION or not identifier or identifier in ids:
            raise ValueError('Version 6 requires unique case identifiers')
        ids.add(identifier)
        if case.get('split') not in ('development', 'validation', 'test') or not case.get('family_id'):
            raise ValueError('Invalid split or missing family')
        groups[case['family_id']].add(case['split'])
        events = {e['task_type']: e for e in case['events']}
        if len(case['events']) != 3 or set(events) != set(TASKS.values()):
            raise ValueError('Exactly three source domains are required')
        email = events['email_analysis']['input_data']
        log_event, ip_event = events['log_analysis'], events['ip_analysis']
        log_raw = artifact(root, log_event['input_data']).read_bytes()
        ip_raw = artifact(root, ip_event['observation_file']).read_bytes()
        if sha(email.encode()) != events['email_analysis']['input_sha256'] or sha(log_raw) != log_event['input_sha256']:
            raise ValueError('Changed source email/log')
        if sha(ip_raw) != ip_event['observation_sha256'] or sha(ip_event['input_data'].encode()) != ip_event['input_sha256']:
            raise ValueError('Changed network source')
        emails[sha(email.encode())].add(case['split'])
        logs, network = json.loads(log_raw), json.loads(ip_raw)
        import ipaddress
        scope = ipaddress.ip_network(ip_event['input_data'])
        if any(ipaddress.ip_address(row['address']) not in scope for row in network):
            raise ValueError('Network observation outside target scope')
        binding = case['frozen_inputs']
        raw = artifact(root, binding['file']).read_bytes()
        bundle = json.loads(raw)
        if sha(raw) != binding['sha256'] or bundle != frozen_inputs(email, logs, network):
            raise ValueError('Frozen model input differs from source artifacts')
        rule = case['ground_truth_rationale']['rule']
        truth = observed_truth(email, logs, network, rule)
        if any(not isinstance(case.get(k), bool) for k in ('ground_truth_malicious', 'ground_truth_correlated')) or truth != (case['ground_truth_malicious'], case['ground_truth_correlated']):
            raise ValueError('Ground truth disagrees with observed facts and policy')
        if case.get('correlation_definition') != 'supported_cross_domain_threat_association':
            raise ValueError('Invalid correlation definition')
        bundles[identifier] = bundle
    if any(len(splits) != 1 for splits in groups.values()) or any(len(splits) != 1 for splits in emails.values()):
        raise ValueError('Family or email leaks across splits')
    # Reject incomplete or changed contrast groups before API spending.
    by_family = defaultdict(list)
    for case in cases:
        by_family[case['family_id']].append(case)
    for family in by_family.values():
        if Counter(s['scenario_type'] for s in family) != {'binding': 8, 'authorization': 4, 'controls': 8} or len({s['variant'] for s in family}) != 20:
            raise ValueError('Incomplete counterfactual family')
    if manifest.get('families') != len(by_family) or manifest.get('splits') != dict(Counter(s['split'] for s in cases)):
        raise ValueError('Manifest family/split counts differ from dataset')
    for split in {s['split'] for s in cases}:
        binding = [s for s in cases if s['split'] == split and s['scenario_type'] == 'binding']
        for n in (1, 2):
            for domains in itertools.combinations(DOMAINS, n):
                if projection_ceiling(binding, bundles, domains, 'ground_truth_correlated') != 50:
                    raise ValueError('Binding contrasts expose a source-subset shortcut')
    return bundles


def projection_ceiling(cases, bundles, domains, truth):
    """Label agreement ceiling for any deterministic rule on these exact inputs.

    This is an in-sample collision audit, not a trained classifier or accuracy
    estimate. Opposite labels with identical source inputs force uncertainty.
    """
    buckets = defaultdict(Counter)
    for case in cases:
        public = {d: bundles[case['scenario_id']][d] for d in domains}
        buckets[sha(encoded(public))][case[truth]] += 1
    return 100 * sum(max(counts.values()) for counts in buckets.values()) / len(cases)


def audit_dataset(cases, bundles):
    result = {'cases': len(cases), 'families': len({s['family_id'] for s in cases}),
              'review_status': 'independent human review pending', 'by_split': {}}
    for split in ('development', 'validation', 'test'):
        subset = [s for s in cases if s['split'] == split]
        binding = [s for s in subset if s['scenario_type'] == 'binding']
        scope = [s for s in subset if s['scenario_type'] == 'authorization']
        result['by_split'][split] = {
            'cases': len(subset), 'families': len({s['family_id'] for s in subset}),
            'detection_labels': dict(Counter(str(s['ground_truth_malicious']) for s in subset)),
            'correlation_labels': dict(Counter(str(s['ground_truth_correlated']) for s in subset)),
            'strata': dict(Counter(s['scenario_type'] for s in subset)),
            'binding_correlation_projection_ceiling_percent': {
                '+'.join(ds): projection_ceiling(binding, bundles, ds, 'ground_truth_correlated')
                for n in (1, 2, 3) for ds in itertools.combinations(DOMAINS, n)},
            'authorization_detection_single_source_ceiling_percent': {
                d: projection_ceiling(scope, bundles, [d], 'ground_truth_malicious') for d in DOMAINS},
        }
    return result

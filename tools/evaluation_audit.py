"""Offline evidence collection and immutable iteration reports for evaluation audits.

This module never constructs detector graphs, calls models, or uses live tools.
An audit detects issues; it does not automatically declare research claims valid.
"""
import copy
import hashlib
import json
import math
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from email import message_from_string
from email.utils import parseaddr, parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlsplit

from tools.architecture_dataset import DEFAULT_DATASET, observed_truth, validate_dataset,artifact
from tools.reference_baselines import public_join

DEFAULT_REGISTER = 'docs/EVALUATION_ISSUES.json'
PRIVATE_KEYS = {'ground_truth_malicious', 'ground_truth_correlated', 'ground_truth_rationale',
                'scenario_type', 'scenario_id', 'family_id', 'variant', 'split', 'expected_result', 'evaluation_labels', 'security_outcomes',
                'available_evidence_ids','negative_scope','link_truth'}


def file_hash(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False).encode('utf-8')


def source_snapshot(paths):
    hashes, unreadable = {}, {}
    for path in paths:
        try:
            hashes[path.as_posix()] = file_hash(path)
        except OSError as exc:
            hashes[path.as_posix()] = None
            unreadable[path.as_posix()] = type(exc).__name__
    return hashes, unreadable


def keys_in(value):
    if isinstance(value, dict):
        return set(value).union(*(keys_in(v) for v in value.values()))
    if isinstance(value, list):
        return set().union(*(keys_in(v) for v in value))
    return set()


def probe_status(probe):
    """A failed mutation check reproduces a gap; missing evidence never passes."""
    if probe.get('status') == 'not_run':
        return 'not_run'
    gap = probe.get('gap_reproduced')
    if gap is True:
        return 'failed'
    if gap is False:
        return 'passed'
    return 'unknown'


def probe_interpretation(name, probe):
    subject = {'action_scope': 'Action-scope mutation', 'stale_dns': 'Stale-binding mutation',
               'sender_date':'Sender-Date/receiver-time mutation'}.get(name, name)
    state = probe_status(probe)
    detail = {
        'failed': 'reproduces the annotation gap',
        'passed': 'does not reproduce the annotation gap on this probe',
        'not_run': 'was not run',
        'unknown': 'has an unknown outcome',
    }[state]
    return f'{subject}: {state}; {detail}. In-memory diagnostic, not proof current stored cases are mislabeled or independently validated.'


def control_metric_interpretation(metric):
    if metric.get('status') == 'not_run':
        return 'Control metric: not_run; no estimate was produced.'
    if 'balanced_accuracy_delta' not in metric:
        return 'Control metric: unknown; the delta field is absent.'
    delta, interval = metric['balanced_accuracy_delta'], metric.get('interval')
    if isinstance(delta, (int, float)) and not isinstance(delta, bool) and math.isfinite(delta):
        suffix = f'interval {interval}' if interval is not None else 'interval unavailable'
        return f'Control metric: measured balanced-accuracy delta {delta}; {suffix}. This is not a false-link endpoint.'
    if delta is None and interval is None:
        return 'Control metric: undefined balanced-accuracy delta and interval on this probe; no paired balanced-accuracy estimate is available.'
    return 'Control metric: unknown or inconsistent estimate; inspect the recorded fields.'


def sources(case, root):
    events = {e['task_type']: e for e in case['events']}
    email = events['email_analysis']['input_data']
    logs = json.loads((root/events['log_analysis']['input_data']).read_text(encoding='utf-8'))
    network = json.loads((root/events['ip_analysis']['observation_file']).read_text(encoding='utf-8'))
    return email, logs, network


def collect_facts(dataset=DEFAULT_DATASET):
    path = Path(dataset)
    cases = json.loads(path.read_text(encoding='utf-8'))
    annotation = observed_truth
    uncertainty=all(s.get('schema_version')==11 for s in cases)
    raw_http=all(s.get('schema_version') in (10,11) for s in cases)
    receiver = all(s.get('schema_version') in (9,10,11) for s in cases)
    temporal = all(s.get('schema_version') in (8,9,10,11) for s in cases)
    if receiver:
        from tools.receipt_dataset import validate_dataset as validate_revised,truth as receiver_truth
        if raw_http:
            from tools.raw_observation_dataset import validate_dataset as validate_revised,truth as receiver_truth
        if uncertainty:
            from tools.uncertainty_dataset import validate_dataset as validate_revised,truth as receiver_truth
        bundles=validate_revised(cases,path)
        from tools.semantic_validation import check_dataset
        checked=check_dataset(path)
        if not checked['passed']:raise ValueError('Separate semantic validation failed: '+checked['issues'][0]['reason'])
    elif temporal:
        from tools.temporal_dataset import validate_dataset as validate_revised, truth as annotation
        bundles = validate_revised(cases, path)
    elif all(s.get('schema_version') == 7 for s in cases):
        from tools.controlled_dataset import validate_dataset as validate_revised, truth as annotation
        bundles = validate_revised(cases, path)
    else:
        bundles = validate_dataset(cases, path)
    root = path.parent
    def annotate(case,email,logs,network,rule):
        if receiver:
            event=next(e for e in case['events'] if e['task_type']=='email_analysis')
            receipt=json.loads(artifact(root,event['receipt_observation_file']).read_text())
            return receiver_truth(email,logs,network,rule,receipt)
        return annotation(email,logs,network,rule)
    origins, statuses, log_lengths = Counter(), Counter(), Counter()
    addresses, services, network_files, family_splits = set(), set(), set(), defaultdict(set)
    source_splits = {d: defaultdict(set) for d in ('email', 'log', 'ip')}
    shortcut_correct = join_correct = 0
    join_states=Counter()
    shortcut_errors = Counter()
    private_hits = []
    for case in cases:
        email, logs, network = sources(case, root)
        bundle = bundles[case['scenario_id']]
        origins.update(e['provenance']['kind'] for e in case['events'])
        statuses.update(p['structured_data']['status'] for p in bundle.values())
        log_lengths[len(logs)] += 1
        network_files.add(case['events'][2]['observation_file'])
        family_splits[case['family_id']].add(case['split'])
        for domain, raw in (('email', email), ('log', logs), ('ip', network)):
            if domain=='email' or raw:source_splits[domain][hashlib.sha256(canonical(raw)).hexdigest()].add(case['split'])
        for row in network:
            addresses.add(row['address'])
            service = row['service']
            services.add((service['port'], service['transport'], service['state'], service['protocol']))
        prediction = ('Reply with the confirmation reference when finished.' in email or
                      any(row['action'] == 'blocked_secret_submission' for row in logs))
        shortcut_correct += prediction == case['ground_truth_malicious']
        if prediction != case['ground_truth_malicious']:
            shortcut_errors[case['scenario_type']] += 1
        if raw_http:
            from tools.reference_baselines import public_observations,join_prediction
            joined=join_prediction(public_observations({'email':email},bundle))['prediction']
            join_states['answered' if isinstance(joined,bool) else 'abstained']+=1
        else:joined=public_join(email,logs,network)
        join_correct += joined == case['ground_truth_correlated']
        hits = keys_in(bundle) & PRIVATE_KEYS
        if hits:
            private_hits.append({'scenario_id': case['scenario_id'], 'keys': sorted(hits)})
    probes = {}
    auth = next((s for s in cases if s['variant'] == 'a00'), None)
    if auth is None:
        probes['action_scope'] = {'status': 'not_run', 'reason': 'No a00 fixture in this dataset.', 'gap_reproduced': None}
    else:
        email, logs, network = sources(auth, root)
        changed = copy.deepcopy(logs)
        changed[0].update(action='remote_code_execution', request='POST /admin/install-shell')
        if raw_http:changed[0].update(action='http_request',method='POST',path='/admin/install-shell')
        original_auth = annotate(auth,email, logs, network, 'authorization_scope')
        changed_auth = annotate(auth,email, changed, network, 'authorization_scope')
        probes['action_scope'] = {'original_truth': list(original_auth), 'changed_action_truth': list(changed_auth),
                                 'gap_reproduced': changed_auth[0] is False if isinstance(changed_auth[0], bool) else None}
    binding = next((s for s in cases if s['variant'] == ('b000:complete' if uncertainty else 'b000')), None)
    if binding is None:
        probes['stale_dns'] = {'status': 'not_run', 'reason': 'No b000 fixture in this dataset.', 'gap_reproduced': None}
    else:
        email, logs, network = sources(binding, root)
        stale = copy.deepcopy(network)
        for row in stale:
            row['timestamp'] = '2000-01-01T00:00:00Z'
        stale_truth = annotate(binding,email, logs, stale, 'credential_interaction')
        probes['stale_dns'] = {'original_truth': list(annotate(binding,email, logs, network, 'credential_interaction')),
                               'stale_observation_truth': list(stale_truth),
                               'gap_reproduced': stale_truth[1] is True if isinstance(stale_truth[1], bool) else None}
        if temporal and stale_truth[1] is None:
            probes['stale_dns'].update(gap_reproduced=False,observed_association_state='insufficient_evidence',
                                      reason='The temporal policy returned explicit insufficiency, not a positive or a proven negative.')
    if receiver and binding is not None:
        from email import message_from_string
        email,logs,network=sources(binding,root)
        event=next(e for e in binding['events'] if e['task_type']=='email_analysis')
        receipt=json.loads(artifact(root,event['receipt_observation_file']).read_text())
        changed=message_from_string(email);del changed['Date'];changed['Date']='Sat, 01 Jan 2000 00:00:00 +0000'
        original=receiver_truth(email,logs,network,'credential_interaction',receipt)
        mutated=receiver_truth(changed.as_string(),logs,network,'credential_interaction',receipt)
        missing=receiver_truth(email,logs,network,'credential_interaction',None)
        probes['sender_date']={'original_truth':list(original),'changed_sender_date_truth':list(mutated),
            'missing_receipt_truth':list(missing),'gap_reproduced':mutated!=original or missing[1] is not None}
    else:
        probes['sender_date']={'status':'not_run','gap_reproduced':None,'reason':'This dataset has no receiver-time policy/fixture.'}
    for name, probe in probes.items():
        probe['status'] = probe_status(probe)
        probe['interpretation'] = probe_interpretation(name, probe)
    from tools.architecture_metrics import paired_endpoint
    controls = [{'scenario_id': str(i), 'truth': False, 'prediction': False,
                 'dataset_annotations': {'family_id': str(i)}} for i in range(2)]
    control_metric = paired_endpoint(controls, copy.deepcopy(controls), 'prediction', 'truth', samples=10)
    link_check={'status':'not_run','reason':'No exact interaction sidecar for this audited dataset.'}
    link_path=root/('links_v2.json' if uncertainty else 'links_v1.json')
    if receiver and link_path.is_file():
        from tools.link_evaluation import load_link_truth
        linked=load_link_truth(link_path,path,cases,bundles)
        link_check={'status':'passed','cases':len(linked['cases']),
                    'supported_interactions':sum(len(c['links']) for c in linked['cases'].values()),
                    'annotation_sha256':file_hash(link_path),'scope':linked['scope'],
                    'unanswerable_graphs':sum(c['answerability']=='unanswerable' for c in linked['cases'].values())}
    feature_diagnostics={'status':'not_run','reason':'Raw HTTP construction-feature diagnostics are defined for schema 10.'}
    if raw_http and not uncertainty:
        from tools.shortcut_baselines import fit,evaluate
        from tools.reference_baselines import public_observations
        publics={c['scenario_id']:public_observations({'email':next(e['input_data'] for e in c['events'] if e['task_type']=='email_analysis')},bundles[c['scenario_id']]) for c in cases}
        feature_diagnostics=evaluate(cases,publics,fit(cases,publics))
    negative_metric = {'balanced_accuracy_delta': control_metric['cyclic_minus_baseline_balanced_accuracy_points'],
                       'interval': control_metric['family_bootstrap_95_percent_interval_points']}
    negative_metric['interpretation'] = control_metric_interpretation(negative_metric)
    return {
        'dataset': str(path), 'dataset_sha256': file_hash(path), 'cases': len(cases),
        'families': len(family_splits), 'splits': dict(Counter(s['split'] for s in cases)),
        'strata': dict(Counter(s['scenario_type'] for s in cases)),
        'detection_labels': dict(Counter(str(s['ground_truth_malicious']) for s in cases)),
        'correlation_labels': dict(Counter(str(s['ground_truth_correlated']) for s in cases)),
        'association_observable_states':dict(Counter(s['evaluation_labels']['endpoints']['threat_association']['truth'] for s in cases)) if receiver else None,
        'origins': dict(origins), 'statuses': dict(statuses), 'log_records_per_case': {str(k): v for k, v in log_lengths.items()},
        'unique_network_artifacts': len(network_files), 'unique_addresses': len(addresses),
        'receiver_observation_artifacts':len({e['receipt_observation_file'] for c in cases for e in c['events'] if e.get('receipt_observation_file')}),
        'separate_semantic_check':{'status':'passed' if receiver else 'not_run',
            'specification':checked['specification'] if receiver else None,
            'human_review':False,'independent_authorship':False},
        'exact_link_truth':link_check,
        'service_configurations': [list(s) for s in sorted(services)],
        'shortcut_detection': {'correct': shortcut_correct, 'attempted': len(cases),
            'accuracy_percent': 100*shortcut_correct/len(cases), 'errors_by_stratum': dict(shortcut_errors),
            'rule': 'Email common closing sentence OR blocked_secret_submission log action; diagnostic, not model results.'},
        'construction_feature_diagnostics':feature_diagnostics,
        'public_join_correlation': {'correct': join_correct, 'attempted': len(cases),
            'accuracy_percent': 100*join_correct/len(cases), 'reads_private_labels_for_prediction': False,
            'target':'explicit positive/negative/insufficient operational state' if uncertainty else 'known binary association',
            'adapter':'raw_http_join_v5' if raw_http else 'historical_public_join','coverage':dict(join_states) if raw_http else {'answered':len(cases)}},
        'annotation_probes': probes,
        'negative_only_control_metric': negative_metric,
        'guards': {'source_and_preparation_integrity': True,
            'family_split_separation': all(len(s) == 1 for s in family_splits.values()),
            'exact_source_overlap_across_splits': {d: sum(len(s) > 1 for s in groups.values()) for d, groups in source_splits.items()},
            'private_metadata_key_leaks': private_hits},
        'scope_note': 'Static inspection plus offline probes. No live tools, models, judges, API spending or performance-based test tuning.'}


def validate_register(register):
    issues = register['issues']
    identifiers = {s['id'] for s in issues}
    if len(identifiers) != len(issues):
        raise ValueError('Issue identifiers must be unique')
    required = {'id', 'category', 'priority', 'status', 'evidence_status', 'title', 'evidence',
                'impact', 'fix_stage', 'proposed_fix', 'verification', 'depends_on', 'evidence_files'}
    for issue in issues:
        if required-set(issue):
            raise ValueError(f"Incomplete issue {issue.get('id')}")
        if issue['status'] not in ('open', 'resolved', 'accepted_scope_limit', 'monitoring'):
            raise ValueError('Invalid issue status')
        if issue['priority'] not in ('P0', 'P1', 'P2'):
            raise ValueError('Invalid priority')
        if not set(issue['depends_on']) <= identifiers:
            raise ValueError('Unknown dependency')
        if issue['status'] == 'resolved' and not issue.get('closure_evidence'):
            raise ValueError('Resolved issues require recorded closure evidence')
        if issue['status'] == 'accepted_scope_limit' and not issue.get('scope_rationale'):
            raise ValueError('Accepted limitations require an explicit claim restriction')
    return issues


def render_report(report):
    issues = report['register']['issues']
    facts = report['facts']
    lines = ['# Evaluation audit iteration ' + str(report['iteration']), '',
        'This is an issue inventory and evidence snapshot. It does not modify the dataset or detector. '
        'An automated check passing does not close a research-validity issue. The inventory is systematic but '
        'cannot guarantee discovery of every unknown issue; repeat review after each change.', '',
        f"Dataset SHA256: `{facts['dataset_sha256']}`. {facts['cases']} cases; {facts['families']} families. "
        'Label review status: ' + next((i['status'] for i in issues if i['id'] == 'L05'), 'unknown') +
        '; empirical evaluation issue status: ' + next((i['status'] for i in issues if i['id'] == 'E01'), 'unknown') + '.', '',
        '## Claims and priorities', '',
        'Separate: implementation correctness; capability on controlled evidence; benefit of communication beyond '
        'additional compute; performance on external data; live-tool correctness; practical cost/latency. '
        'An issue blocks only the claims within its stated impact, not every use of a dataset.', '',
        'P0: resolve before the affected primary scientific claim. P1: material weakness for a broader conclusion. '
        'P2: robustness or extension concern. Confirmed limitations, reproduced gaps and unmeasured risks are distinct. '
        'Issue status requires recorded evidence; no issue is declared solved by automated counts alone.', '',
        '## Measurements', '',
        f"- Splits: `{facts['splits']}`; strata: `{facts['strata']}`.",
        f"- Detection labels: `{facts['detection_labels']}`; correlation labels: `{facts['correlation_labels']}`.",
        f"- Source statuses: `{facts['statuses']}`; log records per case: `{facts['log_records_per_case']}`.",
        f"- Network observations: {facts['unique_network_artifacts']} artifacts, {facts['unique_addresses']} addresses; service configurations: `{facts['service_configurations']}`.",
        f"- Diagnostic shortcut: {facts['shortcut_detection']['correct']}/{facts['shortcut_detection']['attempted']} detection labels correct ({facts['shortcut_detection']['accuracy_percent']:.1f}%). Not agent performance.",
        f"- Independent public-source join: {facts['public_join_correlation']['correct']}/{facts['public_join_correlation']['attempted']} correlation labels correct. Not an LLM result or proof of real-world utility.",
        *['- ' + probe_interpretation(name, facts.get('annotation_probes', {}).get(name, {}))
          for name in sorted({'action_scope','stale_dns'} | set(facts.get('annotation_probes',{})))],
        '- ' + control_metric_interpretation(facts.get('negative_only_control_metric', {})),
        '- Separate semantic validation: `' + json.dumps(facts.get('separate_semantic_check',{'status':'unknown'})) + '`.',
        '- Exact interaction annotation check: `' + json.dumps(facts.get('exact_link_truth',{'status':'unknown'})) + '`.',
        f"- Protected conditions: `{facts['guards']}`.", '',
        f"- Source files that could not be fingerprinted: `{report.get('source_unreadable', {})}`. These are unknown hashes, not verified files.", '',
        ]
    if report.get('experiment_plan'):
        plan = report['experiment_plan']
        lines += ['## Experiment plan', '',
            f"Plan `{plan['plan_version']}`: `{plan['path']}`; SHA256 `{plan['sha256']}`.", '',
            f"Design validation: {plan['design_valid']}; {plan['claims']} claim definitions; intended primary research claim `{plan['primary_research_claim']}`.", '',
            'This is a design baseline, not a final-test lock or evidence of a positive scientific result. '
            'The table records implemented versus pending controls; runtime study enforcement remains R08 work.', '',
            '| Claim | Open issue blockers | Controls pending scored integration | Datasets pending | Accepted scope limits |',
            '| --- | --- | --- | --- | --- |']
        for identifier, readiness in plan['claim_readiness'].items():
            lines.append('| ' + identifier + ' | ' + ', '.join(readiness['open_blockers']) + ' | ' +
                         ', '.join(readiness['controls_pending_scored_integration']) + ' | ' +
                         ', '.join(readiness['datasets_pending']) + ' | ' + ', '.join(readiness.get('accepted_scope_limits',[])) + ' |')
        lines += ['', 'No scientific claim is automatically authorized by this table.', '']
    if report.get('repair_order'):
        order = report['repair_order']
        lines += ['## Repair order', '',
                  f"Policy `{order['version']}`: `{order['path']}`; SHA256 `{order['sha256']}`.", '',
                  f"Next unfinished entry: `{order['next_unfinished']}`. Queue retains {order['entries']} entries, including later completions.", '',
                  'Execution rank accounts for claim relevance, dependencies, assumption debt and resources. '
                  'Human review and data/model work remain evidence gates; queue position does not authorize a claim.', '']
    lines += ['## Issue register', '']
    for category in dict.fromkeys(s['category'] for s in issues):
        lines += ['### ' + category, '']
        for issue in [s for s in issues if s['category'] == category]:
            lines += [f"**{issue['id']} {issue['title']}**", '',
                f"Priority: {issue['priority']}. Status: {issue['status']}. Evidence: {issue['evidence_status']}.", '',
                issue['evidence'], '', '**Effect on conclusions:** ' + issue['impact'], '',
                '**Fix location:** ' + issue['fix_stage'] + '. ' + issue['proposed_fix'], '',
                '**Verification before closure:** ' + issue['verification'], '',
                '**Sources:** ' + ', '.join(f'`{p}`' for p in issue['evidence_files']) + '.', '']
            if issue['depends_on']:
                lines += ['**Dependencies:** ' + ', '.join(issue['depends_on']) + '.', '']
            if issue.get('closure_evidence'):
                lines += ['**Closure evidence:** ' + json.dumps(issue['closure_evidence'], ensure_ascii=False) + '.', '']
            if issue.get('scope_rationale'):
                lines += ['**Accepted claim restriction:** ' + issue['scope_rationale'], '']
    lines += ['## Iteration procedure', '',
        '1. Preserve this snapshot and all original datasets. Choose one issue or tightly coupled root cause, '
        'its intended claim and its verification criterion.',
        '2. Record the change as construction, postprocessing, pipeline or experimental-protocol work. '
        'Publish changed data in a new version; do not relabel the frozen benchmark in place.',
        '3. Run the targeted check and affected regression checks. Assess subgroup errors, new shortcuts, '
        'label ambiguity, lineage/split leakage, source semantics and comparison fairness.',
        '4. Recreate the COMPLETE issue inventory, including unresolved, resolved, reopened and newly discovered '
        'items. Preserve IDs. A fix must include evidence and checks for regressions; failed investigations '
        'remain open. Accepted scope limits must specify which claims are excluded.',
        '5. Save a new immutable iteration report and compare with its predecessor. Do not infer closure merely '
        'from changed counts or a disappearing check. Keep paid model testing on development until data, '
        'labels, controls, endpoints and run settings are frozen.', '',
        'Offline audit reports do not replace independent label review, provider/repeated-run experiments '
        'or evaluation of external source data. These automated checks target the current architecture schema; '
        'extend them when adding new formats or tasks and record unsupported checks as not run, never as passed.', '']
    return '\n'.join(lines)


def run_audit(output, dataset=DEFAULT_DATASET, registry=DEFAULT_REGISTER, previous=None, iteration=0):
    output = Path(output)
    json_path, md_path = output.with_suffix('.json'), output.with_suffix('.md')
    if json_path.exists() or md_path.exists():
        raise ValueError('Audit snapshots are immutable; choose a new iteration output')
    register = json.loads(Path(registry).read_text(encoding='utf-8'))
    validate_register(register)
    facts = collect_facts(dataset)
    tracked = [Path('llm_factory.py'), Path('audit_evaluation.py'), Path('build_architecture_tasks.py'),
               Path('build_repaired_tasks.py'),
               Path('build_temporal_tasks.py'),
               Path('build_receiver_timed_tasks.py'),
               Path('build_wording_tasks.py'), Path('build_raw_observation_tasks.py'),
               Path('build_link_truth.py'),
               Path('build_generalization_tasks.py'), Path('audit_generalization.py'),
               Path('evaluate_comparison.py'), Path('evaluate_pipeline.py'), Path('evaluate_cyclic_pipeline.py')]
    for folder in ('tools', 'agents', 'judge', 'state', 'cyclic_threat_detector'):
        tracked.extend(sorted(p for p in Path(folder).rglob('*.py') if p.is_file()))
    data_files = ['data/evaluation_v4/tasks.json', 'data/evaluation_v5/tasks.json', 'data/ip_properties_v2/dataset.json', DEFAULT_DATASET, dataset]
    data_files.extend(p for p in Path(dataset).parent.glob('links_v*.json') if p.is_file())
    if previous:
        data_files.extend(json.loads(Path(previous).read_text(encoding='utf-8')).get('preserved_dataset_sha256', {}))
    hashes, unreadable = source_snapshot(tracked)
    report = {'iteration': iteration, 'created_at': datetime.now(timezone.utc).isoformat(),
              'facts': facts, 'register': register, 'register_sha256': file_hash(registry),
              'source_sha256': hashes, 'source_unreadable': unreadable,
              'preserved_dataset_sha256': {str(p): file_hash(p) for p in data_files if Path(p).is_file()}}
    if previous:
        old = json.loads(Path(previous).read_text(encoding='utf-8'))
        old_issues = {i['id']: i for i in old['register']['issues']}
        current = {i['id']: i for i in register['issues']}
        if set(old_issues)-set(current):
            raise ValueError('Keep old issue IDs; record resolution or scope decisions instead of deleting issues')
        if iteration != old['iteration'] + 1:
            raise ValueError('Iteration must immediately follow its predecessor')
        report['comparison'] = {'previous_sha256': file_hash(previous),
            'added_issues': sorted(set(current)-set(old_issues)),
            'changed_issues': sorted(i for i in current if i in old_issues and current[i] != old_issues[i]),
            'changed_fact_fields': sorted(k for k in facts if old['facts'].get(k) != facts[k])}
    from tools.evaluation_plan import DEFAULT_PLAN, load_plan_summary
    if Path(DEFAULT_PLAN).is_file():
        report['experiment_plan'] = load_plan_summary(DEFAULT_PLAN, registry)
        report['experiment_plan_specification'] = json.loads(Path(DEFAULT_PLAN).read_text(encoding='utf-8'))
        for component in report['experiment_plan_specification']['datasets']:
            for annotation in component.get('annotations',[]):
                report['preserved_dataset_sha256'][annotation['path']]=file_hash(annotation['path'])
            if component.get('path') and Path(component['path']).with_suffix('.manifest.json').is_file():
                manifest=json.loads(Path(component['path']).with_suffix('.manifest.json').read_text())
                if manifest.get('schema_version')==13:
                    from tools.study import dataset_files
                    annotation=next((a['path'] for a in component.get('annotations',[]) if a['role']=='interaction_truth'),None)
                    report['preserved_dataset_sha256'].update(dataset_files(component['path'],annotation))
        for candidate in report['experiment_plan_specification'].get('generalization_policy',{}).get('source_candidates',[]):
            source=Path(candidate['path'])
            native_files=[source,source.with_suffix('.manifest.json')]
            for directory in ('inputs','sources'):
                native_files.extend(p for p in (source.parent/directory).rglob('*') if p.is_file())
            for native in native_files:
                report['preserved_dataset_sha256'][native.as_posix()]=file_hash(native)
    order_path = Path('docs/EVALUATION_REPAIR_ORDER.json')
    if order_path.is_file():
        order = json.loads(order_path.read_text(encoding='utf-8'))
        report['repair_order_specification'] = order
        statuses = {i['id']: i['status'] for i in register['issues']}
        report['repair_order'] = {'path': order_path.as_posix(), 'sha256': file_hash(order_path),
                                 'version': order['version'], 'entries': len(order['queue']),
                                 'next_unfinished': next((e['issue_id'] for e in order['queue']
                                                         if statuses.get(e['issue_id']) == 'open'), None)}
    if previous:
        report['comparison']['experiment_plan_changed'] = old.get('experiment_plan', {}).get('sha256') != report.get('experiment_plan', {}).get('sha256')
        report['comparison']['repair_order_changed'] = old.get('repair_order', {}).get('sha256') != report.get('repair_order', {}).get('sha256')
    output.parent.mkdir(parents=True, exist_ok=True)
    rendered = render_report(report)
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
    md_path.write_text(rendered, encoding='utf-8')
    return json_path, md_path

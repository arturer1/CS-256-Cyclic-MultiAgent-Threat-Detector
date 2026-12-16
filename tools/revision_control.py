"""One source-local review versus one peer-informed review per available source."""
import hashlib
import json
from collections import Counter

from cyclic_threat_detector.agents.investigation import DOMAINS, investigate
from tools.analysis_engine import analyze
from tools.token_tracker import aggregate_token_usage

from tools.communication_protocol import CONTROLLED_REVIEW_VERSION
POLICY = CONTROLLED_REVIEW_VERSION
ARMS = ('baseline', 'baseline_revise', 'cyclic')


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def controlled_route(state):
    if state.get('iteration_count', 0) >= state.get('max_iterations', 12):
        return 'synthesis_node'
    for domain in DOMAINS:
        if state.get('raw_inputs', {}).get(domain) and not state.get(domain + '_reports'):
            return domain + '_node'
    if state.get('communication_enabled'):
        for query in state.get('inquiries', []):
            if query['status'] == 'pending':
                return query['target_agent']
    for domain in DOMAINS:
        if state.get('raw_inputs', {}).get(domain) and domain not in state.get('revision_completion', {}):
            return domain + '_node'
    return 'synthesis_node'


def pass_entry(domain, phase, report, status):
    return {'domain': domain, 'phase': phase, 'status': status,
            'source_payload_sha256': digest({'structured_data': report['structured_data'], 'evidence': report['evidence']}),
            'finding_sha256': digest(report['finding']),
            'consumed_inquiries': report.get('consumed_inquiries', []),
            'omitted_evidence_ids': report.get('omitted_evidence_ids', [])}


def controlled_investigate(state, domain):
    own = (state.get(domain + '_reports') or [None])[-1]
    ledger = list(state.get('specialist_passes', []))
    if own is None:
        update = investigate(state, domain)  # identical existing primary path
        report = update[domain + '_reports'][-1]
        status = 'skipped_source_unavailable' if report['structured_data'].get('status') == 'unavailable' else 'completed'
        return {**update, 'specialist_passes': ledger + [pass_entry(domain, 'primary', report, status)]}
    if state.get('communication_enabled') and any(q['status'] == 'pending' for q in state.get('inquiries', [])):
        # Answer all pending requests for this target from the unchanged primary
        # report before any specialist is allowed to revise.
        return investigate(state, domain)
    completed = dict(state.get('revision_completion', {}))
    if domain in completed:
        raise ValueError('A controlled specialist may review only once')
    peers = [q for q in state.get('inquiries', []) if state.get('communication_enabled') and
             q['source_agent'] == domain + '_node' and q['status'] != 'pending']
    usage = state.get('token_usage') or {}
    if own['structured_data'].get('status') == 'unavailable':
        report = {**own, 'consumed_inquiries': sorted(q['inquiry_id'] for q in peers)}
        status = 'skipped_source_unavailable'
    else:
        review = {'previous_finding': own['finding'], 'pass': 1}
        if own.get('property_assessments'):
            review['previous_property_assessments'] = own['property_assessments']
        report = analyze(domain, state['raw_inputs'][domain], peers, own,
                         history=state.get('domain_history', {}).get(domain, []), revision_context=review,
                         require_complete_evidence=state.get('require_complete_evidence',False))
        usage = aggregate_token_usage(usage, report['token_usage'])
        status = 'completed'
    completed[domain] = status
    ledger.append(pass_entry(domain, 'revision', report, status))
    trace = list(state.get('swarm_trace', [])) + [f'{domain}: scheduled review {status}']
    return {domain + '_reports': [report], 'revision_completion': completed,
            'specialist_passes': ledger, 'swarm_trace': trace, 'token_usage': usage,
            'iteration_count': state.get('iteration_count', 0) + 1}


def context(call):
    try:
        return json.loads(call['messages'][1][1])
    except (KeyError, IndexError, TypeError, ValueError):
        return {}


def diagnostics(row):
    """Summarize measured calls, preserving repairs, failures and absent usage."""
    calls = row.get('calls', [])
    counts, primary, review_system, synthesis_system = Counter(), {}, {}, []
    review_isolation = []
    peer_exposure = {}
    source_records = []
    settings = []
    policy_by_phase = {}
    backend = []
    for call in calls:
        role = call.get('role')
        payload = context(call)
        phase = 'synthesis' if role == 'synthesis' else 'revision' if 'revision' in payload else 'primary'
        counts[f'{role}:{phase}:attempts'] += 1
        if call.get('attempt') == 1:
            counts[f'{role}:{phase}:logical_calls'] += 1
            messages = call.get('messages', [])
            if role in DOMAINS and phase == 'primary':
                primary[role] = digest(messages)
            if role in DOMAINS and phase == 'revision':
                review_system[role] = digest(messages[0])
                peer_exposure[role] = len(payload.get('peer_answers', []))
                own_only = not payload.get('peer_answers') and not payload.get('peer_source_assessments') and all(e.get('domain') == role for e in payload.get('evidence', {}).get('records', []))
                review_isolation.append(own_only)
            if role == 'synthesis':
                synthesis_system.append(digest(messages[0]))
                source_records.append(digest(payload.get('evidence')))
            if call.get('request_settings', {}).get('model_name'):
                policy_hash = digest({'model_settings': call['request_settings'], 'token_limits': call.get('token_limits'),
                                      'request_options': call.get('request_options')})
                settings.append(policy_hash)
                policy_by_phase[f'{role}:{phase}'] = policy_hash
        meta = call.get('response_metadata') or {}
        identity = {k: meta[k] for k in ('provider', 'model', 'model_name', 'system_fingerprint') if meta.get(k)}
        if identity:
            backend.append(identity)
    result = row.get('result') or {}
    from tools.communication_protocol import trace_summary
    return {'policy': POLICY, 'communication':trace_summary(row), 'logical_calls_and_attempts': dict(counts),
            'primary_prompt_sha256': primary, 'revision_system_sha256': review_system,
            'synthesis_system_sha256': synthesis_system, 'synthesis_evidence_sha256': source_records,
            'request_policy_sha256': sorted(set(settings)), 'returned_backend_identities': backend,
            'request_policy_by_role_phase': policy_by_phase,
            'source_local_revision_checks': review_isolation,
            'peer_answers_per_revision': peer_exposure,
            'revision_completion': result.get('revision_completion', {}),
            'specialist_passes': result.get('specialist_passes', []),
            'unknown_usage_attempts': sum(not c.get('token_usage') for c in calls),
            'repair_attempts': sum(bool(c.get('is_repair')) for c in calls),
            'incomplete_investigations': result.get('investigation_limits', []),
            'investigation_completion': result.get('investigation_completion'),
            'limit': 'Revision opportunities are controlled; realized input tokens, backend and physical computation may differ.'}


def comparison_checks(results):
    indexed = {name: {r['scenario_id']: r for r in results[name]} for name in ARMS}
    if any(set(indexed[name]) != set(indexed['baseline']) or len(indexed[name]) != len(results[name]) for name in ARMS):
        raise ValueError('Control checks require identical unique case IDs in all three arms')
    cases = []
    for identifier in indexed['baseline']:
        rows = {name: indexed[name][identifier] for name in ARMS}
        d = {name: row['revision_control'] for name, row in rows.items()}
        local = d['baseline_revise']
        peer = d['cyclic']
        expected = {role for role, status in rows['baseline_revise'].get('source_status', {}).items() if status != 'unavailable'}
        primary_hashes = [d[name]['primary_prompt_sha256'] for name in ARMS]
        revisions = [local['revision_completion'], peer['revision_completion']]
        payload_pairs = []
        for measured in (local, peer):
            for role in rows['baseline_revise'].get('source_status', {}):
                entries = [p for p in measured['specialist_passes'] if p['domain'] == role]
                payload_pairs.append(len(entries) == 2 and len({p['source_payload_sha256'] for p in entries}) == 1)
        complete = all(row.get('result') for row in rows.values())
        checks = {
            'bounded_query_protocol':complete and all(d[name]['communication']['passed'] for name in ARMS),
            'same_primary_prompts': complete and all(set(h) == expected for h in primary_hashes) and all(h == primary_hashes[0] for h in primary_hashes),
            'one_primary_per_available_source': complete and all(all(d[name]['logical_calls_and_attempts'].get(f'{role}:primary:logical_calls') == 1 for role in expected) for name in ARMS),
            'one_review_per_available_source': complete and all(all(c.get(role) == 'completed' for role in expected) for c in revisions)
                and all(all(x['logical_calls_and_attempts'].get(f'{role}:revision:logical_calls') == 1 for role in expected) for x in (local, peer)),
            'independent_reviews_are_source_local': complete and len(local['source_local_revision_checks']) == len(expected) and all(local['source_local_revision_checks'])
                and not rows['baseline_revise'].get('result', {}).get('inquiries'),
            'same_review_instructions': complete and set(local['revision_system_sha256']) == expected and local['revision_system_sha256'] == peer['revision_system_sha256'],
            'same_synthesis_instructions_and_evidence': complete and all(len(d[name]['synthesis_system_sha256']) == 1 for name in ARMS)
                and len({digest([d[name]['synthesis_system_sha256'], d[name]['synthesis_evidence_sha256']]) for name in ARMS}) == 1,
            'review_schedule_completed': complete and not local['incomplete_investigations'] and not peer['incomplete_investigations'],
            'source_payloads_preserved_during_reviews': complete and bool(payload_pairs) and all(payload_pairs),
        }
        policy_groups = [[d[name]['request_policy_by_role_phase'].get(f'{role}:primary') for name in ARMS] for role in expected]
        policy_groups += [[x['request_policy_by_role_phase'].get(f'{role}:revision') for x in (local, peer)] for role in expected]
        policy_groups += [[d[name]['request_policy_by_role_phase'].get('synthesis:synthesis') for name in ARMS]]
        policy_state = 'not_observed' if any(any(value is None for value in group) for group in policy_groups) else 'passed' if all(len(set(group)) == 1 for group in policy_groups) else 'failed'
        checks['same_recorded_request_policy'] = policy_state == 'passed'
        cases.append({'scenario_id': identifier, 'checks': checks, 'request_policy_check': policy_state,
                      'matched_opportunities_verified': all(checks.values()),
                      'realized_tokens': {name: rows[name].get('token_usage', {}) for name in ARMS}})
    return {'policy': POLICY, 'planned_cases': len(cases),
            'matched_opportunities_verified': sum(c['matched_opportunities_verified'] for c in cases),
            'not_verified': sum(not c['matched_opportunities_verified'] for c in cases),
            'cases': cases, 'physical_compute_equal': False,
            'interpretation': 'All-attempt results retain unmatched/failed cases. These diagnostics do not establish equal total compute or authorize a scientific claim.'}

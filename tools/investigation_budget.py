"""Declared graph-work limits and source-derived completion diagnostics."""
from collections import Counter

VERSION = 'investigation_budget_v1'
DOMAINS = ('email', 'log', 'ip')
DEFAULT_MAX_INQUIRIES = 26


def policy(max_iterations=12, max_inquiries=DEFAULT_MAX_INQUIRIES):
    for name, value in (('max_iterations', max_iterations), ('max_inquiries', max_inquiries)):
        if type(value) is not int or value < 0:
            raise ValueError(name + ' must be a nonnegative integer')
    return {'version': VERSION, 'max_iterations': max_iterations, 'max_inquiries': max_inquiries}


def completion(state):
    budget = policy(state.get('max_iterations', 12), state.get('max_inquiries', DEFAULT_MAX_INQUIRIES))
    supplied = [d for d in DOMAINS if state.get('raw_inputs', {}).get(d)]
    reports = {d: (state.get(d + '_reports') or [None])[-1] for d in supplied}
    missing_primary = [d for d, report in reports.items() if report is None]
    unavailable = [d for d, report in reports.items() if report and report.get('structured_data', {}).get('status') == 'unavailable']
    revisions = state.get('revision_completion', {})
    missing_review = [d for d in supplied if d not in revisions] if state.get('revision_control_policy') else []
    queries = state.get('inquiries', [])
    pending = [q['inquiry_id'] for q in queries if q['status'] == 'pending']
    unconsumed = {}
    for domain, report in reports.items():
        resolved = {q['inquiry_id'] for q in queries if q['source_agent'] == domain + '_node' and q['status'] != 'pending'}
        missed = resolved - set((report or {}).get('consumed_inquiries', []))
        if missed:
            unconsumed[domain] = sorted(missed)
    candidates = set()
    enumeration_complete = True
    if state.get('communication_enabled'):
        for domain in supplied:
            source = reports[domain] or state.get('prepared_inputs', {}).get(domain)
            if source is None:
                enumeration_complete = False
                continue
            for entity in {v for e in source.get('evidence', []) for v in e.get('entities', [])}:
                for target in supplied:
                    if target != domain:
                        candidates.add((domain + '_node', target + '_node', entity, 'observe_entity'))
    issued = {(q['source_agent'], q['target_agent'], q['ioc_value'], q['question_type']) for q in queries}
    unissued = sorted(candidates - issued)
    scheduled_done = not (missing_primary or missing_review or pending or unconsumed)
    iteration_reached = state.get('iteration_count', 0) >= budget['max_iterations']
    reasons = []
    if iteration_reached and not scheduled_done:
        reasons.append('iteration_limit')
    if unissued and len(queries) >= budget['max_inquiries']:
        reasons.append('inquiry_limit')
    return {'version': VERSION, 'policy': budget,
        'communication_enabled': bool(state.get('communication_enabled')),
        'iterations_used': state.get('iteration_count', 0), 'iteration_limit_reached': iteration_reached,
        'missing_primary_domains': missing_primary, 'source_unavailable_domains': unavailable,
        'missing_scheduled_review_domains': missing_review,
        'skipped_unavailable_review_domains': sorted(d for d, status in revisions.items() if status == 'skipped_source_unavailable'),
        'unconsumed_inquiries_by_source': unconsumed, 'pending_inquiry_ids': pending,
        'query_states': dict(Counter(q['status'] for q in queries)),
        'issued_inquiries': len(queries), 'candidate_enumeration_complete': enumeration_complete,
        'known_candidate_inquiries': len(candidates),
        'unissued_queries': [dict(zip(('source_agent', 'target_agent', 'ioc_value', 'question_type'), key)) for key in unissued],
        'all_candidate_queries_issued': not unissued if enumeration_complete else None,
        'scheduled_work_completed': scheduled_done,
        'stop_reasons': reasons,
        'scope': 'Completion of declared work and source-derived scripted queries, not semantic correctness, equal computation or unrestricted investigation. Unknown candidates without prepared/analyzed sources remain unknown.'}


def summarize(rows):
    from tools.decision_metrics import binary_score
    measured = [r['result']['investigation_completion'] for r in rows
                if isinstance(r.get('result'), dict) and r['result'].get('investigation_completion', {}).get('version') == VERSION]
    return {'version': VERSION, 'planned_attempts': len(rows), 'completion_telemetry_cases': len(measured),
        'missing_completion_telemetry_cases': len(rows) - len(measured),
        'scheduled_work_completed_cases': sum(c['scheduled_work_completed'] for c in measured),
        'communication_enabled_cases': sum(c['communication_enabled'] for c in measured),
        'all_candidate_queries_issued_cases': sum(c['communication_enabled'] and c['all_candidate_queries_issued'] is True for c in measured),
        'unknown_candidate_enumeration_cases': sum(not c['candidate_enumeration_complete'] for c in measured),
        'stop_reason_cases': dict(Counter(reason for c in measured for reason in set(c['stop_reasons']))),
        'issued_inquiries': sum(c['issued_inquiries'] for c in measured),
        'unissued_known_inquiries': sum(len(c['unissued_queries']) for c in measured),
        'pending_inquiries': sum(len(c['pending_inquiry_ids']) for c in measured),
        'unconsumed_inquiries': sum(len(ids) for c in measured for ids in c['unconsumed_inquiries_by_source'].values()),
        'missing_primary_domains': sum(len(c['missing_primary_domains']) for c in measured),
        'missing_scheduled_reviews': sum(len(c['missing_scheduled_review_domains']) for c in measured),
        'all_attempt_association': binary_score(rows, 'correlated', 'ground_truth_correlated'),
        'scope': 'All planned attempts, including missing/error/interrupted telemetry. Completed-only accuracy cannot replace these denominators; query coverage does not certify semantic support.'}


def report_runs(paths):
    """Compare existing run summaries without inferring a paired effect from means."""
    import json
    from pathlib import Path
    arms = ('baseline', 'baseline_revise', 'cyclic')
    result, reference, seen, settings = {}, None, set(), None
    fields = ('suite', 'protocol', 'component_id', 'source_file_sha256', 'selected_ids_sha256',
              'split', 'output_contract', 'comparison_profile', 'repetition','design_plan_sha256_at_preflight','evidence_policy','proposal_policy','advice_stress')
    if len(paths) < 2:
        raise ValueError('Provide at least two saved budget runs')
    for name, directory in paths.items():
        directory = Path(directory)
        identity = json.loads((directory / 'evaluation_identity.json').read_text(encoding='utf-8'))
        if set(identity['architectures']) != set(arms):
            raise ValueError('Budget sensitivity requires the three-arm profile')
        signature = {key: identity.get(key) for key in fields}
        if reference is None:
            reference = signature
        if signature != reference:
            raise ValueError('Budget runs differ in source, selected cases, protocol or repetition')
        budget = identity['investigation_budget']
        if budget != policy(budget.get('max_iterations'), budget.get('max_inquiries')):
            raise ValueError('Invalid recorded budget')
        key = (budget['max_iterations'], budget['max_inquiries'])
        if key in seen:
            raise ValueError('Duplicate budget settings; report repetitions separately')
        seen.add(key)
        table = {}
        for arm in arms:
            summary = json.loads((directory / arm / 'summary.json').read_text(encoding='utf-8'))
            configuration={key:summary[key] for key in ('provider','model','token_policy','provider_routing','prompt_hash','analysis_code_hash')}
            if settings is None: settings=configuration
            if settings!=configuration:
                raise ValueError('Budget runs have different model, source code, prompt or request policies')
            diagnostics = summary['investigation_budget']
            if summary['evaluation_identity'] != identity or diagnostics['policy'] != budget:
                raise ValueError('Arm budget or experiment identity differs')
            if diagnostics['completion']['planned_attempts'] != identity['selected_cases']:
                raise ValueError('Budget report is missing planned attempts')
            table[arm] = {'completion': diagnostics['completion'],
                          'all_attempt_metrics': summary['primary_metrics'],
                          'resource_usage':summary.get('resource_usage',{'status':'not_captured_in_older_run'}),
                          'runtime_timing':summary.get('runtime_timing',{'status':'not_captured_in_older_run'})}
        result[name] = {'path': str(directory.resolve()), 'policy': budget, 'arms': table}
    return {'version': 'budget_sensitivity_report_v1', 'shared_experiment': reference, 'shared_request_configuration':settings,'runs': result,
        'scope': 'Descriptive comparison of saved all-attempt scores and completion diagnostics at explicit budgets. Same selected cases and repetition required. No paired interval is inferred from summary means, no pooling across budgets, and no equality of tokens/physical computation is asserted. Consult each run\'s paired architecture comparison and report every prespecified repetition.',
        'real_model_calls': 0, 'live_tool_calls': 0}

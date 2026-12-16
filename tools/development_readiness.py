"""Predeclared pilot usability criteria; never authorize scientific claims."""
import hashlib,json,math
from collections import Counter,defaultdict
from tools.decision_metrics import decision,ontology_decision
from state.label_ontology import EndpointLabel

VERSION='development_readiness_v2'


def policy():
    return {'version':VERSION,'minimum_final_valid_fraction_per_arm':.90,'maximum_primary_invalid_weight_points_per_arm':10,
        'minimum_complete_resource_coverage_fraction':.95,'terminal_truncation_cases_allowed':0,
        'accuracy_is_a_pass_threshold':False,'require_cyclic_advantage':False,
        'require_canonical_policy_clause_delivery':True,'require_declared_schedule_and_query_completion':True,
        'scope':'Engineering usability targets selected before confirmation, not professor-approved utility margins, population guarantees or rules for discarding failures. All-attempt workflow results remain reportable when gates fail.'}


def digest(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def primary_envelope(rows,cases,protocol,views=()):
    index={r['scenario_id']:r for r in rows};groups=defaultdict(lambda:defaultdict(list));parents=defaultdict(list)
    if len(index)!=len(rows) or set(index)!={c['scenario_id'] for c in cases}:raise ValueError('Exactly one row for every planned case required')
    for c in cases:
        row=index[c['scenario_id']]
        if protocol=='raw_http_uncertainty_v1':
            truth=EndpointLabel.model_validate(c['evaluation_labels']['endpoints']['threat_association']).observable_target
            if truth=='out_of_scope':continue
            answer=ontology_decision(row,'correlated').prediction
        else:
            if c['scenario_type']!='binding':continue
            truth=str(c['ground_truth_correlated']);answer=decision(row,'correlated')['prediction']
            if protocol=='raw_http_presentation_v1':
                parents[(c['family_id'],c['presentation']['parent_scenario_id'])].append((c,answer));continue
            answer=str(answer) if type(answer) is bool else None
        groups[c['family_id']][truth].append((answer is not None,answer==truth))
    for (family,parent),items in parents.items():
        if {c['presentation']['view'] for c,a in items}!=set(views) or len(items)!=len(views):raise ValueError('Every unique declared presentation view required')
        truths={c['ground_truth_correlated'] for c,a in items}
        if len(truths)!=1:raise ValueError('Parent truth differs')
        truth=next(iter(truths));groups[family][str(truth)].append((all(type(a) is bool for c,a in items),all(type(a) is bool and a is truth for c,a in items)))
    expected={'supported_positive','supported_negative','insufficient_evidence'} if protocol=='raw_http_uncertainty_v1' else {'True','False'}
    if not groups or any(set(v)!=expected for v in groups.values()):raise ValueError('Primary families require every declared class/state')
    invalid=[];correct=[];counts={}
    for f,classes in sorted(groups.items()):
        counts[f]={t:{'units':len(v),'valid':sum(a for a,b in v),'correct':sum(b for a,b in v)} for t,v in classes.items()}
        invalid.append(sum(sum(not a for a,b in v)/len(v) for v in classes.values())/len(expected))
        correct.append(sum(sum(b for a,b in v)/len(v) for v in classes.values())/len(expected))
    lower=100*sum(correct)/len(correct);missing=100*sum(invalid)/len(invalid)
    return {'all_attempt_correct_percent':lower,'primary_invalid_weight_points':missing,
        'hypothetical_correctness_bounds_percent':[lower,lower+missing],'family_class_counts':counts,
        'scope':'Unknown-output diagnostic bounds, not imputed answers or a replacement primary score. Presentation units are joint parents; uncertainty includes intentional insufficiency as valid.'}


def request_invariants(results):
    arms=('baseline','baseline_revise','cyclic');by_arm={a:{r['scenario_id']:r for r in results[a]} for a in arms};problems=[]
    if any(len(by_arm[a])!=len(results[a]) or set(by_arm[a])!=set(by_arm['baseline']) for a in arms):raise ValueError('Paired unique case support required')
    for sid in by_arm['baseline']:
        firsts={};available=None
        for arm in arms:
            row=by_arm[arm][sid];statuses=row.get('source_status',{})
            roles={d for d in ('email','log','ip') if statuses.get(d) in ('complete','partial')}
            if len(statuses)!=3 or any(s not in ('complete','partial','unavailable') for s in statuses.values()):problems.append([sid,arm,'unknown source availability'])
            if available is None:available=roles
            elif roles!=available:problems.append([sid,arm,'source availability differs'])
            calls=[c for c in row.get('calls',[]) if c.get('attempt')==1]
            slots=defaultdict(list)
            for call in calls:slots[(call.get('role'),call.get('logical_phase'))].append(call)
            expected={(d,'primary') for d in roles}|{('synthesis','synthesis')}
            if arm!='baseline':expected|={(d,'revision') for d in roles}
            if set(slots)!=expected or any(len(v)!=1 for v in slots.values()):problems.append([sid,arm,'missing/duplicate/unexpected scheduled invocation'])
            firsts[arm]={k:v[0] for k,v in slots.items() if len(v)==1}
            if arm=='baseline_revise':
                for (role,phase),call in firsts[arm].items():
                    if phase!='revision':continue
                    try:
                        context=json.loads(call['messages'][1][1])
                        if context.get('peer_answers') or context.get('peer_source_assessments') or any(e['domain']!=role for e in context['evidence']['records']):problems.append([sid,arm,'independent review received peer evidence'])
                    except (KeyError,ValueError,TypeError,IndexError):problems.append([sid,arm,'unreadable review request'])
        for role,phase in {(d,'primary') for d in available or ()}|{('synthesis','synthesis')}|{(d,'revision') for d in available or ()}:
            names=arms if phase!='revision' else arms[1:]
            calls=[firsts[a].get((role,phase)) for a in names]
            if any(c is None for c in calls):continue  # missing slots already fail above
            try:
                if len({digest(c['messages'][0]) for c in calls})!=1:problems.append([sid,role+':'+phase,'system instructions differ'])
                if phase=='primary' and len({digest(c['messages'][:2]) for c in calls})!=1:problems.append([sid,role,'primary inputs differ'])
                if len({digest([c['request_options'],c['request_settings']]) for c in calls})!=1:problems.append([sid,role+':'+phase,'request settings differ'])
                if phase=='synthesis' and len({digest(json.loads(c['messages'][1][1])['evidence']) for c in calls})!=1:problems.append([sid,role,'synthesis evidence differs'])
            except (KeyError,ValueError,TypeError,IndexError):problems.append([sid,role+':'+phase,'unreadable comparison request'])
    return {'passed':not problems,'problems':problems,'scope':'Observed call opportunity/instruction/input invariants, including rejected final outputs. Not proof of semantic peer correctness, equal compute or complete final graph-state diagnostics.'}


def assess(plan,cases,results,coverage):
    from tools.resource_usage import summarize as resource_summary
    from tools.runtime_timing import valid_seconds
    from tools.task_interface import VERSION as INTERFACE
    if plan['stage']!='pilot' or plan['repetitions']!=1:raise ValueError('Use a one-repetition development pilot for this feasibility report')
    rules=policy();protocol=plan['preflight_identity']['protocol'];arms={};hard=[]
    if not coverage['all_planned_units_terminal']:hard.append('outstanding planned/running units')
    invariants=request_invariants(results[1])
    if not invariants['passed']:hard.append('request opportunity/input invariants failed or unverified')
    for arm,rows in results[1].items():
        from tools.task_interface import check_delivery
        delivery=[check_delivery(c) for r in rows for c in r.get('calls',[])]
        work=[(r.get('result') or {}).get('investigation_completion') or {} for r in rows]
        valid=sum((ontology_decision(r,'correlated').prediction is not None) if protocol=='raw_http_uncertainty_v1' else type(decision(r,'correlated')['prediction']) is bool for r in rows)
        env=primary_envelope(rows,cases,protocol,plan.get('presentation',{}).get('views',[]))
        resource=resource_summary(rows,'openrouter' if plan['configuration']['provider']=='openrouter' else plan['configuration']['provider'])
        checks={'source_access_verified':all(r.get('evidence_access',{}).get('passed') is True for r in rows),
            'canonical_policy_clauses_delivered':bool(delivery) and all(d['passed'] for d in delivery),
            'declared_schedule_completed':all(w.get('scheduled_work_completed') is True for w in work),
            'declared_queries_completed':all(w.get('communication_enabled') is False or
                (w.get('communication_enabled') is True and w.get('all_candidate_queries_issued') is True) for w in work),
            'current_shared_interface_observed':all(r.get('calls') and all(c.get('task_interface',{}).get('version')==INTERFACE and c.get('task_interface',{}).get('policy_authority')=='runtime_exact_match' for c in r['calls']) for r in rows),
            'final_validity_target':valid/len(rows)>=rules['minimum_final_valid_fraction_per_arm'],
            'primary_invalid_weight_budget':env['primary_invalid_weight_points']<=rules['maximum_primary_invalid_weight_points_per_arm'],
            'no_terminal_truncation':not any(any('truncated' in e.lower() for e in r.get('errors',[])) for r in rows),
            'no_terminal_transport_or_context_failure':not any(c.get('status') in ('request_error','local_rejection') for r in rows for c in r.get('calls',[])),
            'resource_coverage':resource['cases_with_complete_reported_cost_coverage']/len(rows)>=rules['minimum_complete_resource_coverage_fraction'] and resource['cases_with_complete_wire_token_coverage']/len(rows)>=rules['minimum_complete_resource_coverage_fraction'],
            'timing_coverage':sum(valid_seconds(r.get('runtime_timing',{}).get('attempt_wall_seconds')) for r in rows)/len(rows)>=rules['minimum_complete_resource_coverage_fraction']}
        hard.extend(arm+': '+k for k,v in checks.items() if not v)
        arms[arm]={'checks':checks,'planned_cases':len(rows),'valid_final_outputs':valid,'minimum_valid_outputs':math.ceil(rules['minimum_final_valid_fraction_per_arm']*len(rows)),
            'primary':env,'resource':resource,'saturation_flag':env['all_attempt_correct_percent'] in (0,100),
            'policy_delivery':{'checked_calls':len(delivery),'failed_calls':sum(not d['passed'] for d in delivery)},
            'semantic_diagnostics':{'links_with_missing_source_roles':sum((r.get('result') or {}).get('link_witness_diagnostics',{}).get('links_with_missing_roles',0) for r in rows),
                'cases_with_link_role_diagnostics':sum('link_witness_diagnostics' in (r.get('result') or {}) for r in rows),
                'model_semantic_compliance_established':False,
                'scope':'Source-role presence, accuracy and saturation are separate diagnostics, not proof of semantic support or an accuracy/winner gate.'}}
    a=arms['cyclic']['primary'];b=arms['baseline_revise']['primary'];delta=a['all_attempt_correct_percent']-b['all_attempt_correct_percent']
    return {'version':VERSION,'policy':rules,'stage':'development_readiness','engineering_targets_met':not hard,'blockers':hard,'arms':arms,
        'request_invariants':invariants,'primary_observed_workflow_difference_points':delta,
        'hypothetical_invalid_output_sensitivity_points':[delta-b['primary_invalid_weight_points'],delta+a['primary_invalid_weight_points']],
        'scientific_claim_authorized':False,'final_budget_or_execution_authorized':False,
        'next_step':'Review saturation, unknown telemetry and resources; prespecify final settings/repetitions before any final execution.' if not hard else 'Repair shared interface/operational blockers or explicitly scope conclusions to observed workflow failure; do not select favorable reruns or change labels.',
        'scope':'Descriptive criteria on one inspected development family/run, not confidence that the true valid-output rate exceeds 90%. Accuracy/saturation is diagnostic, never a required winner or data-retuning trigger. Invalid attempts remain in primary scoring.'}

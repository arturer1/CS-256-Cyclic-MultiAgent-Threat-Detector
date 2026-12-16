"""Predeclared exposure and descriptive execution-order diagnostics."""
from collections import Counter,defaultdict
from datetime import datetime
from itertools import permutations

VERSION='study_order_diagnostics_v1'


def policy():
    return {'version':VERSION,'schedule':'Seeded case shuffle and seeded offset of all six arm permutations within each repetition.',
        'blocks':'Three consecutive, approximately equal scheduled-case blocks per repetition; fixed before outputs.',
        'scope':'Descriptive order/time/backend sensitivity, never a correction for provider drift or a randomized causal estimate within postexecution subsets.'}


def planned_exposure(schedule,arms):
    output={}
    for rep,items in schedule.items():
        positions={a:Counter({str(p):0 for p in (1,2,3)}) for a in arms};orders=Counter()
        for item in items:
            if len(item['arms'])!=len(arms) or set(item['arms'])!=set(arms):raise ValueError('Invalid scheduled arms')
            orders[' > '.join(item['arms'])]+=1
            for p,a in enumerate(item['arms'],1):positions[a][str(p)]+=1
        counts=[orders[' > '.join(p)] for p in permutations(arms)]
        output[rep]={'planned_cases':len(items),'permutation_counts':dict(orders),'arm_position_counts':dict(positions),
            'permutation_count_spread':max(counts)-min(counts),
            'position_count_spread':max(max(v.values())-min(v.values()) for v in positions.values())}
    return output


def utc(value):
    try:
        parsed=datetime.fromisoformat(value.replace('Z','+00:00'))
        if parsed.tzinfo is None:return None
        return parsed.timestamp()
    except (AttributeError,ValueError,TypeError,OverflowError):return None


def correctness(row,case,protocol):
    from tools.decision_metrics import decision,ontology_decision
    if protocol=='raw_http_uncertainty_v1':
        from state.label_ontology import EndpointLabel
        target=EndpointLabel.model_validate(case['evaluation_labels']['endpoints']['threat_association']).observable_target
        if target=='out_of_scope':return None
        return ontology_decision(row,'correlated').prediction==target
    target=case.get('ground_truth_correlated')
    return decision(row,'correlated')['prediction'] is target if type(target) is bool else None


def summarize(plan,cases,results):
    from tools.backend_metrics import trace
    from tools.runtime_timing import distribution
    index={c['scenario_id']:c for c in cases};groups=defaultdict(list);contrasts=defaultdict(list)
    missing_timing=0;reversed_pairs=[];invalid_duration=0;missing_sessions=0;observed_sessions=set()
    protocol=plan['preflight_identity']['protocol']
    for repetition,items in plan['schedule'].items():
        rep=int(repetition);rows={a:{r['scenario_id']:r for r in results[rep][a]} for a in plan['arms']}
        for i,item in enumerate(items):
            block=min(3,i*3//len(items)+1);sid=item['scenario_id'];case=index[sid];by_arm={};starts={}
            for position,arm in enumerate(item['arms'],1):
                row=rows[arm][sid];execution=row.get('analysis_execution',{});start=utc(execution.get('started_at'));end=utc(execution.get('ended_at'))
                if start is None:missing_timing+=1
                if start is not None and end is not None and end<start:invalid_duration+=1
                session=row.get('runtime_session_id')
                if session:observed_sessions.add(session)
                else:missing_sessions+=1
                starts[arm]=start;correct=correctness(row,case,protocol);by_arm[arm]=correct
                item_trace=trace(row);entry={'correct':correct,'truth':str(case.get('ground_truth_correlated')),
                    'state':execution.get('state','unknown'),'errors':bool(row.get('errors')),'start':start,'end':end,
                    'latency':row.get('runtime_timing',{}).get('attempt_wall_seconds'),
                    'backend_status':item_trace['status'],'providers':item_trace['reported_providers']}
                groups[(rep,arm,position,block)].append(entry)
            for comparator in ('baseline','baseline_revise'):
                if by_arm.get(comparator) is not None and by_arm.get('cyclic') is not None:
                    contrasts[(rep,block,item['arms'].index(comparator)+1,item['arms'].index('cyclic')+1,comparator)].append(100*(by_arm['cyclic']-by_arm[comparator]))
            for j,a in enumerate(item['arms']):
                for b in item['arms'][j+1:]:
                    if starts[a] is not None and starts[b] is not None and starts[a]>starts[b]:reversed_pairs.append({'repetition':rep,'scenario_id':sid,'scheduled_earlier':a,'observed_earlier':b})
    cells=[]
    for (rep,arm,position,block),entries in sorted(groups.items()):
        scored=[e['correct'] for e in entries if e['correct'] is not None];times=[e['start'] for e in entries if e['start'] is not None]
        cells.append({'repetition':rep,'arm':arm,'scheduled_position':position,'scheduled_time_block':block,'planned_units':len(entries),
            'ledger_states':dict(Counter(e['state'] for e in entries)),'recorded_error_units':sum(e['errors'] for e in entries),
            'eligible_case_units':len(scored),'correct_case_units':sum(scored),'case_correctness_percent':100*sum(scored)/len(scored) if scored else None,
            'case_truth_counts':dict(Counter(e['truth'] for e in entries)),
            'first_start_utc_epoch':min(times) if times else None,'last_start_utc_epoch':max(times) if times else None,
            'attempt_wall_seconds':distribution([e['latency'] for e in entries]),
            'backend_status_counts':dict(Counter(e['backend_status'] for e in entries)),
            'reported_provider_unit_counts':dict(Counter(p for e in entries for p in e['providers']))})
    return {'version':VERSION,'policy':policy(),'planned_exposure':planned_exposure(plan['schedule'],plan['arms']),
        'scheduled_position_block_cells':cells,'missing_start_timestamps':missing_timing,'invalid_start_end_pairs':invalid_duration,
        'observed_order_reversals':reversed_pairs,'runtime_session_ids':sorted(observed_sessions),'missing_session_ids':missing_sessions,
        'paired_case_correctness_by_scheduled_block_positions':[
            {'repetition':rep,'scheduled_time_block':block,'comparator_position':cp,'cyclic_position':yp,'comparator':c,
             'planned_eligible_pairs':len(v),'cyclic_minus_comparator_points':sum(v)/len(v)}
            for (rep,block,cp,yp,c),v in sorted(contrasts.items())],
        'endpoint_scope':'Ancillary case-level association correctness across all declared answerable association cases, including controls and dependent presentation views. Case mixture/positions differ; these cells are not the family-balanced or joint-parent primary estimand. Missing outputs stay incorrect; missing time/backend remains unknown. No outcome-based exclusions, reruns, regression correction, p-values or causal drift claim.'}

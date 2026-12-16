"""Completion-conditioned diagnostics, retaining the complete planned endpoint."""
from collections import Counter,defaultdict

VERSION='completion_strata_v1'


def classify(row):
    from tools.investigation_budget import VERSION as BUDGET_VERSION
    from tools.evaluation import available_incident
    state=row.get('result') if isinstance(row.get('result'),dict) else {}
    info=state.get('investigation_completion') or {}
    if not isinstance(info,dict) or info.get('version')!=BUDGET_VERSION:info={}
    scheduled=info.get('scheduled_work_completed')
    workflow='complete' if scheduled is True else 'incomplete' if scheduled is False else 'unverified'
    statuses=list(row.get('source_status',{}).values())
    source=('complete' if statuses and all(s=='complete' for s in statuses) else
            'has_unavailable' if 'unavailable' in statuses else 'partial' if 'partial' in statuses else 'unknown')
    raw_reasons=info.get('stop_reasons')
    reasons=sorted(set(raw_reasons)) if isinstance(raw_reasons,list) and all(isinstance(r,str) for r in raw_reasons) else []
    budget='limited' if reasons else 'not_limited' if isinstance(raw_reasons,list) else 'unverified'
    query=('not_applicable' if info.get('communication_enabled') is False else
           'complete' if info.get('all_candidate_queries_issued') is True else
           'incomplete' if info.get('all_candidate_queries_issued') is False else 'unverified')
    invalid_source=(row.get('evidence_access',{}).get('passed') is False or state.get('evidence_access',{}).get('passed') is False)
    raw_incident=state.get('incident')
    try:incident=available_incident(state).status
    except (ValueError,TypeError,AttributeError):
        incident='unavailable' if isinstance(raw_incident,dict) and raw_incident.get('status')=='unavailable' else 'missing_or_invalid'
    if row.get('attempt_state')=='interrupted':overall='interrupted'
    elif invalid_source:overall='invalid_source_access'
    elif incident in ('unavailable','missing_or_invalid'):overall='unavailable_or_invalid_output'
    elif workflow=='incomplete' or source in ('has_unavailable','partial') or budget=='limited' or query=='incomplete' or incident=='partial':overall='partial'
    elif workflow=='complete' and source=='complete' and budget=='not_limited' and query in ('complete','not_applicable') and incident=='complete':overall='complete'
    else:overall='unverified'
    return {'version':VERSION,'overall':overall,'scheduled_work':workflow,'source_availability':source,
            'budget':budget,'stop_reasons':reasons,'scripted_query_coverage':query,'incident_status':incident,
            'completion_telemetry_present':bool(info),
            'scope':'Completion and observation availability, not semantic correctness or answerability. A complete schedule can have missing sources; a valid partial answer can still be correct for its declared target.'}


def _scores(rows):
    from tools.decision_metrics import binary_score
    from tools.ontology_metrics import controlled_metrics
    labelled=[r for r in rows if r.get('evaluation_labels')]
    return {'cases':len(rows),'all_attempt_activity':binary_score(rows,'final_detected','ground_truth_malicious'),
            'all_attempt_association':binary_score(rows,'correlated','ground_truth_correlated'),
            'ontology_labelled_cases':len(labelled),'missing_ontology_label_cases':len(rows)-len(labelled),
            'observable_endpoint_metrics':controlled_metrics(labelled) if labelled else None}


def summarize(rows):
    traces=[classify(r) for r in rows];groups={}
    for dimension in ('overall','scheduled_work','source_availability','budget','scripted_query_coverage','incident_status'):
        indexed=defaultdict(list)
        for row,trace in zip(rows,traces):indexed[trace[dimension]].append(row)
        groups[dimension]={key:_scores(group) for key,group in sorted(indexed.items())}
    return {'version':VERSION,'planned_cases':len(rows),'all_planned':_scores(rows),'by_completion_dimension':groups,
            'cases_missing_completion_telemetry':sum(not t['completion_telemetry_present'] for t in traces),
            'stop_reason_cases':dict(Counter(reason for t in traces for reason in t['stop_reasons'])),
            'scope':'Every dimension partitions the same planned cases. Conditional strata are descriptive selected outcomes; they do not replace all-attempt or prespecified family-weighted results. Unknown source/target/prediction states are not benign negatives; intentional insufficiency is scored by the observable endpoint contract.'}


def comparison(results):
    indexed={a:{r['scenario_id']:r for r in rows} for a,rows in results.items()}
    ids=set(next(iter(indexed.values()))) if indexed else set()
    if any(len(indexed[a])!=len(results[a]) or set(indexed[a])!=ids for a in indexed):raise ValueError('Completion comparison requires unique paired planned cases')
    cohorts={}
    for comparator in ('baseline','baseline_revise'):
        if comparator not in indexed or 'cyclic' not in indexed:continue
        joint=defaultdict(list)
        for sid in sorted(ids):
            a,b=indexed[comparator][sid],indexed['cyclic'][sid]
            for field in ('ground_truth_malicious','ground_truth_correlated'):
                if type(a.get(field)) is not type(b.get(field)) or a.get(field)!=b.get(field):raise ValueError('Paired completion truth differs')
            joint[classify(a)['overall']+'|'+classify(b)['overall']].append(sid)
        cohorts['cyclic_vs_'+comparator]={key:{'cases':len(selected),'scenario_ids':selected,
            'metrics':{a:_scores([indexed[a][sid] for sid in selected]) for a in (comparator,'cyclic')}} for key,selected in sorted(joint.items())}
    return {'version':VERSION,'planned_cases_per_arm':len(ids),'arms':{a:summarize(rows) for a,rows in results.items()},
            'paired_completion_cohorts':cohorts,
            'scope':'Paired descriptive completion cohorts with all cases retained. Completion is an architecture outcome, not an independently randomized subgroup. Do not select completed-only cases as the primary architecture comparison or interpret these cohorts causally.'}

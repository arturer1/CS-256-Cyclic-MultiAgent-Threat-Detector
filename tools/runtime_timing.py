"""Scoped serial runtime measurements; nested timers are not additive work."""
import math
from statistics import median

VERSION='runtime_timing_v1'


def valid_seconds(value):
    return isinstance(value,(int,float)) and not isinstance(value,bool) and math.isfinite(value) and value>=0


def distribution(values,planned=None):
    known=sorted(v for v in values if valid_seconds(v))
    n=len(known);planned=len(values) if planned is None else planned
    def rank(q):return known[max(0,math.ceil(q*n)-1)] if n else None
    return {'planned':planned,'known':n,'missing':planned-n,'sum_seconds':sum(known) if n else None,
            'mean_seconds':sum(known)/n if n else None,'min_seconds':known[0] if n else None,
            'median_seconds':median(known) if n else None,'p90_seconds':rank(.9),'p95_seconds':rank(.95),'p99_seconds':rank(.99),
            'max_seconds':known[-1] if n else None,'quantile_method':'midpoint median; nearest-rank tail quantiles; descriptive serial sample, not production tail/throughput inference'}


def attempt(row,recorder,started,graph_started,graph_seconds,logging_before_graph,logging_after_graph,ended=None):
    ended=recorder.clock() if ended is None else ended
    wall=ended-started;before=graph_started-started;after=wall-before-graph_seconds
    calls=[c for c in row.get('calls',[]) if c.get('status')!='local_rejection']
    known=[c for c in calls if valid_seconds(c.get('elapsed_seconds'))]
    active=row.get('active_call') or {}
    unfinished=bool(active.get('call_id') and not any(c.get('call_id')==active['call_id'] for c in calls))
    complete=len(known)==len(calls) and not unfinished
    client=sum(c['elapsed_seconds'] for c in known)
    graph_logging=logging_after_graph-logging_before_graph
    transport_logging=sum(recorder.transport_logging_by_call.get(c.get('call_id'),0) for c in known)
    remainder=graph_seconds-client-graph_logging+transport_logging
    consistent=(all(valid_seconds(x) for x in (wall,before,after,graph_logging,transport_logging)) and remainder>=-1e-6
                and transport_logging<=client+1e-6 and graph_logging<=graph_seconds+1e-6 and recorder.logging_seconds<=wall+1e-6)
    return {'version':VERSION,'attempt_wall_seconds':wall,'before_graph_seconds':before,
            'graph_and_decisions_seconds':graph_seconds,'after_graph_diagnostics_export_seconds':after,
            'recording_seconds':recorder.logging_seconds,'graph_recording_seconds':graph_logging,
            'client_invoke_known_seconds':client if known or not calls else None,'client_elapsed_attempts':len(known),
            'client_elapsed_missing_attempts':len(calls)-len(known)+int(unfinished),
            'transport_recording_inside_known_client_seconds':transport_logging,
            'orchestration_validation_residual_seconds':max(0,remainder) if complete and consistent else None,
            'client_elapsed_coverage_complete':complete,'serial_partition_consistent':consistent,
            'client_orchestration_concurrency':1,
            'scope':'Attempt begins before per-arm verification/setup and ends after final agent export, before timing-metadata checkpoint and ledger commit. Graph timing includes client calls, tokenization, validation and recording; client invoke timing includes SDK retries/backoff/transport logging, not pure provider inference. Recording overlaps other timers. Residual subtracts the known union under serial orchestration; it is unavailable with missing/inconsistent call timing. Shared source preparation and full evaluation/session timing are separate.'}


FIELDS=('attempt_wall_seconds','before_graph_seconds','graph_and_decisions_seconds','after_graph_diagnostics_export_seconds',
        'recording_seconds','client_invoke_known_seconds','orchestration_validation_residual_seconds')


def summarize(rows):
    complete=[r for r in rows if r.get('attempt_state')!='interrupted']
    out={'version':VERSION,'planned_cases':len(rows),'interrupted_cases':len(rows)-len(complete),
         'cases_with_recorded_errors':sum(bool(r.get('errors')) for r in rows),'client_orchestration_concurrency':1,
         'cases_with_incomplete_client_elapsed':sum(r.get('runtime_timing',{}).get('client_elapsed_coverage_complete') is not True for r in rows),
         'cases_with_inconsistent_serial_partition':sum(r.get('runtime_timing',{}).get('serial_partition_consistent') is False for r in rows),
         'metrics':{k:distribution([r.get('runtime_timing',{}).get(k) if r.get('attempt_state')!='interrupted' else None for r in rows]) for k in FIELDS},
         'legacy_graph_and_decisions_seconds':distribution([r.get('latency_seconds') for r in rows]),
         'interrupted_observed_progress_seconds':distribution([r.get('timing_progress',{}).get('observed_wall_seconds') for r in rows if r.get('attempt_state')=='interrupted']),
         'scope':'All planned cases retained; errors with measured boundaries remain in distributions. Missing/interrupted completion timing is unknown, never zero; saved progress is a partial observation. Nested timers must not be added. These are serial client/runtime observations, not concurrent load tests or pure inference latency.'}
    out['by_recorded_error']={key:distribution([r.get('runtime_timing',{}).get('attempt_wall_seconds') if r.get('attempt_state')!='interrupted' else None for r in rows if bool(r.get('errors'))==flag])
                              for key,flag in (('no_recorded_error',False),('recorded_error',True))}
    return out


def comparison(results):
    indexed={a:{r['scenario_id']:r for r in rows} for a,rows in results.items()}
    ids=set(next(iter(indexed.values()))) if indexed else set()
    if any(len(indexed[a])!=len(results[a]) or set(indexed[a])!=ids for a in indexed):raise ValueError('Timing requires unique paired planned cases')
    contrasts={}
    for comparator in ('baseline','baseline_revise'):
        if comparator not in indexed or 'cyclic' not in indexed:continue
        differences=[]
        for sid in sorted(ids):
            a,b=indexed[comparator][sid],indexed['cyclic'][sid]
            av,bv=[r.get('runtime_timing',{}).get('attempt_wall_seconds') if r.get('attempt_state')!='interrupted' else None for r in (a,b)]
            if valid_seconds(av) and valid_seconds(bv):differences.append(bv-av)
        contrasts['cyclic_minus_'+comparator]={'planned_pairs':len(ids),'pairs_with_complete_observed_boundaries':len(differences),
            'missing_or_interrupted_pairs':len(ids)-len(differences),
            'mean_attempt_wall_difference_seconds':sum(differences)/len(differences) if differences and len(differences)==len(ids) else None,
            'common_known_boundary_mean_sensitivity_seconds':sum(differences)/len(differences) if differences else None}
    return {'version':VERSION,'planned_cases_per_arm':len(ids),'arms':{a:summarize(rows) for a,rows in results.items()},'contrasts':contrasts,
            'scope':'Descriptive paired serial attempt timing under stated boundaries; missing pairs do not become fast zero-duration attempts. Conditional common-known sensitivity cannot replace the complete panel. Shared preparation, whole-run overhead and judge time are separately reported.'}

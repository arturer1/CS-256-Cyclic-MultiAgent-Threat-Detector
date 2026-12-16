"""Known usage/cost with explicit coverage and no response/wire double counting."""
import math
from collections import Counter,defaultdict
from tools.token_tracker import FIELDS,normalize_usage,aggregate_token_usage

VERSION='resource_usage_v1'


def _cost(usage):
    value=usage.get('cost') if isinstance(usage,dict) else None
    return value if isinstance(value,(int,float)) and not isinstance(value,bool) and math.isfinite(value) and value>=0 else None


def _usage(body):
    if not isinstance(body,dict):return {}
    value=body.get('usage',body.get('token_usage'))
    return value if isinstance(value,dict) else {}


def _rollup(entries):
    known={};coverage=Counter();costs=[]
    for e in entries:
        known=aggregate_token_usage(known,e['tokens'])
        coverage.update(k for k in FIELDS if k in e['tokens'])
        if e.get('cost') is not None:costs.append(e['cost'])
    return {'attempts':len(entries),'known_token_totals':known,
        'attempts_with_known_token_fields':{k:coverage[k] for k in FIELDS},
        'attempts_missing_token_fields':{k:len(entries)-coverage[k] for k in FIELDS},
        'known_reported_cost':sum(costs) if costs else None,
        'attempts_with_reported_cost':len(costs),'attempts_without_reported_cost':len(entries)-len(costs)}


def trace(row,provider=None):
    provider=provider or row.get('provider') or 'unverified'
    calls=row.get('calls',[])
    requests=[e for e in row.get('http_events',[]) if e.get('event')=='http_request']
    responses=[e for e in row.get('http_events',[]) if e.get('event')=='http_response']
    by_call={c.get('call_id'):c for c in calls if c.get('call_id')}
    logical=[];seen_calls=set();duplicate_calls=0
    for call in calls:
        cid=call.get('call_id')
        if cid and cid in seen_calls:duplicate_calls+=1;continue
        if cid:seen_calls.add(cid)
        if call.get('status')=='local_rejection':continue
        meta=call.get('response_metadata') or {}
        raw=next((meta[k] for k in ('token_usage','usage') if isinstance(meta.get(k),dict)),None)
        usage=normalize_usage(raw) if raw is not None else normalize_usage(call.get('token_usage'))
        logical.append({'call_id':call.get('call_id'),'tokens':usage,'cost':_cost(raw),
            'is_schema_repair':bool(call.get('is_repair') or call.get('attempt',1)==2),
            'status':call.get('status'),'origin':'logical_response_metadata' if raw is not None else 'normalized_logical_usage'})
    request_index={};per_call=Counter();seen_requests=set();duplicates=0
    wire=[]
    for event in requests:
        key=event.get('http_id')
        if key and key in seen_requests:duplicates+=1;continue
        if key:seen_requests.add(key)
        cid=event.get('call_id');per_call[cid]+=1
        record={'http_id':key,'call_id':cid,'is_transport_retry':per_call[cid]>1 if cid else None,
                'schema_attempt':event.get('attempt'),
                'tokens':{},'cost':None,'status_code':None,'response_received':False,'origin':'wire'}
        wire.append(record)
        if key:request_index[key]=record
    seen_responses=set()
    for event in responses:
        key=event.get('http_id')
        if key and key in seen_responses:duplicates+=1;continue
        if key:seen_responses.add(key)
        record=request_index.get(key)
        if record is None:
            record={'http_id':key,'call_id':event.get('call_id'),'schema_attempt':event.get('attempt'),'is_transport_retry':None,'origin':'orphan_wire_response'}
            wire.append(record)
        raw=_usage(event.get('body'))
        record.update(tokens=normalize_usage(raw),cost=_cost(raw),status_code=event.get('status_code'),response_received=True)
    for event in wire:
        call=by_call.get(event.get('call_id'),{})
        attempt=call.get('attempt',event.get('schema_attempt'))
        event['is_schema_repair']=True if call.get('is_repair') or attempt==2 else False if attempt==1 else None
    # Cost is one partition: observed wire attempts, then metadata only for
    # schema attempts with no wire cost. Never add duplicate SDK/wire charges.
    cost_entries=[{**e,'cost_origin':'wire_usage.cost'} for e in wire]
    cost_conflicts=0
    for e in logical:
        matched=[w for w in wire if e.get('call_id') and w.get('call_id')==e['call_id']]
        if e['cost'] is not None and (not matched or matched[-1]['cost'] is None):
            cost_entries.append({**e,'cost_origin':'logical_metadata.cost','covers_all_wire_attempts':False})
        elif e['cost'] is not None and matched and matched[-1]['cost']!=e['cost']:cost_conflicts+=1
    active=row.get('active_call') or {}
    active_unfinished=bool(active.get('call_id') and not any(c.get('call_id')==active['call_id'] for c in calls))
    unmatched=sum(not any(w.get('call_id')==e.get('call_id') and e.get('call_id') for w in wire) for e in logical)
    orphan_wires=sum(e.get('call_id') not in by_call for e in wire)
    interrupted=bool(row.get('usage_may_be_unknown') or row.get('attempt_state')=='interrupted' or active_unfinished)
    complete=(bool(wire) and all(e['origin']=='wire' and e['response_received'] and all(k in e['tokens'] for k in FIELDS) for e in wire)
              and not duplicates and not duplicate_calls and not unmatched and not orphan_wires and not interrupted)
    costs=[e for e in cost_entries if e['cost'] is not None]
    cost_complete=(bool(wire) and all(e.get('cost') is not None and e['origin']=='wire' and e['response_received'] for e in wire)
                   and not duplicates and not duplicate_calls and not unmatched and not orphan_wires and not cost_conflicts and not interrupted)
    return {'version':VERSION,'provider_accounting_scope':provider,
        'cost_unit':'openrouter_credits' if provider=='openrouter' else 'provider_reported_units_unverified',
        'logical_schema_attempts':_rollup(logical),'wire_attempts':_rollup(wire),
        'first_schema_attempts':_rollup([e for e in logical if not e['is_schema_repair']]),
        'schema_repair_attempts':_rollup([e for e in logical if e['is_schema_repair']]),
        'wire_first_schema_attempts':_rollup([e for e in wire if e['is_schema_repair'] is False]),
        'wire_schema_repair_attempts':_rollup([e for e in wire if e['is_schema_repair'] is True]),
        'wire_unknown_schema_phase':_rollup([e for e in wire if e['is_schema_repair'] is None]),
        'transport_retry_attempts':_rollup([e for e in wire if e.get('is_transport_retry') is True]),
        'wire_request_count':len(requests),'wire_response_count':len(responses),
        'schema_attempts_without_wire_capture':unmatched,'active_unfinished_call':active_unfinished,
        'duplicate_wire_events':duplicates,'interrupted_or_usage_unknown':interrupted,
        'duplicate_schema_events':duplicate_calls,
        'wire_attempts_without_completed_schema_event':orphan_wires,'metadata_wire_cost_conflicts':cost_conflicts,
        'local_rejections_without_model_dispatch':sum(c.get('status')=='local_rejection' for c in calls),
        'wire_token_coverage_complete':complete,'reported_cost_coverage_complete':cost_complete,
        'known_reported_cost':sum(e['cost'] for e in costs) if costs else None,
        'cost_observations':[{k:e.get(k) for k in ('call_id','http_id','cost','cost_origin')} for e in costs],
        'scope':'Known response usage and reported charges only, not measured hardware work or a complete invoice. Logical and wire token totals are alternative scopes and must not be added. Unknown fields/requests, failures and interrupted calls are explicit. Missing cost is not zero; upstream cost_details is not an additional account charge. No prices or extra metadata API calls inferred.'}


def summarize(rows,provider=None):
    traces=[trace(r,provider) for r in rows]
    providers=sorted({t['provider_accounting_scope'] for t in traces})
    aggregate_costs=len(providers)<=1
    units={t['cost_unit'] for t in traces}
    known_costs=[t['known_reported_cost'] for t in traces if t['known_reported_cost'] is not None]
    result={'version':VERSION,'planned_cases':len(rows),
        'cost_unit':next(iter(units)) if len(units)==1 else 'mixed_or_unspecified',
        'provider_scopes':providers,'cost_units_pooled':aggregate_costs,
        'cases_with_complete_wire_token_coverage':sum(t['wire_token_coverage_complete'] for t in traces),
        'cases_with_complete_reported_cost_coverage':sum(t['reported_cost_coverage_complete'] for t in traces),
        'cases_with_interrupted_or_unknown_usage':sum(t['interrupted_or_usage_unknown'] for t in traces),
        'known_reported_cost':sum(known_costs) if known_costs and aggregate_costs else None,
        'known_reported_cost_by_provider':{p:sum(t['known_reported_cost'] for t in traces if t['provider_accounting_scope']==p and t['known_reported_cost'] is not None) for p in providers if any(t['provider_accounting_scope']==p and t['known_reported_cost'] is not None for t in traces)},
        'cost_total_is_complete':aggregate_costs and bool(traces) and all(t['reported_cost_coverage_complete'] for t in traces),
        'token_total_is_complete':bool(traces) and all(t['wire_token_coverage_complete'] for t in traces),
        'schema_attempts_without_wire_capture':sum(t['schema_attempts_without_wire_capture'] for t in traces),
        'local_rejections_without_model_dispatch':sum(t['local_rejections_without_model_dispatch'] for t in traces),
        'scope':'Known-only sums with coverage. Do not add logical and wire totals, impute missing charges as zero, convert credits to currency, infer equal compute, or combine judge and detector usage silently.'}
    for section in ('logical_schema_attempts','wire_attempts','first_schema_attempts','schema_repair_attempts','transport_retry_attempts','wire_first_schema_attempts','wire_schema_repair_attempts','wire_unknown_schema_phase'):
        values=[t[section] for t in traces];tokens={};coverage=Counter();missing=Counter()
        for value in values:
            tokens=aggregate_token_usage(tokens,value['known_token_totals'])
            coverage.update(value['attempts_with_known_token_fields']);missing.update(value['attempts_missing_token_fields'])
        costs=[v['known_reported_cost'] for v in values if v['known_reported_cost'] is not None]
        result[section]={'attempts':sum(v['attempts'] for v in values),'known_token_totals':tokens,
            'attempts_with_known_token_fields':dict(coverage),'attempts_missing_token_fields':dict(missing),
            'known_reported_cost':sum(costs) if costs and aggregate_costs else None,
            'attempts_with_reported_cost':sum(v['attempts_with_reported_cost'] for v in values),
            'attempts_without_reported_cost':sum(v['attempts_without_reported_cost'] for v in values)}
    return result


def comparison(results,provider):
    ids=None
    for rows in results.values():
        current={r['scenario_id'] for r in rows}
        if len(current)!=len(rows) or (ids is not None and current!=ids):raise ValueError('Resource comparison requires unique paired planned cases')
        ids=current
    arms={a:summarize(rows,provider) for a,rows in results.items()}
    contrasts={}
    for name in ('baseline','baseline_revise'):
        if name not in arms or 'cyclic' not in arms:continue
        a,b=arms[name],arms['cyclic'];cost_ready=a['cost_total_is_complete'] and b['cost_total_is_complete']
        token_ready=a['token_total_is_complete'] and b['token_total_is_complete']
        contrasts['cyclic_minus_'+name]={
            'complete_reported_cost_difference':b['known_reported_cost']-a['known_reported_cost'] if cost_ready else None,
            'complete_wire_total_token_difference':b['wire_attempts']['known_token_totals'].get('total_tokens',0)-a['wire_attempts']['known_token_totals'].get('total_tokens',0) if token_ready else None,
            'cost_difference_unavailable_due_to_coverage':not cost_ready,'token_difference_unavailable_due_to_coverage':not token_ready}
    return {'version':VERSION,'planned_cases_per_arm':len(ids or []),'arms':arms,'contrasts':contrasts,
            'scope':'Descriptive total resource differences over the same finite planned panel, emitted only with complete paired coverage. Partial known-only sums remain visible by arm. No missing charge imputation, currency conversion, hardware equivalence or detector/judge pooling.'}

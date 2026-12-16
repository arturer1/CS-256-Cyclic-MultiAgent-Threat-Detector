"""Observed route provenance; a requested endpoint is never an observed backend."""
from collections import Counter

VERSION='backend_provenance_v1'


def _text(value):
    return value.strip() if isinstance(value,str) and value.strip() else None


def _identity(body):
    if not isinstance(body,dict):body={}
    error=body.get('error',{})
    metadata=error.get('metadata',{}) if isinstance(error,dict) else {}
    return {'provider':_text(body.get('provider')) or _text(body.get('provider_name')),
            'model':_text(body.get('model')) or _text(body.get('model_name')),
            'system_fingerprint':_text(body.get('system_fingerprint')),
            'error_provider':_text(metadata.get('provider_name')) if isinstance(metadata,dict) else None}


def trace(row,routing=None):
    calls=row.get('calls',[]);events=row.get('http_events',[])
    requests=[e for e in events if e.get('event')=='http_request']
    responses=[e for e in events if e.get('event')=='http_response']
    request_ids=[e.get('http_id') for e in requests if e.get('http_id')]
    response_ids=[e.get('http_id') for e in responses if e.get('http_id')]
    malformed=(len(request_ids)!=len(set(request_ids)) or len(response_ids)!=len(set(response_ids)))
    observed=[]
    for e in responses:
        observed.append({'origin':'wire_response','call_id':e.get('call_id'),'http_id':e.get('http_id'),
                         'status_code':e.get('status_code'),**_identity(e.get('body'))})
    for e in requests:
        if not e.get('http_id') or e['http_id'] not in response_ids:
            observed.append({'origin':'wire_request_without_response','call_id':e.get('call_id'),
                             'http_id':e.get('http_id'),'status_code':None,**_identity({})})
    logical=[]
    for call in calls:
        wire=[e for e in observed if e.get('call_id')==call.get('call_id') and call.get('call_id')]
        meta=_identity(call.get('response_metadata',{}))
        providers={e['provider'] for e in wire if e.get('provider')}
        if meta.get('provider'):providers.add(meta['provider'])
        logical.append({'call_id':call.get('call_id'),'role':call.get('role'),'attempt':call.get('attempt'),
                        'status':call.get('status'),'wire_attempts':len(wire),
                        'reported_providers':sorted(providers),'metadata':meta,
                        'metadata_wire_provider_conflict':bool(meta.get('provider') and any(e.get('provider') and e['provider'].casefold()!=meta['provider'].casefold() for e in wire)),
                        'all_wire_identities_reported':bool(wire) and all(e.get('provider') for e in wire),
                        'local_rejection':call.get('status')=='local_rejection'})
    # Preserve provider labels as reported. No alias-to-quantization inference.
    providers=sorted({e['provider'] for e in observed if e.get('provider')} |
                     {p for c in logical for p in c['reported_providers']})
    normalized={p.casefold() for p in providers}
    dispatched=[c for c in logical if not c['local_rejection']]
    known=(bool(dispatched) and all(c['all_wire_identities_reported'] for c in dispatched)
           and all(e.get('provider') for e in observed)
           and all(e.get('http_id') in request_ids for e in responses))
    conflicts=any(c['metadata_wire_provider_conflict'] for c in logical)
    status=('invalid_trace' if malformed or conflicts else 'unobserved' if not observed and not logical else
            'multiple_reported_providers' if len(normalized)>1 else
            'single_reported_provider' if len(normalized)==1 and known else 'incomplete_identity')
    policies=[]
    for e in requests:
        body=e.get('body')
        policies.append(body.get('provider') if isinstance(body,dict) else '[unreadable]')
    policy_matches=all(p==routing for p in policies) if policies else None
    return {'version':VERSION,'status':status,'reported_providers':providers,
            'wire_requests':len(requests),'wire_responses':len(responses),
            'wire_attempts_without_provider_identity':sum(not e.get('provider') for e in observed),
            'logical_calls':len(logical),'dispatched_logical_calls':len(dispatched),
            'logical_calls_without_wire_capture':sum(not c['wire_attempts'] for c in dispatched),
            'complete_wire_identity_coverage':known and not malformed and not conflicts,
            'observed_request_routing_matches_declared':policy_matches,
            'wire_identities':observed,'logical_identities':logical,
            'reported_models':sorted({e['model'] for e in observed if e.get('model')}),
            'reported_system_fingerprints':sorted({e['system_fingerprint'] for e in observed if e.get('system_fingerprint')}),
            'exact_endpoint_variant_verified':False,
            'scope':'Reported provider/model/fingerprint provenance only. Requested slugs and model name do not verify quantization, weights, hardware or determinism. Error-provider names are not successful serving identities.'}


def summarize(rows,routing=None):
    traces=[trace(r,routing) for r in rows]
    return {'version':VERSION,'planned_cases':len(rows),'declared_routing':routing,
            'case_status_counts':dict(Counter(t['status'] for t in traces)),
            'complete_wire_identity_cases':sum(t['complete_wire_identity_coverage'] for t in traces),
            'request_policy_mismatch_cases':sum(t['observed_request_routing_matches_declared'] is False for t in traces),
            'unverified_request_policy_cases':sum(t['observed_request_routing_matches_declared'] is None for t in traces),
            'wire_response_providers':dict(Counter(e['provider'] or '[unknown]' for t in traces for e in t['wire_identities'] if e['origin']=='wire_response')),
            'error_provider_mentions':dict(Counter(e['error_provider'] for t in traces for e in t['wire_identities'] if e.get('error_provider'))),
            'models_reported':dict(Counter(e['model'] for t in traces for e in t['wire_identities'] if e.get('model'))),
            'wire_requests':sum(t['wire_requests'] for t in traces),
            'wire_responses':sum(t['wire_responses'] for t in traces),
            'wire_attempts_without_provider_identity':sum(t['wire_attempts_without_provider_identity'] for t in traces),
            'logical_calls_without_wire_capture':sum(t['logical_calls_without_wire_capture'] for t in traces),
            'endpoint_variant_or_weights_verified':False,
            'unresolved_identity_policy':'Keep all planned outcomes. Missing backend identity is unknown, never the requested endpoint or proof of equal models.'}


def comparison(results,routing=None):
    """Descriptive, post-route cohorts; they cannot replace the planned effect."""
    from tools.decision_metrics import binary_score
    indexed={arm:{r['scenario_id']:r for r in rows} for arm,rows in results.items()}
    if any(len(indexed[a])!=len(results[a]) for a in indexed):raise ValueError('Duplicate backend comparison cases')
    expected=set(next(iter(indexed.values()))) if indexed else set()
    if any(set(rows)!=expected for rows in indexed.values()):raise ValueError('Backend comparison requires paired planned cases')
    for sid in expected:
        if len({str(rows[sid].get('ground_truth_correlated')) for rows in indexed.values()})!=1:
            raise ValueError('Paired backend ground truth differs')
    traces={a:{sid:trace(r,routing) for sid,r in rows.items()} for a,rows in indexed.items()}
    cohorts={'same_fully_reported_provider':[],'mixed_or_different_providers':[],'incomplete_or_unobserved_identity':[]}
    for sid in sorted(expected):
        values=[t[sid] for t in traces.values()]
        if any(not t['complete_wire_identity_coverage'] for t in values):key='incomplete_or_unobserved_identity'
        elif all(t['status']=='single_reported_provider' for t in values) and len({t['reported_providers'][0].casefold() for t in values})==1:key='same_fully_reported_provider'
        else:key='mixed_or_different_providers'
        cohorts[key].append(sid)
    return {'version':VERSION,'planned_cases_per_arm':len(expected),'arms':{a:summarize(rows,routing) for a,rows in results.items()},
            'cohorts':{name:{'cases':len(ids),'scenario_ids':ids,'all_attempt_association':{
                a:binary_score([rows[sid] for sid in ids],'correlated','ground_truth_correlated') for a,rows in indexed.items()}}
                for name,ids in cohorts.items()},
            'scope':'Descriptive identity-coverage sensitivity on post-routing cohorts, not randomized backend effects, equal compute, a replacement primary endpoint or proof identical weights. Missing identities and failures remain in the complete planned analysis.'}

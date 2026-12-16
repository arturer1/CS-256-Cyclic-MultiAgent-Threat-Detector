"""Separate schema repair, source revision and transport retry diagnostics."""
from collections import Counter,defaultdict

VERSION='output_quality_v1'


def _phase(call):
    if call.get('logical_phase'):return call['logical_phase']
    from tools.revision_control import context
    return 'synthesis' if call.get('role')=='synthesis' else 'revision' if 'revision' in context(call) else 'primary'


def _targets(row,role):
    if role!='synthesis':
        truth=row.get('domain_ground_truth',{}).get(role)
        return {'source_verdict':truth if isinstance(truth,bool) else None}
    from state.label_ontology import EndpointLabel
    targets={}
    for key,legacy in (('threat_activity','ground_truth_malicious'),('threat_association','ground_truth_correlated')):
        label=row.get('evaluation_labels',{}).get('endpoints',{}).get(key)
        if label:
            target=EndpointLabel.model_validate(label).observable_target
            targets[key]=target if target!='out_of_scope' else None
        else:
            truth=row.get(legacy)
            targets[key]=('supported_positive' if truth else 'supported_negative') if isinstance(truth,bool) else None
    return targets


def _predictions(row,role,call):
    targets=_targets(row,role);none={k:None for k in targets}
    if not call or call.get('status')!='success' or call.get('validation',{}).get('valid') is not True:return none
    finding=call.get('parsed_finding')
    result=row.get('result') if isinstance(row.get('result'),dict) else {}
    if (not isinstance(finding,dict) or finding.get('status')=='unavailable'
            or row.get('evidence_access',{}).get('passed') is False or result.get('evidence_access',{}).get('passed') is False):return none
    if role!='synthesis':
        verdict=finding.get('verdict')
        return {'source_verdict':verdict=='malicious' if verdict in ('malicious','benign','suspicious') else None}
    from tools.decision_metrics import ontology_decision
    contract=row.get('evaluation_identity',{}).get('output_contract')
    contract=contract or ('evidence_aware_incident_v1' if 'association_answer' in finding else 'grounded_incident_v1' if 'interactions' in finding else 'incident_v1')
    staged={'result':{'incident':finding,'output_contract':contract},'correlated':finding.get('correlated'),
            'final_detected':finding.get('verdict')=='malicious' if finding.get('verdict')!='unknown' else None}
    return {key:ontology_decision(staged,field).prediction for key,field in
            (('threat_activity','final_detected'),('threat_association','correlated'))}


def _planned(row,arm):
    from tools.communication_protocol import CONTROLLED_REVIEW_VERSION
    if row.get('evaluation_identity',{}).get('comparison_profile')!=CONTROLLED_REVIEW_VERSION:return None
    if arm not in ('baseline','baseline_revise','cyclic'):return None
    available=[d for d,s in row.get('source_status',{}).items() if s!='unavailable']
    slots=[(d,'primary') for d in available]
    if arm!='baseline':slots += [(d,'revision') for d in available]
    if available:slots += [('synthesis','synthesis')]
    return slots


def trace(row,arm=None):
    groups={};fallback={};unverified=0
    for call in row.get('calls',[]):
        role=call.get('role') or 'unknown';phase=_phase(call);slot=(role,phase)
        key=call.get('invocation_id')
        if not key:
            unverified+=1
            if call.get('attempt')==1 or slot not in fallback:fallback[slot]='legacy-'+str(len(groups))
            key=fallback[slot]
        groups.setdefault(key,[]).append(call)
    active=row.get('active_call') or {}
    if active.get('call_id') and not any(c.get('call_id')==active['call_id'] for g in groups.values() for c in g):
        key=active.get('invocation_id') or 'interrupted-'+active['call_id']
        groups.setdefault(key,[]).append({**active,'status':'interrupted'})
    by_slot=defaultdict(list)
    for key,calls in groups.items():by_slot[(calls[0].get('role') or 'unknown',_phase(calls[0]))].append((key,calls))
    planned=_planned(row,arm or row.get('architecture'))
    slots=list(planned) if planned is not None else list(by_slot)
    slots += [s for s in by_slot if s not in slots]
    output=[]
    for role,phase in slots:
        entries=by_slot.get((role,phase),[])
        for index,(key,calls) in enumerate(entries or [(None,[])]):
            numbers=[c.get('attempt') for c in calls]
            coherent=(numbers in ([1],[1,2]) and all(c.get('role')==role and _phase(c)==phase for c in calls)
                      and len({c.get('call_id') for c in calls})==len(calls))
            coherent=coherent and (planned is None or len(entries)==1) and (len(calls)<2 or calls[0].get('status')=='validation_error')
            first=calls[0] if coherent and calls[0].get('attempt')==1 else None
            final=calls[-1] if coherent else None
            valid=lambda c:bool(c and c.get('status')=='success' and c.get('validation',{}).get('valid') is True and isinstance(c.get('parsed_finding'),dict))
            truth=_targets(row,role);a=_predictions(row,role,first);b=_predictions(row,role,final)
            output.append({'invocation_id':key,'role':role,'phase':phase,
                'planned_slot':planned is not None and (role,phase) in planned and index==0,
                'started':bool(calls),'coherent_chain':bool(coherent),'duplicate_slot':planned is not None and len(entries)>1,
                'schema_attempts':len(calls),'attempt_statuses':[c.get('status') for c in calls],
                'first_parse_mode':first.get('validation',{}).get('parse_mode') if first else None,
                'final_parse_mode':final.get('validation',{}).get('parse_mode') if final else None,
                'first_pass_valid':valid(first),'final_schema_valid':valid(final),'repair_attempted':2 in numbers,
                'repair_recovered_validity':not valid(first) and 2 in numbers and valid(final),
                'targets':truth,'first_pass_predictions':a,'final_schema_predictions':b,
                'first_pass_correct':{k:(a[k] is v if isinstance(v,bool) else a[k]==v) if v is not None else None for k,v in truth.items()},
                'final_schema_correct':{k:(b[k] is v if isinstance(v,bool) else b[k]==v) if v is not None else None for k,v in truth.items()}})
    requests=[e for e in row.get('http_events',[]) if e.get('event')=='http_request']
    per_call=Counter(e.get('call_id') for e in requests if e.get('call_id'))
    dispatched=[c for calls in groups.values() for c in calls if c.get('status')!='local_rejection']
    return {'version':VERSION,'planned_slots_known':planned is not None,'planned_invocations':len(planned) if planned is not None else None,
            'observed_invocations':len(groups),'legacy_attempts_with_unverified_grouping':unverified,
            'missing_planned_slots':sum(not e['started'] and e['planned_slot'] for e in output),
            'unexpected_or_duplicate_slots':sum(not e['planned_slot'] or e['duplicate_slot'] for e in output) if planned is not None else None,
            'unavailable_source_skips':sum(s=='unavailable' for s in row.get('source_status',{}).values()),
            'invocations':output,'wire_requests':len(requests),'wire_retries_observed':sum(max(0,n-1) for n in per_call.values()),
            'schema_attempts_without_wire_capture':sum(not per_call.get(c.get('call_id')) for c in dispatched),
            'scope':'Stage-output correctness under declared labels, not a hypothetical full pipeline with repairs disabled. Source self/peer revision is a separate phase. Invalid/missing/interrupted outputs receive no correctness credit; missing source truth is unscored. Transport retry counts require captured wire events.'}


def summarize(rows,arm=None):
    traces=[trace(r,arm) for r in rows];groups=defaultdict(list)
    for t in traces:
        for inv in t['invocations']:
            if not t['planned_slots_known'] or inv['planned_slot']:groups[inv['role']+':'+inv['phase']].append(inv)
    metrics={}
    pct=lambda n,d:100*n/d if d else None
    for name,invocations in groups.items():
        endpoints={}
        for key in {k for inv in invocations for k in inv['targets']}:
            known=[inv for inv in invocations if inv['targets'].get(key) is not None]
            endpoints[key]={'known_label_invocations':len(known),'unknown_or_unscored_labels':len(invocations)-len(known),
                'first_pass_correct':sum(inv['first_pass_correct'].get(key) is True for inv in known),
                'final_schema_correct':sum(inv['final_schema_correct'].get(key) is True for inv in known),
                'first_pass_accuracy_all_planned_labelled_percent':pct(sum(inv['first_pass_correct'].get(key) is True for inv in known),len(known)),
                'after_schema_accuracy_all_planned_labelled_percent':pct(sum(inv['final_schema_correct'].get(key) is True for inv in known),len(known)),
                'repaired_correct':sum(inv['repair_recovered_validity'] and inv['final_schema_correct'].get(key) is True for inv in known)}
        metrics[name]={'invocations_including_missing_planned':len(invocations),'started':sum(i['started'] for i in invocations),
            'first_pass_valid':sum(i['first_pass_valid'] for i in invocations),'final_schema_valid':sum(i['final_schema_valid'] for i in invocations),
            'repair_attempted':sum(i['repair_attempted'] for i in invocations),'repair_recovered_validity':sum(i['repair_recovered_validity'] for i in invocations),
            'first_pass_validity_percent':pct(sum(i['first_pass_valid'] for i in invocations),len(invocations)),
            'first_pass_parse_modes':dict(Counter(i['first_parse_mode'] or '[not_validated]' for i in invocations)),
            'correctness':endpoints}
    return {'version':VERSION,'planned_cases':len(rows),'cases_with_known_planned_slots':sum(t['planned_slots_known'] for t in traces),
            'cases_without_any_observed_invocation':sum(t['observed_invocations']==0 for t in traces),
            'missing_planned_slots':sum(t['missing_planned_slots'] for t in traces),
            'unavailable_source_skips':sum(t['unavailable_source_skips'] for t in traces),
            'unexpected_or_duplicate_slots':sum(t['unexpected_or_duplicate_slots'] or 0 for t in traces),
            'denominator_scope':'Declared planned role/phase slots including not-started work; histories without a fixed controlled profile are observed-invocation-only diagnostics.',
            'legacy_attempts_with_unverified_grouping':sum(t['legacy_attempts_with_unverified_grouping'] for t in traces),
            'wire_requests':sum(t['wire_requests'] for t in traces),'wire_retries_observed':sum(t['wire_retries_observed'] for t in traces),
            'schema_attempts_without_wire_capture':sum(t['schema_attempts_without_wire_capture'] for t in traces),
            'by_role_phase':metrics,'scope':traces[0]['scope'] if traces else 'No planned cases.'}


def comparison(results):
    indexed={arm:{r['scenario_id']:r for r in rows} for arm,rows in results.items()}
    ids=set(next(iter(indexed.values()))) if indexed else set()
    if any(len(indexed[a])!=len(results[a]) or set(indexed[a])!=ids for a in indexed):
        raise ValueError('Output-quality comparison requires identical unique planned cases')
    traces={a:{sid:trace(r,a) for sid,r in rows.items()} for a,rows in indexed.items()}
    contrasts={}
    for comparator in ('baseline','baseline_revise'):
        if comparator not in indexed or 'cyclic' not in indexed:continue
        outcomes={}
        for endpoint in ('threat_activity','threat_association'):
            for stage in ('first_pass_correct','final_schema_correct'):
                values=[]
                for sid in sorted(ids):
                    left=_targets(indexed[comparator][sid],'synthesis').get(endpoint)
                    right=_targets(indexed['cyclic'][sid],'synthesis').get(endpoint)
                    if left!=right:raise ValueError('Paired output-quality target differs')
                    if left is None:continue
                    scores=[]
                    for a in (comparator,'cyclic'):
                        inv=[i for i in traces[a][sid]['invocations'] if i['role']=='synthesis']
                        scores.append(len(inv)==1 and inv[0][stage].get(endpoint) is True)
                    values.append(scores)
                outcomes[endpoint+':'+stage]={'planned_pairs':len(ids),'labelled_pairs':len(values),'unscored_pairs':len(ids)-len(values),
                    'both_correct':sum(a and b for a,b in values),'comparator_only_correct':sum(a and not b for a,b in values),
                    'cyclic_only_correct':sum(b and not a for a,b in values),'neither_correct':sum(not a and not b for a,b in values),
                    'cyclic_minus_comparator_case_accuracy_points':100*sum(int(b)-int(a) for a,b in values)/len(values) if values else None}
        contrasts['cyclic_minus_'+comparator]=outcomes
    return {'version':VERSION,'planned_cases_per_arm':len(ids),'arms':{a:summarize(rows,a) for a,rows in results.items()},
            'paired_synthesis_output_quality':contrasts,
            'scope':'Descriptive stage-output reliability on every planned case, not an end-to-end no-repair counterfactual or replacement family-weighted primary effect. Semantic specialist revision and schema-format repair remain distinct. Missing/invalid stage outputs get no correctness credit; unavailable source skips and absent labels stay explicit.'}

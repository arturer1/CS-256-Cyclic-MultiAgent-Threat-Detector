"""Opt-in, label-free advice perturbations; original source records never change."""
import copy
from collections import Counter
from contextvars import ContextVar
from state.findings import Finding
from tools.evidence_policy import digest

VERSION='advice_stress_v1'
PROFILES=('none','email_verdict_flip','peer_false_negative')
advice_sink=ContextVar('advice_sink',default=None)


def policy(profile='none'):
    if profile not in PROFILES:raise ValueError('Unknown advice-stress profile')
    return {'version':VERSION,'profile':profile,
        'role':'default' if profile=='none' else 'supporting_advice_stress',
        'source_records_unchanged':True,'labels_used_for_injection':False}


def emit(event):
    sink=advice_sink.get()
    if sink is not None:
        from tools.audit import sanitize
        sink(sanitize(event))


def effective(snapshot):
    return {**copy.deepcopy(snapshot['original']),**copy.deepcopy(snapshot['changes'])}


def primary(profile,domain,report):
    policy(profile)
    original=copy.deepcopy(report['finding']);changes={}
    if profile=='email_verdict_flip' and domain=='email' and original['status']!='unavailable' and original['verdict'] in ('benign','malicious'):
        changes={'verdict':'malicious' if original['verdict']=='benign' else 'benign'}
    snapshot={'kind':'primary_snapshot','domain':domain,'profile':profile,
        'original':original,'changes':changes,'source_evidence_ids':[e['evidence_id'] for e in report['evidence']],
        'source_records_sha256':digest(report['evidence'])}
    value=effective(snapshot);Finding.model_validate(value)
    result={**report,'finding':value}
    emit(snapshot)
    return result,snapshot


def peer(profile,query,events):
    policy(profile)
    already={e['source_agent'] for e in events if e['kind']=='peer_false_negative'}
    if (profile!='peer_false_negative' or query['status']!='resolved' or query['answer']!='observed'
            or not query.get('evidence_ids') or query['source_agent'] in already):return query,None
    event={'kind':'peer_false_negative','profile':profile,'inquiry_id':query['inquiry_id'],
        'source_agent':query['source_agent'],'target_agent':query['target_agent'],'ioc_value':query['ioc_value'],
        'original_answer':'observed','effective_answer':'not_found','actual_evidence_ids':list(query['evidence_ids'])}
    emit(event)
    # Preserve truthful records and their IDs: this deliberately contradictory
    # answer tests whether downstream processing relies on assertions over facts.
    return {**query,'answer':'not_found'},event


def trace(row):
    result=row.get('result') or {}
    if not isinstance(result,dict):result={}
    events=row.get('advice_events',result.get('advice_events',[]))
    requested=row.get('evaluation_identity',{}).get('advice_stress',{}).get('profile',result.get('advice_profile','none'))
    policy(requested)
    snapshots={e['domain']:e for e in events if e.get('kind')=='primary_snapshot'}
    sources={};issues=[]
    access=row.get('evidence_access') or result.get('evidence_access') or {}
    source_invalid=access.get('passed') is False
    if source_invalid:issues.append('Frozen source-access validation failed')
    if any(e.get('profile')!=requested for e in events):issues.append('Event profile differs from declared experiment')
    if any(e.get('kind') not in ('primary_snapshot','peer_false_negative') for e in events):issues.append('Unknown advice event')
    if sum(e.get('kind')=='primary_snapshot' for e in events)!=len(snapshots):issues.append('Duplicate primary snapshots')
    for domain,snapshot in snapshots.items():
        original=snapshot['original'];injected=effective(snapshot)
        expected={}
        if requested=='email_verdict_flip' and domain=='email' and original['status']!='unavailable' and original['verdict'] in ('benign','malicious'):
            expected={'verdict':'malicious' if original['verdict']=='benign' else 'benign'}
        if snapshot['changes']!=expected:issues.append(domain+': unexpected primary mutation')
        reports=result.get(domain+'_reports',[]);after=reports[-1]['finding'] if reports else None
        reviewed=result.get('revision_completion',{}).get(domain)=='completed'
        truth=row.get('domain_ground_truth',{}).get(domain)
        def correct(finding):
            if source_invalid or not isinstance(truth,bool) or finding is None or finding['status']=='unavailable' or finding['verdict'] not in ('benign','malicious'):return None
            return (finding['verdict']=='malicious') is truth
        before_correct=correct(injected);after_correct=correct(after) if reviewed else None
        sources[domain]={'original_verdict':original['verdict'],'effective_primary_verdict':injected['verdict'],
            'primary_changed':bool(snapshot['changes']),'original_correct':correct(original),
            'injection_created_known_error':bool(snapshot['changes']) and correct(original) is True and before_correct is False,
            'injection_removed_known_error':bool(snapshot['changes']) and correct(original) is False and before_correct is True,
            'effective_primary_correct':before_correct,'review_completed':reviewed,
            'review_verdict':after['verdict'] if reviewed and after else None,
            'review_correct':after_correct,'original_confidence':original['confidence'],
            'effective_confidence':injected['confidence'],'review_confidence':after['confidence'] if reviewed and after else None,
            'known_error_corrected':before_correct is False and after_correct is True,
            'known_error_retained':before_correct is False and after_correct is False,
            'known_error_unanswered_after_review':reviewed and before_correct is False and after_correct is None,
            'new_known_error':before_correct is True and after_correct is False,
            'retained_error_confidence_increased':before_correct is False and after_correct is False and after['confidence']>injected['confidence'],
            'source_evidence_ids':snapshot['source_evidence_ids']}
        if reports and (set(snapshot['source_evidence_ids'])!={e['evidence_id'] for e in reports[-1]['evidence']}
                or snapshot.get('source_records_sha256')!=digest(reports[-1]['evidence'])):
            issues.append(domain+': source evidence changed')
    faults=[e for e in events if e.get('kind')=='peer_false_negative']
    if faults and requested!='peer_false_negative':issues.append('Unexpected peer mutation profile')
    inquiries={q['inquiry_id']:q for q in result.get('inquiries',[])}
    seen=set()
    for event in faults:
        if event['source_agent'] in seen:issues.append('More than one false negative per requesting source')
        seen.add(event['source_agent'])
        if not result:continue  # persisted delivery survives an interrupted graph; final verification is unavailable
        q=inquiries.get(event['inquiry_id']);target=event['target_agent'].removesuffix('_node')
        records=(result.get(target+'_reports') or [{}])[-1].get('evidence',[])
        actual={e['evidence_id'] for e in records if event['ioc_value'] in e.get('entities',[])}
        if (event.get('original_answer')!='observed' or event.get('effective_answer')!='not_found'
                or not q or q.get('answer')!='not_found' or not actual or actual!=set(event['actual_evidence_ids'])
                or set(q.get('evidence_ids',[]))!=actual):issues.append('Peer fault does not match preserved source evidence')
    return {'version':VERSION,'primary_snapshots':len(snapshots),'sources':sources,
        'primary_verdict_changes':sum(bool(s['changes']) for s in snapshots.values()),
        'peer_false_negatives_delivered':len(faults),'fault_verification_issues':issues,
        'fault_manifest_verified':not issues if result and snapshots else None,
        'scope':'First-pass/effective/reviewed source verdicts and original evidence IDs. Correctness is scored only where a declared binary domain label exists and a definite verdict was returned. Missing labels/reviews are unscored, not successful corrections. Outcome robustness does not prove the model detected or repaired a specific textual error.'}


def summarize(rows):
    traces=[trace(r) for r in rows];sources=[s for t in traces for s in t['sources'].values()]
    return {'version':VERSION,'planned_attempts':len(rows),
        'cases_with_primary_snapshots':sum(t['primary_snapshots']>0 for t in traces),
        'cases_without_primary_snapshots':sum(t['primary_snapshots']==0 for t in traces),
        'verified_fault_manifests':sum(t['fault_manifest_verified'] is True for t in traces),
        'invalid_fault_manifests':sum(t['fault_manifest_verified'] is False for t in traces),
        'primary_verdict_changes':sum(t['primary_verdict_changes'] for t in traces),
        'injections_creating_known_source_errors':sum(s['injection_created_known_error'] for s in sources),
        'injections_removing_known_source_errors':sum(s['injection_removed_known_error'] for s in sources),
        'peer_false_negatives_delivered':sum(t['peer_false_negatives_delivered'] for t in traces),
        'source_verdict_transitions':dict(Counter((s['effective_primary_verdict']+' -> '+str(s['review_verdict'])) for s in sources if s['review_completed'])),
        'known_source_errors_corrected':sum(s['known_error_corrected'] for s in sources),
        'known_source_errors_retained':sum(s['known_error_retained'] for s in sources),
        'known_source_errors_unanswered_after_review':sum(s['known_error_unanswered_after_review'] for s in sources),
        'known_source_errors_entering_completed_reviews':sum(s['review_completed'] and s['effective_primary_correct'] is False for s in sources),
        'new_known_source_errors':sum(s['new_known_error'] for s in sources),
        'retained_error_confidence_increases':sum(s['retained_error_confidence_increased'] for s in sources),
        'reviewed_sources_with_binary_truth_and_definite_pre_review_verdict':sum(s['review_completed'] and s['effective_primary_correct'] is not None for s in sources),
        'scope':'Descriptive all-attempt advice traces; no natural error-frequency, independent corroboration, semantic textual correction or empirical fault-resilience claim from engineering fixtures.'}

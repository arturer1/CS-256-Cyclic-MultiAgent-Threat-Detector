"""Shared all-attempt binary denominators and distinct execution/answer states."""
from collections import Counter
from state.findings import Incident
from state.label_ontology import EvaluationDecision

VERSION='all_attempt_decisions_v3'


def execution_failure(row):
    """Common eligibility for binary, ontology and exact-interaction scores."""
    result=row.get('result')
    if result is not None and not isinstance(result,dict):
        return {'prediction':None,'state':'invalid_output','execution':'error'}
    result=result or {}
    if ((row.get('evidence_access') or {}).get('passed') is False or
        (result.get('evidence_access') or {}).get('passed') is False):
        return {'prediction':None,'state':'invalid_source_access','execution':'error'}
    if row.get('attempt_state')=='interrupted':
        return {'prediction':None,'state':'interrupted','execution':'error'}
    if row.get('attempt_state') in ('planned','running'):
        return {'prediction':None,'state':'unfinished','execution':'error'}
    return None


def decision(row, field):
    """Describe the scored endpoint without turning an absence into a negative."""
    value=row.get(field)
    result=row.get('result') or {}
    failure=execution_failure(row)
    if failure:return failure
    if not isinstance(result,dict):return {'prediction':None,'state':'invalid_output','execution':'error'}
    incident=None
    if field in ('final_detected','correlated') and ('incident' in result or
        result.get('output_contract') in ('grounded_incident_v1','evidence_aware_incident_v1')):
        if not isinstance(result.get('incident'),dict):return {'prediction':None,'state':'invalid_output','execution':'error'}
        aware=result.get('output_contract')=='evidence_aware_incident_v1'
        try:
            if aware:
                from state.interactions import EvidenceAwareIncident
                incident=EvidenceAwareIncident.model_validate(result['incident'])
            elif result.get('output_contract')=='grounded_incident_v1':
                from state.interactions import GroundedIncident
                incident=GroundedIncident.model_validate(result['incident'])
            else:incident=Incident.model_validate({k:v for k,v in result['incident'].items() if k!='interactions'})
        except (ValueError,TypeError):
            return {'prediction':None,'state':'invalid_output','execution':'error'}
        if incident.status=='unavailable':
            return {'prediction':None,'state':'unavailable','execution':'error'}
        if field=='correlated' and aware:
            if incident.association_answer=='insufficient_evidence':
                return {'prediction':None,'state':'abstention_unknown','execution':'partial' if incident.status=='partial' else 'complete'}
            canonical=incident.association_answer=='supported_positive'
        elif incident.verdict=='unknown':
            return {'prediction':None,'state':'abstention_unknown','execution':'partial' if incident.status=='partial' else 'complete'}
        else:canonical=incident.correlated if field=='correlated' else incident.verdict=='malicious'
        # Cache disagreement is a saved-data fault, not a model correction or
        # an opportunity to select whichever representation scores better.
        if field in row and (type(value) is not bool or value is not canonical):
            return {'prediction':None,'state':'inconsistent_prediction','execution':'error'}
        value=canonical
    if isinstance(value,bool):
        state='affirmative' if value else 'negative'
        if field!='correlated' and incident and incident.verdict=='suspicious':state='suspicious_no_confirmed_detection'
        partial=bool(result.get('investigation_limits')) or (incident is not None and incident.status=='partial')
        partial=partial or any(v in ('partial','unavailable') for v in row.get('source_status',{}).values())
        return {'prediction':value,'state':state,'execution':'partial' if partial else 'complete'}
    return {'prediction':None,'state':'execution_error' if row.get('errors') else 'missing_or_abstained', 'execution':'error'}


def ontology_decision(row, field):
    item=decision(row,field)
    prediction=('supported_positive' if item['prediction'] else 'supported_negative') if isinstance(item['prediction'],bool) else (
        'insufficient_evidence' if item['state']=='abstention_unknown' else None)
    return EvaluationDecision(prediction=prediction,execution=item['execution'])


def binary_score(rows, prediction, truth):
    pairs=[(r,decision(r,prediction)) for r in rows]
    known=[(r,d) for r,d in pairs if isinstance(r.get(truth),bool)]
    answered=[(r,d) for r,d in known if isinstance(d['prediction'],bool)]
    pos=sum(r[truth] for r,_ in known);neg=len(known)-pos
    tp=sum(d['prediction'] is True and r[truth] for r,d in answered)
    tn=sum(d['prediction'] is False and not r[truth] for r,d in answered)
    fp=sum(d['prediction'] is True and not r[truth] for r,d in answered)
    fn=sum(d['prediction'] is False and r[truth] for r,d in answered)
    pct=lambda a,b:100*a/b if b else None
    p,n=pct(tp,pos),pct(tn,neg)
    return {'policy_version':VERSION,'attempted':len(rows),'known_truth':len(known),'unknown_truth':len(rows)-len(known),
        'positive_truth':pos,'negative_truth':neg,'answered':len(answered),'unanswered':len(known)-len(answered),
        'correct':tp+tn,'tp':tp,'tn':tn,'fp':fp,'fn':fn,
        'coverage_percent':pct(len(answered),len(known)),
        'accuracy_all_attempts_percent':pct(tp+tn,len(known)),
        'accuracy_answered_only_percent':pct(tp+tn,len(answered)),
        'balanced_accuracy_all_attempts_percent':(p+n)/2 if p is not None and n is not None else None,
        'positive_class_correct_percent':p,'negative_class_correct_percent':n,
        'precision_answered_predictions_percent':pct(tp,tp+fp),'recall_all_attempts_percent':p,
        'false_positive_rate_all_known_negatives_percent':pct(fp,neg),
        'false_link_rate_all_known_negatives_percent':pct(fp,neg) if prediction=='correlated' else None,
        'correct_rejection_rate_all_known_negatives_percent':n,
        'unanswered_positive_truth':sum(d['prediction'] is None and r[truth] for r,d in known),
        'unanswered_negative_truth':sum(d['prediction'] is None and not r[truth] for r,d in known),
        'decision_states':dict(Counter(d['state'] for _,d in pairs)),
        'execution_states':dict(Counter(d['execution'] for _,d in pairs)),
        'failure_policy':'Unanswered known truth is incorrect in all-attempt scores, never a negative prediction. Unknown truth excluded from binary denominator. Answered-only scores are conditional.'}

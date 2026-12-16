"""Explicit endpoint denominators for the shared private label contract."""
from collections import Counter
from state.label_ontology import (ENDPOINTS, EndpointLabel, EvaluationDecision,
                                  EvaluationLabels, legacy_decision)


def endpoint_metrics(labels, decisions):
    if len(labels) != len(decisions):
        raise ValueError('One decision (including failed/missing) is required per planned label')
    labels = [EndpointLabel.model_validate(x) for x in labels]
    decisions = [EvaluationDecision.model_validate(x) for x in decisions]
    pairs = list(zip(labels, decisions))
    scoped = [(l, d) for l, d in pairs if l.answerability != 'out_of_scope']
    determinate = [(l, d) for l, d in scoped if l.observable_target in ('supported_positive', 'supported_negative')]
    answered = lambda d: d.execution in ('complete', 'partial') and d.prediction is not None
    correct = lambda l, d: answered(d) and d.prediction == l.observable_target
    pct = lambda n, total: 100*n/total if total else None
    class_rates = {}
    for cls in ('supported_positive', 'supported_negative'):
        group = [(l,d) for l,d in determinate if l.observable_target == cls]
        class_rates[cls] = pct(sum(correct(l,d) for l,d in group), len(group))
    state_rates={}
    for cls in ('supported_positive','supported_negative','insufficient_evidence'):
        group=[(l,d) for l,d in scoped if l.observable_target==cls]
        state_rates[cls]=pct(sum(correct(l,d) for l,d in group),len(group))
    present=[v for v in state_rates.values() if v is not None]
    return {'planned':len(pairs), 'in_scope':len(scoped), 'answerable_binary':len(determinate),
            'truth_states':dict(Counter(l.truth for l in labels)),
            'observable_targets':dict(Counter(l.observable_target for l in labels)),
            'execution_states':dict(Counter(d.execution for d in decisions)),
            'status':'scored' if scoped else 'not_assessed_out_of_scope',
            'coverage_in_scope_percent':pct(sum(answered(d) for _,d in scoped),len(scoped)),
            'operational_exact_state_accuracy_all_in_scope_percent':pct(sum(correct(l,d) for l,d in scoped),len(scoped)),
            'binary_accuracy_all_answerable_attempts_percent':pct(sum(correct(l,d) for l,d in determinate),len(determinate)),
            'binary_balanced_accuracy_percent':sum(class_rates.values())/2 if all(v is not None for v in class_rates.values()) else None,
            'class_correct_percent':class_rates,
            'state_correct_percent':state_rates,
            'macro_state_accuracy_percent':sum(present)/len(present) if present else None,
            'correct_insufficient_evidence_percent':state_rates['insufficient_evidence'],
            'over_abstention_on_answerable_cases':sum(answered(d) and d.prediction=='insufficient_evidence' for _,d in determinate),
            'failed_in_scope_cases':sum(d.execution=='error' for _,d in scoped),
            'insufficient_evidence_cases':sum(l.observable_target=='insufficient_evidence' for l,_ in scoped),
            'unsupported_definite_answers':sum(l.observable_target=='insufficient_evidence' and answered(d) and
                                             d.prediction in ('supported_positive','supported_negative') for l,d in scoped),
            'out_of_scope_not_counted_correct':sum(l.answerability=='out_of_scope' for l in labels),
            'policy':'Execution failure earns no correctness credit. In-scope uncertainty is separate from binary accuracy. Out-of-scope targets are not free correct negatives.'}


def controlled_metrics(rows):
    from tools.decision_metrics import ontology_decision
    labels = [EvaluationLabels.model_validate(r['evaluation_labels']) for r in rows]
    fields = {'threat_activity':'final_detected', 'threat_association':'correlated'}
    return {name:endpoint_metrics([l.endpoints[name] for l in labels],
                [ontology_decision(r,fields[name]) if name in fields else
                 EvaluationDecision(prediction=None,execution='not_requested') for r in rows])
            for name in ENDPOINTS}

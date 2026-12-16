import copy
import unittest

from state.label_ontology import (ENDPOINTS, EndpointLabel, EvaluationDecision,
                                  EvaluationLabels, controlled_labels, legacy_decision)
from tools.ontology_metrics import endpoint_metrics


def label(truth, answerability='answerable'):
    return EndpointLabel(truth=truth, answerability=answerability,
                         reason='Reviewed test specification', policy='test_policy')


class LabelOntologyTests(unittest.TestCase):
    def test_insufficient_truth_cannot_be_negative_or_claim_answerability(self):
        with self.assertRaises(ValueError):
            label('insufficient_evidence')
        with self.assertRaises(ValueError):
            label('out_of_scope', 'unanswerable')
        latent = label('supported_positive', 'unanswerable')
        self.assertEqual(latent.observable_target, 'insufficient_evidence')
        self.assertIsNone(legacy_decision(None).prediction)
        self.assertEqual(legacy_decision(None).execution, 'error')

    def test_positive_negative_uncertain_and_excluded_have_distinct_denominators(self):
        labels = [label('supported_positive'), label('supported_negative'),
                  label('insufficient_evidence', 'unanswerable'),
                  label('out_of_scope', 'out_of_scope')]
        decisions = [EvaluationDecision(prediction=t, execution='complete')
                     for t in ('supported_positive','supported_negative','insufficient_evidence','supported_negative')]
        scored = endpoint_metrics(labels, decisions)
        self.assertEqual(scored['planned'], 4)
        self.assertEqual(scored['in_scope'], 3)
        self.assertEqual(scored['answerable_binary'], 2)
        self.assertEqual(scored['binary_balanced_accuracy_percent'], 100)
        self.assertEqual(scored['operational_exact_state_accuracy_all_in_scope_percent'], 100)
        self.assertEqual(scored['out_of_scope_not_counted_correct'], 1)
        decisions[2] = legacy_decision(False)
        self.assertEqual(endpoint_metrics(labels,decisions)['unsupported_definite_answers'], 1)

    def test_failures_do_not_receive_abstention_credit_and_latent_truth_is_not_leaked(self):
        hidden = label('supported_positive','unanswerable')
        unknown = EvaluationDecision(prediction='insufficient_evidence', execution='complete')
        self.assertEqual(endpoint_metrics([hidden],[unknown])['operational_exact_state_accuracy_all_in_scope_percent'],100)
        score = endpoint_metrics([hidden],[legacy_decision(None)])
        self.assertEqual(score['operational_exact_state_accuracy_all_in_scope_percent'],0)
        self.assertIsNone(score['binary_accuracy_all_answerable_attempts_percent'])
        self.assertEqual(score['coverage_in_scope_percent'],0)
        with self.assertRaises(ValueError):
            EvaluationDecision(prediction='insufficient_evidence',execution='error')
        with self.assertRaises(ValueError):
            endpoint_metrics([hidden],[])

    def test_all_excluded_is_not_a_perfect_score(self):
        score = endpoint_metrics([label('out_of_scope','out_of_scope')],
            [EvaluationDecision(prediction=None,execution='not_requested')])
        self.assertEqual(score['status'],'not_assessed_out_of_scope')
        self.assertIsNone(score['operational_exact_state_accuracy_all_in_scope_percent'])

    def test_compatibility_adapter_has_no_independent_label_claim_or_incomplete_default(self):
        case={'schema_version':6,'ground_truth_malicious':True,'ground_truth_correlated':False}
        prepared={d:{'structured_data':{'status':'complete'}} for d in ('email','log','ip')}
        original=copy.deepcopy((case,prepared))
        result=controlled_labels(case,prepared)
        self.assertEqual(set(result.endpoints),set(ENDPOINTS))
        self.assertEqual(result.endpoints['threat_association'].truth,'supported_negative')
        self.assertEqual(result.endpoints['causation'].truth,'out_of_scope')
        self.assertEqual((case,prepared),original)
        prepared['ip']['structured_data']['status']='unavailable'
        with self.assertRaisesRegex(ValueError,'explicit truth/answerability'):
            controlled_labels(case,prepared)
        raw=result.model_dump();raw['endpoints'].pop('causation')
        with self.assertRaises(ValueError):
            EvaluationLabels.model_validate(raw)

import copy
import unittest
from tools.decision_metrics import binary_score, decision, ontology_decision


def row(truth=False,prediction=False,verdict='benign',status='complete'):
    return {'truth':truth,'final_detected':prediction,'correlated':prediction,
        'result':{'incident':{'verdict':verdict,'status':status,'severity':'low','confidence':.5,
            'summary':'Test observation','evidence_ids':['source'],'recommendations':[],
            'correlated':False,'correlation_confidence':.5,'relationship_ids':[],'hypotheses':[]}}}


class DecisionMetricsTests(unittest.TestCase):
    def test_errors_unknown_suspicious_and_partial_have_distinct_states_and_denominators(self):
        rows=[row(),row(True,True,'malicious'),row(False,False,'suspicious'),
              row(False,None,'unknown'),row(False,None,status='unavailable'),
              {'truth':True,'errors':['HTTP failure']},row(True,True,'malicious','partial'),
              {'truth':False,'attempt_state':'interrupted'},row(None,False)]
        score=binary_score(rows,'final_detected','truth')
        self.assertEqual((score['attempted'],score['known_truth'],score['answered'],score['correct']),(9,8,4,4))
        self.assertEqual(score['accuracy_answered_only_percent'],100)
        self.assertEqual(score['accuracy_all_attempts_percent'],50)
        self.assertEqual((score['unanswered_negative_truth'],score['unanswered_positive_truth']),(3,1))
        for state in ('suspicious_no_confirmed_detection','abstention_unknown','unavailable','execution_error','interrupted'):
            self.assertEqual(score['decision_states'][state],1)
        self.assertEqual(score['execution_states']['partial'],1)

    def test_intentional_unknown_can_answer_uncertainty_but_error_cannot(self):
        self.assertEqual(ontology_decision(row(None,None,'unknown'),'final_detected').prediction,'insufficient_evidence')
        self.assertIsNone(ontology_decision({'errors':['bad JSON']},'final_detected').prediction)
        self.assertEqual(decision(row(False,False,'unknown'),'correlated')['state'],'abstention_unknown')
        self.assertIsNone(decision(row(False,False,'unknown'),'correlated')['prediction'])

    def test_malformed_or_interrupted_output_is_not_a_negative_or_empty_graph_success(self):
        for result in ({'incident':'invalid'},'invalid',{'incident':{'verdict':'benign'}}):
            score=binary_score([{'truth':False,'final_detected':False,'result':result}],'final_detected','truth')
            self.assertEqual(score['correct'],0)
            self.assertEqual(score['decision_states'],{'invalid_output':1})
        item=row();item['attempt_state']='interrupted'
        self.assertEqual(binary_score([item],'final_detected','truth')['correct'],0)

    def test_single_class_empty_and_unknown_truth_do_not_invent_balanced_accuracy(self):
        self.assertIsNone(binary_score([row()],'final_detected','truth')['balanced_accuracy_all_attempts_percent'])
        self.assertIsNone(binary_score([],'final_detected','truth')['accuracy_all_attempts_percent'])
        score=binary_score([row(None)],'final_detected','truth')
        self.assertEqual(score['known_truth'],0)
        self.assertIsNone(score['accuracy_all_attempts_percent'])

    def test_references_and_agents_share_the_same_binary_denominators(self):
        from tools.reference_baselines import score
        from tools.architecture_metrics import endpoint
        rows=[{'truth':False,'correlated':None},{'truth':False,'correlated':True},{'truth':True,'correlated':True}]
        expected=binary_score(rows,'correlated','truth')
        reference=score(rows,'correlated','truth')
        reference.pop('status')
        self.assertEqual(reference,expected)
        self.assertEqual(endpoint(rows,'correlated','truth'),expected)


if __name__=='__main__':unittest.main()

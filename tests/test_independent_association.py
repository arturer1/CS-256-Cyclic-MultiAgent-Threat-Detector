import copy,json,unittest
from types import SimpleNamespace
from pydantic import ValidationError
from state.interactions import EvidenceAwareIncident,GroundedIncident,validate_interactions
from tools.task_interface import repair_feedback
from tools.structured_llm import invoke_validated
from tools.evaluation import parse_correlation_decision,parse_final_decision
from tools.decision_metrics import decision,binary_score
from tools.link_evaluation import score_links


def incident(answer='supported_negative',verdict='unknown'):
    positive=answer=='supported_positive'
    link={'hostname':'example.test','destination_ip':'198.51.100.1','user_id':'u',
          'path':'/x','log_evidence_id':'l','evidence_ids':['e','l','i']}
    return {'status':'complete','verdict':verdict,'severity':'low','confidence':.5,
        'summary':'Local contract fixture.','evidence_ids':['e','l','i'],'recommendations':[],
        'correlated':positive,'correlation_confidence':.5,'relationship_ids':[],'hypotheses':[],
        'interactions':[link] if positive else [],'association_answer':answer,
        'association_reason':'Original sources support this stated association assessment.'}


class IndependentAssociationTests(unittest.TestCase):
    def test_definite_association_survives_unknown_activity_both_directions(self):
        for answer,expected in [('supported_positive',True),('supported_negative',False)]:
            value=incident(answer)
            result={'output_contract':'evidence_aware_incident_v1','incident':value}
            self.assertIs(parse_correlation_decision(result),expected)
            with self.assertRaisesRegex(ValueError,'unknown activity'):parse_final_decision(result)
            row={'result':result,'correlated':expected,'ground_truth_correlated':expected,'final_detected':None}
            self.assertIs(decision(row,'correlated')['prediction'],expected)
            self.assertIsNone(decision(row,'final_detected')['prediction'])
            self.assertEqual(100,binary_score([row],'correlated','ground_truth_correlated')['accuracy_all_attempts_percent'])
            gold={'cases':{'case':{'links':value['interactions'],'available_evidence_ids':['e','l','i']}}}
            links=score_links([dict(row,scenario_id='case')],gold,['case'])
            self.assertEqual(100,links['grounded_exact_link_set_accuracy_all_attempts_percent'])

    def test_explicit_uncertainty_stays_unanswered_on_binary_tasks_and_activity_survives(self):
        result={'output_contract':'evidence_aware_incident_v1','incident':incident('insufficient_evidence','malicious')}
        self.assertIsNone(parse_correlation_decision(result));self.assertTrue(parse_final_decision(result))
        row={'result':result,'correlated':False,'final_detected':True,'ground_truth_correlated':False}
        self.assertIsNone(decision(row,'correlated')['prediction'])
        score=binary_score([row],'correlated','ground_truth_correlated')
        self.assertEqual((0,1,0),(score['correct'],score['unanswered'],score['tn']))

    def test_legacy_false_is_not_reinterpreted_and_missing_explicit_answer_fails(self):
        value=incident();value.pop('association_answer');value.pop('association_reason')
        with self.assertRaises(ValidationError):EvidenceAwareIncident.model_validate(value)
        GroundedIncident.model_validate(value)
        old={'output_contract':'grounded_incident_v1','incident':value}
        self.assertIsNone(decision({'result':old,'correlated':False},'correlated')['prediction'])
        with self.assertRaisesRegex(ValueError,'unknown activity'):parse_correlation_decision(old)

    def test_root_constraint_feedback_keeps_reason_without_input_or_context(self):
        value=incident('supported_positive');value['correlated']=False
        value['summary']='PRIVATE_INPUT_SENTINEL_DO_NOT_ECHO'
        with self.assertRaises(ValidationError) as caught:EvidenceAwareIncident.model_validate(value)
        text=repair_feedback(caught.exception,{})
        self.assertIn('Positive correlation needs interactions; negative correlation has none',text)
        self.assertIn('"field":[]',text)
        self.assertNotIn('PRIVATE_INPUT_SENTINEL_DO_NOT_ECHO',text)
        self.assertNotIn('input_value',text);self.assertNotIn('ctx',text)

    def test_repair_explains_constraint_and_preserves_supported_activity(self):
        initial=incident('supported_positive','malicious');initial['correlated']=False
        final=incident('supported_negative','malicious');before=copy.deepcopy(initial);seen=[]
        class Model:
            def invoke(self,messages):
                seen.append(copy.deepcopy(messages))
                return SimpleNamespace(content=json.dumps(initial if len(seen)==1 else final),response_metadata={})
        records=[{'evidence_id':i,'domain':d} for i,d in [('e','email'),('l','log'),('i','ip')]]
        output,_=invoke_validated(EvidenceAwareIncident,{'evidence':{'records':records,'omitted_evidence_ids':[]}},
            ['e','l','i'],role='synthesis',llm=Model(),output_validator=lambda f:validate_interactions(f,records))
        self.assertEqual(final,output);self.assertEqual(before,initial);self.assertEqual(2,len(seen))
        self.assertIn('negative correlation has none',seen[1][-1][1])
        self.assertEqual('malicious',output['verdict'])


if __name__=='__main__':unittest.main()

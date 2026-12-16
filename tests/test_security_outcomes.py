import unittest
from state.security_outcomes import ObservedOutcome, controlled_outcomes, outcome_metrics


class SecurityOutcomeTests(unittest.TestCase):
    def fixtures(self, action='blocked_secret_submission', result='blocked', rule='credential_interaction', malicious=True):
        import json
        case={'schema_version':6,'ground_truth_rationale':{'rule':rule},'ground_truth_malicious':malicious}
        prepared={d:{'structured_data':{'status':'complete'},'evidence':[{'evidence_id':d,'raw_entry':json.dumps({'action':action,'outcome':result})}]} for d in ('email','log','ip')}
        return case,prepared

    def test_blocked_attempt_and_service_exposure_cannot_claim_compromise(self):
        case,prepared=self.fixtures()
        result=controlled_outcomes(case,prepared)
        attempt=next(o for o in result['outcomes'] if o['kind']=='secret_submission_attempt')
        self.assertEqual(attempt['result'],'blocked')
        self.assertTrue(all(o['compromise']=='not_assessed' for o in result['outcomes']))
        with self.assertRaises(ValueError):
            ObservedOutcome(**{**attempt,'compromise':'confirmed'})
        self.assertIn('service_exposure',{o['kind'] for o in result['outcomes']})

    def test_authorization_is_scoped_and_unsupported_actions_require_new_annotation(self):
        for malicious,kind in [(False,'authorized_probe'),(True,'unauthorized_probe_attempt')]:
            case,prepared=self.fixtures('sql_injection_probe',rule='authorization_scope',malicious=malicious)
            result=controlled_outcomes(case,prepared)
            self.assertIn(kind,{o['kind'] for o in result['outcomes']})
            self.assertNotIn('credential_disclosure_request',{o['kind'] for o in result['outcomes']})
        case,prepared=self.fixtures('remote_code_execution')
        with self.assertRaisesRegex(ValueError,'Unsupported log action'):
            controlled_outcomes(case,prepared)
        case,prepared=self.fixtures('sql_injection_probe')
        with self.assertRaisesRegex(ValueError,'reviewed scope'):
            controlled_outcomes(case,prepared)

    def test_overlapping_outcome_groups_do_not_become_independent_cases(self):
        case,prepared=self.fixtures()
        rows=[{'security_outcomes':controlled_outcomes(case,prepared),'final_detected':True,
               'correlated':False,'ground_truth_malicious':True,'ground_truth_correlated':False}]
        summary=outcome_metrics(rows)
        self.assertTrue(all(group['cases']==1 for group in summary['by_outcome'].values()))
        self.assertIn('must not be summed',summary['unit'])
        self.assertIn('host safety',summary['excluded_inferences'])

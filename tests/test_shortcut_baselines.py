import copy
import json
import unittest
from tools.shortcut_baselines import fit,predict,evaluate


class Heldout(dict):
    def get(self,key,default=None):
        if key=='ground_truth_malicious':raise AssertionError('Held-out label read during fit')
        return super().get(key,default)


class FeatureTests(unittest.TestCase):
    def public(self,status):
        return {'raw_email':'No closing marker','sources':{'log':{'evidence':[{'raw_entry':json.dumps({'action':'http_request','method':'GET','response_status':status})}]}}}

    def test_development_fit_cannot_read_heldout_labels_and_unseen_features_use_frozen_fallback(self):
        cases=[{'scenario_id':'train','split':'development','ground_truth_malicious':True},
            Heldout(scenario_id='test',split='test',ground_truth_malicious=False)]
        publics={'train':self.public(200),'test':self.public(403)}
        fitted=fit(cases,publics)
        self.assertEqual(fitted['development_ids'],['train'])
        self.assertTrue(predict(publics['test'],fitted)['http_response_statuses'])
        before=copy.deepcopy(fitted);predict(publics['test'],fitted);self.assertEqual(fitted,before)

    def test_unknown_truth_and_missing_fit_are_not_perfect_results(self):
        c={'scenario_id':'x','split':'development','scenario_type':'controls','ground_truth_malicious':None}
        publics={'x':self.public(200)}
        self.assertEqual(evaluate([c],publics,None)['status'],'not_run')
        report=evaluate([c],publics,fit([c],publics))
        self.assertIsNone(report['features']['log_actions']['overall']['accuracy_all_attempts_percent'])


if __name__=='__main__':unittest.main()

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.reference_baselines import (fit_majority,public_observations,predict,score,
                                       run_references,agent_comparisons)
from tools.architecture_dataset import frozen_inputs


class ProtectedHeldout(dict):
    def __getitem__(self,key):
        if key.startswith('ground_truth'):
            raise AssertionError('Held-out label accessed during fitting')
        return super().__getitem__(key)
    def get(self,key,default=None):
        if key.startswith('ground_truth'):
            raise AssertionError('Held-out label accessed during fitting')
        return super().get(key,default)


class ReferenceTests(unittest.TestCase):
    def fixture(self):
        email='From: notices@example.org\nTo: alex@work.example\nDate: Tue, 01 Sep 2026 09:00:00 +0000\nSubject: Review\n\nOpen https://files.example/review.'
        logs=[{'action':'blocked_secret_submission','timestamp':'2026-09-01T09:02:00Z',
               'user_id':'alex','destination_ip':'198.51.100.1','path':'/review'}]
        network=[{'timestamp':'2026-09-01T09:00:00Z','dns_name':'files.example','address':'198.51.100.1',
                  'https_endpoint':'https://files.example'}]
        prepared=frozen_inputs(email,logs,network)
        return email,logs,network,public_observations({'email':email},prepared)

    def fit(self):
        return fit_majority([{'scenario_id':'dev','split':'development',
                              'ground_truth_malicious':True,'ground_truth_correlated':False}])

    def test_majority_reads_development_labels_only_and_freezes_ties(self):
        training=[{'scenario_id':'a','split':'development','ground_truth_malicious':True,'ground_truth_correlated':False},
                  {'scenario_id':'b','split':'development','ground_truth_malicious':False,'ground_truth_correlated':True}]
        heldout=ProtectedHeldout(scenario_id='heldout',split='test',ground_truth_malicious=True,ground_truth_correlated=True)
        result=fit_majority(training+[heldout])
        self.assertEqual(result['development_cases'],2)
        self.assertEqual(result['predictions'],{'final_detected':False,'correlated':False})
        heldout['split']='validation'
        self.assertEqual(fit_majority(training+[heldout]),result)

    def test_public_boundary_drops_private_metadata_and_predictions_ignore_answers(self):
        email,logs,network,public=self.fixture()
        prepared=frozen_inputs(email,logs,network)
        prepared['email']['structured_data'].update(ground_truth_malicious=True,scenario_type='private')
        prepared['log']['evidence'][0]['expected_result']='private'
        clean=public_observations({'email':email,'log':'PRIVATE_CASE_PATH'},prepared)
        self.assertEqual(public,clean)
        with patch('tools.architecture_dataset.observed_truth',side_effect=AssertionError('Oracle called')):
            answer=predict(clean,self.fit())
        self.assertTrue(answer['public_join']['correlated']['prediction'])
        self.assertNotIn('ground_truth',json.dumps(clean))

    def test_join_uses_victim_destination_path_time_and_abstains_on_stale_binding(self):
        email,logs,network,public=self.fixture()
        self.assertTrue(predict(public,self.fit())['public_join']['correlated']['prediction'])
        for key,value in (('user_id','other'),('destination_ip','198.51.100.2'),('path','/other'),('timestamp','2026-09-01T08:59:00Z')):
            changed=copy.deepcopy(logs);changed[0][key]=value
            capsule=public_observations({'email':email},frozen_inputs(email,changed,network))
            self.assertFalse(predict(capsule,self.fit())['public_join']['correlated']['prediction'])
        stale=copy.deepcopy(network);stale[0]['timestamp']='2000-01-01T00:00:00Z'
        capsule=public_observations({'email':email},frozen_inputs(email,logs,stale))
        decision=predict(capsule,self.fit())['public_join']['correlated']
        self.assertIsNone(decision['prediction']);self.assertEqual(decision['status'],'abstained')

    def test_overlap_is_cooccurrence_not_detection_and_missing_data_is_not_negative(self):
        _,_,_,public=self.fixture()
        answer=predict(public,self.fit())
        self.assertEqual(set(answer['entity_overlap']),{'correlated'})
        self.assertTrue(answer['entity_overlap']['correlated']['prediction'])
        for source in public['sources'].values():source['evidence']=[]
        public['sources']['ip']['status']='unavailable'
        self.assertIsNone(predict(public,self.fit())['entity_overlap']['correlated']['prediction'])
        self.assertIsNone(predict(public,self.fit())['public_join']['correlated']['prediction'])

    def test_abstentions_stay_in_all_attempt_denominators_and_unsupported_endpoints_are_not_zero(self):
        rows=[{'correlated':True,'truth':True},{'correlated':None,'truth':False}]
        result=score(rows,'correlated','truth')
        self.assertEqual(result['coverage_percent'],50)
        self.assertEqual(result['accuracy_all_attempts_percent'],50)
        self.assertEqual(result['accuracy_answered_only_percent'],100)
        self.assertEqual(result['correct_rejection_rate_all_known_negatives_percent'],0)
        self.assertEqual(result['unanswered_negative_truth'],1)
        self.assertEqual(score(rows,'final_detected','truth',supported=False)['status'],'endpoint_not_defined')

    def test_scoring_joins_answers_only_after_predicting_and_checks_identical_case_sets(self):
        _,_,_,public=self.fixture()
        cases=[{'scenario_id':'case','ground_truth_malicious':True,'ground_truth_correlated':True,
                'scenario_type':'binding','family_id':'group','split':'test'}]
        first,summary=run_references(cases,{'case':public},self.fit(),'hash','test')
        changed=copy.deepcopy(cases);changed[0]['ground_truth_correlated']=False
        second,_=run_references(changed,{'case':public},self.fit(),'changed-hash','test')
        self.assertEqual(first['public_join'][0]['decisions'],second['public_join'][0]['decisions'])
        self.assertFalse(summary['fit_evaluation_overlap'])
        agent=[{**first['majority'][0],'final_detected':None,'correlated':None}]
        comparison=agent_comparisons({'cyclic':agent},first)
        self.assertEqual(comparison['cyclic']['public_join']['overall']['correlated']['agent']['accuracy_all_attempts_percent'],0)
        with self.assertRaisesRegex(ValueError,'match exactly'):
            agent_comparisons({'cyclic':[]},first)

    def test_reference_only_cli_never_constructs_models_tools_or_judges(self):
        from tools.benchmark import evaluation_cli
        with tempfile.TemporaryDirectory() as directory:
            args=['evaluate_comparison.py','--references-only','--output-dir',directory]
            with patch('sys.argv',args),patch('tools.benchmark.build_investigation_graph') as graph,patch('tools.benchmark.prepare') as prepare,patch('tools.structured_llm.get_llm') as model,patch('judge.config.JudgeConfig.from_env') as judge,patch('builtins.print'):
                result=evaluation_cli(('baseline','cyclic'))
            for tool in (graph,prepare,model,judge):tool.assert_not_called()
            from tools.evaluation_suites import resolve_dataset
            expected=sum(c['split']=='development' for c in json.loads(resolve_dataset().read_text()))
            self.assertEqual(result['selected_cases'],expected)
            self.assertEqual(result['fit']['development_cases'],expected)
            self.assertEqual(result['evaluation_identity']['component_id'],'DS_CONTROLLED')
            self.assertEqual(result['real_model_calls'],0)
            refs=next(Path(directory).glob('*/references'))
            self.assertTrue((refs/'metrics.csv').is_file())
            with (refs/'metrics.csv').open(newline='') as stream:
                import csv
                exported=list(csv.DictReader(stream))
            self.assertTrue(all(r['suite']=='controlled' and r['source_file_sha256']==result['evaluation_identity']['source_file_sha256'] for r in exported))
            self.assertEqual(len((refs/'public_join.jsonl').read_text().splitlines()),expected)
            self.assertEqual(result['references']['public_join']['by_capability']['binding']['correlated']['accuracy_all_attempts_percent'],100)

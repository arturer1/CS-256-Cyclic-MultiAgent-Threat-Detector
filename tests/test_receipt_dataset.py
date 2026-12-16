import copy
import json
import tempfile
import unittest
from email import message_from_string
from pathlib import Path
from unittest.mock import patch

from tools.architecture_dataset import NARRATIVES,build_dataset as build_original,artifact,projection_ceiling
from tools.controlled_dataset import build_dataset as build_action
from tools.temporal_dataset import build_dataset as build_temporal
from tools.receipt_dataset import build_dataset,validate_dataset,truth,prepare


class ReceiptDatasetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.root=Path(cls.temp.name)
        with patch('tools.architecture_dataset.NARRATIVES',NARRATIVES[:8]):
            source=build_original(cls.root/'original/tasks.json')
        source=build_action(source,cls.root/'action/tasks.json')
        source=build_temporal(source,cls.root/'temporal/tasks.json')
        cls.path=build_dataset(source,cls.root/'receipt/tasks.json')
        cls.cases=json.loads(cls.path.read_text());cls.bundles=validate_dataset(cls.cases,cls.path)

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def observations(self,variant='b000'):
        c=next(c for c in self.cases if c['variant']==variant);root=self.path.parent
        return (c['events'][0]['input_data'],json.loads(artifact(root,c['events'][1]['input_data']).read_text()),
                json.loads(artifact(root,c['events'][2]['observation_file']).read_text()),
                json.loads(artifact(root,c['events'][0]['receipt_observation_file']).read_text()))

    def test_sender_date_alone_cannot_create_or_erase_a_link(self):
        email,logs,network,receipt=self.observations()
        self.assertEqual(truth(email,logs,network,'credential_interaction',receipt),(True,True))
        for date in ('Sat, 01 Jan 2000 00:00:00 +0000','invalid sender time',None):
            msg=message_from_string(email);del msg['Date']
            if date is not None:msg['Date']=date
            changed=msg.as_string()
            self.assertEqual(truth(changed,logs,network,'credential_interaction',receipt),(True,True))
            self.assertTrue(prepare(changed,logs,network,receipt)['email']['evidence'])

    def test_missing_or_untrusted_receipt_is_not_replaced_by_sender_date(self):
        email,logs,network,receipt=self.observations()
        for changed in (None,{**receipt,'source':'sender_header'},{**receipt,'received_at':'Unknown'},
                        {**receipt,'clock_uncertainty_seconds':-1}):
            self.assertEqual(truth(email,logs,network,'credential_interaction',changed),(True,None))
        later={**receipt,'received_at':'2099-01-01T00:00:00Z'}
        self.assertEqual(truth(email,logs,network,'credential_interaction',later),(True,False))

    def test_uncertainty_checks_boundaries_and_interiors_not_just_interval_endpoints(self):
        email,logs,network,receipt=self.observations()
        self.assertEqual(truth(email,logs,network,'credential_interaction',{**receipt,'clock_uncertainty_seconds':5}),(True,True))
        for uncertainty in (180,5000):
            self.assertEqual(truth(email,logs,network,'credential_interaction',
                {**receipt,'clock_uncertainty_seconds':uncertainty}),(True,None))
        email,logs,network,receipt=self.observations('a00')
        self.assertEqual(truth(email,logs,network,'authorization_scope',receipt),(False,False))
        self.assertEqual(truth(email,logs,network,'authorization_scope',None),(None,False))
        later={**receipt,'received_at':logs[0]['timestamp'].replace(':02:',':03:')}
        self.assertEqual(truth(email,logs,network,'authorization_scope',later),(True,False))

    def test_reference_uses_public_receiver_observation_and_abstains_if_missing(self):
        from tools.reference_baselines import public_observations,join_prediction
        email,logs,network,receipt=self.observations();msg=message_from_string(email);del msg['Date'];msg['Date']='invalid'
        email=msg.as_string();public=public_observations({'email':email},prepare(email,logs,network,receipt))
        self.assertTrue(join_prediction(public)['prediction'])
        public['receiver_observation']=None
        self.assertIsNone(join_prediction(public)['prediction'])

    def test_no_receipt_handle_leak_and_audit_measures_the_new_time_contract(self):
        from tools.evaluation_audit import collect_facts
        subset=[c for c in self.cases if c['scenario_type']=='binding']
        self.assertEqual(projection_ceiling(subset,self.bundles,['email','log'],'ground_truth_correlated'),50)
        self.assertEqual(projection_ceiling(subset,self.bundles,['email','ip'],'ground_truth_correlated'),50)
        facts=collect_facts(self.path)
        self.assertEqual(facts['annotation_probes']['sender_date']['status'],'passed')
        self.assertGreater(facts['receiver_observation_artifacts'],0)

    def test_free_preflight_and_graphs_receive_real_source_policy_not_private_answers(self):
        from tools.benchmark import run_evaluation,assemble_inputs
        from tools.workflow import build_investigation_graph
        from test_architecture_parity import Model
        with patch('tools.benchmark.build_investigation_graph') as graph,patch('builtins.print'):
            preview=run_evaluation(('baseline','cyclic'),self.path,dry_run=True)
        graph.assert_not_called();self.assertEqual(preview['protocol'],'architecture_v4')
        case=next(c for c in self.cases if c['variant']=='b000');bundle=self.bundles[case['scenario_id']]
        for cyclic in (False,True):
            with patch('tools.structured_llm.get_llm',return_value=Model()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('Live preparation')):
                result=build_investigation_graph(cyclic).invoke({'raw_inputs':assemble_inputs(case),
                    'prepared_inputs':copy.deepcopy(bundle),'assessment_context':bundle['email']['structured_data']['assessment_context'],
                    'iteration_count':0,'max_iterations':12},config={'recursion_limit':32})
            self.assertIn('receipt_time',result['assessment_context'])
            self.assertTrue(result.get('incident'))
            self.assertNotIn('evaluation_labels',result)
            self.assertNotIn('security_outcomes',result)

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.architecture_dataset import NARRATIVES,build_dataset as build_original,artifact
from tools.controlled_dataset import build_dataset as build_action
from tools.temporal_dataset import build_dataset,validate_dataset,truth,assess,binding_at
from tools.evidence import utc_time


class TemporalDatasetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.root=Path(cls.temp.name)
        with patch('tools.architecture_dataset.NARRATIVES',NARRATIVES[:8]):
            original=build_original(cls.root/'original/tasks.json')
        source=build_action(original,cls.root/'action/tasks.json')
        cls.path=build_dataset(source,cls.root/'temporal/tasks.json')
        cls.cases=json.loads(cls.path.read_text());cls.bundles=validate_dataset(cls.cases,cls.path)

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def observations(self,variant='b000'):
        c=next(c for c in self.cases if c['variant']==variant)
        return (c['events'][0]['input_data'],
                json.loads(artifact(self.path.parent,c['events'][1]['input_data']).read_text()),
                json.loads(artifact(self.path.parent,c['events'][2]['observation_file']).read_text()))

    def test_stale_missing_expired_and_conflicting_bindings_are_explicitly_insufficient(self):
        email,logs,network=self.observations();self.assertEqual(truth(email,logs,network,'credential_interaction'),(True,True))
        mutations=[]
        for field,value in [('timestamp','2000-01-01T00:00:00Z'),('timestamp','Unknown'),
            ('binding_valid_until','2000-01-01T00:00:00Z')]:
            changed=copy.deepcopy(network)
            for r in changed:r[field]=value
            mutations.append(changed)
        changed=copy.deepcopy(network);changed.append({**changed[0],'address':'198.51.100.254'});mutations.extend([changed,[]])
        for changed in mutations:
            with self.subTest(network=changed):
                result=assess(email,logs,changed,'credential_interaction')
                self.assertEqual(result.endpoints['threat_association'].truth,'insufficient_evidence')
                self.assertEqual(result.endpoints['threat_association'].answerability,'unanswerable')
                self.assertEqual(truth(email,logs,changed,'credential_interaction'),(True,None))

    def test_time_selection_does_not_take_last_row_and_independent_negative_stays_negative(self):
        email,logs,network=self.observations();current=network[0];past={**current,'address':'198.51.100.254',
            'timestamp':'2000-01-01T00:00:00Z','binding_valid_from':'2000-01-01T00:00:00Z','binding_valid_until':'2000-01-02T00:00:00Z'}
        when=utc_time(logs[0]['timestamp'])
        self.assertEqual(binding_at([current,past],current['dns_name'],when),current['address'])
        self.assertEqual(binding_at([past,current],current['dns_name'],when),current['address'])
        oldlog=copy.deepcopy(logs);oldlog[0]['timestamp']='2000-01-01T00:00:00Z'
        self.assertEqual(truth(email,oldlog,[],'credential_interaction'),(True,False))

    def test_reference_abstains_on_explicit_expiry_without_oracle_access(self):
        from tools.reference_baselines import public_observations,join_prediction
        from tools.temporal_dataset import prepare
        email,logs,network=self.observations()
        public=public_observations({'email':email},prepare(email,logs,network))
        self.assertTrue(join_prediction(public)['prediction'])
        for r in network:r['binding_valid_until']=r['timestamp']
        public=public_observations({'email':email},prepare(email,logs,network))
        self.assertIsNone(join_prediction(public)['prediction'])

    def test_free_pipeline_and_audit_use_explicit_temporal_policy(self):
        from tools.benchmark import run_evaluation
        from tools.evaluation_audit import collect_facts
        with patch('tools.benchmark.build_investigation_graph') as graph,patch('builtins.print'):
            preview=run_evaluation(('baseline','cyclic'),self.path,dry_run=True)
        graph.assert_not_called();self.assertEqual(preview['protocol'],'architecture_v3')
        facts=collect_facts(self.path)
        self.assertFalse(facts['annotation_probes']['stale_dns']['gap_reproduced'])
        self.assertEqual(facts['annotation_probes']['stale_dns']['observed_association_state'],'insufficient_evidence')
        self.assertFalse(facts['annotation_probes']['action_scope']['gap_reproduced'])

import copy
import json
import tempfile
import unittest
from email import message_from_string
from pathlib import Path
from unittest.mock import patch

from tools.architecture_dataset import NARRATIVES, build_dataset as build_original, artifact, encoded, sha
from tools.controlled_dataset import build_dataset,validate_dataset,truth


class ControlledDatasetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.root=Path(cls.temp.name)
        with patch('tools.architecture_dataset.NARRATIVES',NARRATIVES[:8]):
            cls.source=build_original(cls.root/'original/tasks.json')
        cls.source_hash=sha(cls.source.read_bytes())
        cls.path=build_dataset(cls.source,cls.root/'revised/tasks.json')
        cls.cases=json.loads(cls.path.read_text());cls.bundles=validate_dataset(cls.cases,cls.path)

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def observations(self,variant='a00'):
        c=next(c for c in self.cases if c['variant']==variant)
        email=c['events'][0]['input_data']
        logs=json.loads(artifact(self.path.parent,c['events'][1]['input_data']).read_text())
        network=json.loads(artifact(self.path.parent,c['events'][2]['observation_file']).read_text())
        return email,logs,network

    def test_every_execution_scope_dimension_is_required_with_inclusive_time_boundaries(self):
        email,logs,network=self.observations()
        self.assertEqual(truth(email,logs,network,'authorization_scope'),(False,False))
        changes={'action':'remote_code_execution','method':'POST','path':'/other',
                 'request':'GET /admin/install-shell','user_id':'other',
                 'authorization_id':'other','destination_ip':'198.51.100.254',
                 'timestamp':'2000-01-01T00:00:00Z'}
        for field,value in changes.items():
            changed=copy.deepcopy(logs);changed[0][field]=value
            with self.subTest(field=field):
                self.assertEqual(truth(email,changed,network,'authorization_scope'),(True,False))
        msg=message_from_string(email)
        for edge in ('X-Valid-From','X-Valid-Until'):
            changed=copy.deepcopy(logs);changed[0]['timestamp']=msg[edge]
            self.assertEqual(truth(email,changed,network,'authorization_scope'),(False,False))
        for field in changes:
            changed=copy.deepcopy(logs);changed[0].pop(field)
            with self.assertRaises(ValueError):truth(email,changed,network,'authorization_scope')
        with self.assertRaises(ValueError):truth(email,[],network,'authorization_scope')

    def test_revision_preserves_originals_lineage_and_private_labels(self):
        self.assertEqual(sha(self.source.read_bytes()),self.source_hash)
        self.assertEqual(len(self.cases),8*26)
        self.assertTrue(all(c['ground_truth_malicious'] for c in self.cases if c['variant'].startswith('scope_')))
        self.assertTrue(all(c['provenance']['parent_dataset_sha256']==self.source_hash for c in self.cases))
        self.assertTrue(all('evaluation_labels' not in json.dumps(b) and 'security_outcomes' not in json.dumps(b) for b in self.bundles.values()))
        with self.assertRaisesRegex(ValueError,'never overwritten'):build_dataset(self.source,self.path)
        changed=copy.deepcopy(self.cases)
        victim=next(c for c in changed if c['ground_truth_malicious'])
        victim['evaluation_labels']['endpoints']['threat_activity']['truth']='supported_negative'
        # A rehashed annotation edit must still fail policy consistency.
        original=self.path.read_bytes();manifest=self.path.with_suffix('.manifest.json');oldmanifest=manifest.read_bytes()
        try:
            self.path.write_bytes(encoded(changed));m=json.loads(oldmanifest);m['dataset_sha256']=sha(self.path.read_bytes());manifest.write_bytes(encoded(m))
            with self.assertRaisesRegex(ValueError,'label mismatch'):validate_dataset(changed,self.path)
        finally:self.path.write_bytes(original);manifest.write_bytes(oldmanifest)

    def test_free_preflight_and_reference_mode_use_revised_identity_and_no_model(self):
        from tools.benchmark import run_evaluation
        with patch('tools.benchmark.build_investigation_graph') as graph,patch('tools.benchmark.prepare') as prepare,patch('builtins.print'):
            preview=run_evaluation(('baseline','cyclic'),self.path,dry_run=True)
            self.assertEqual(preview['protocol'],'architecture_v2')
            self.assertEqual(preview['scenarios'],78)
            summary=run_evaluation(('baseline','cyclic'),self.path,self.root/'reports',references_only=True)
        graph.assert_not_called();prepare.assert_not_called()
        self.assertEqual(summary['fit']['development_cases'],78)
        self.assertEqual(summary['selected_cases'],78)

    def test_revised_audit_no_longer_reproduces_action_gap_but_keeps_freshness_gap(self):
        from tools.evaluation_audit import collect_facts
        facts=collect_facts(self.path)
        self.assertEqual(facts['annotation_probes']['action_scope']['status'],'passed')
        self.assertFalse(facts['annotation_probes']['action_scope']['gap_reproduced'])
        self.assertTrue(facts['annotation_probes']['stale_dns']['gap_reproduced'])

    def test_both_real_graphs_accept_new_action_and_share_policy_without_annotations(self):
        from test_architecture_parity import Model
        from tools.audit import audit_sink
        from tools.workflow import build_investigation_graph
        from tools.benchmark import assemble_inputs
        case=next(c for c in self.cases if c['variant']=='scope_action')
        bundle=self.bundles[case['scenario_id']]
        primaries={}
        for cyclic in (False,True):
            calls=[];token=audit_sink.set(calls.append)
            try:
                with patch('tools.structured_llm.get_llm',return_value=Model()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('Live tools')):
                    result=build_investigation_graph(cyclic).invoke({'raw_inputs':assemble_inputs(case),
                        'prepared_inputs':copy.deepcopy(bundle),'assessment_context':bundle['email']['structured_data']['assessment_context'],
                        'iteration_count':0,'max_iterations':12},config={'recursion_limit':32})
                self.assertIn('exact_approval_scope',result['assessment_context'])
                self.assertTrue(result.get('incident'))
                serialized=json.dumps([c['messages'] for c in calls])
                for secret in ('evaluation_labels','security_outcomes','parent_scenario_id',case['scenario_id']):
                    self.assertNotIn(secret,serialized)
                primaries[cyclic]=[next(c['messages'] for c in calls if c['role']==domain) for domain in ('email','log','ip')]
            finally:audit_sink.reset(token)
        self.assertEqual(primaries[False],primaries[True])

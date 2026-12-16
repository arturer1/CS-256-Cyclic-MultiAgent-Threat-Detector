import copy
import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from tools.architecture_dataset import (NARRATIVES, PUBLIC_PROTOCOL, artifact, audit_dataset,
    build_dataset, encoded, observed_truth, sha, validate_dataset)
from tools.architecture_metrics import endpoint, paired_endpoint


class ArchitectureDatasetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        # Eight narrative groups exercise every split, including two test groups.
        with patch('tools.architecture_dataset.NARRATIVES', NARRATIVES[:8]):
            cls.path = build_dataset(cls.root/'bundle/tasks.json')
        cls.cases = json.loads(cls.path.read_text(encoding='utf-8'))
        cls.bundles = validate_dataset(cls.cases, cls.path)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_source_subsets_cannot_solve_primary_endpoint(self):
        audit = audit_dataset(self.cases, self.bundles)
        for split in audit['by_split'].values():
            ceilings = split['binding_correlation_projection_ceiling_percent']
            self.assertEqual(ceilings['email+log+ip'], 100)
            self.assertEqual({v for k, v in ceilings.items() if k != 'email+log+ip'}, {50})
            self.assertEqual(set(split['authorization_detection_single_source_ceiling_percent'].values()), {50})

    def test_labels_split_integrity_and_mixed_source_controls(self):
        for family in {s['family_id'] for s in self.cases}:
            group = [s for s in self.cases if s['family_id'] == family]
            self.assertEqual(len(group), 20)
            self.assertEqual(len({s['split'] for s in group}), 1)
            self.assertEqual(Counter(s['ground_truth_correlated'] for s in group if s['scenario_type']=='binding'), {True:4, False:4})
        controls = [s for s in self.cases if s['variant'] in ('email_only', 'log_only')]
        self.assertTrue(all(s['ground_truth_malicious'] and not s['ground_truth_correlated'] for s in controls))
        auth = [s for s in self.cases if s['scenario_type']=='authorization']
        self.assertTrue(all('is_malicious' not in s['events'][1] for s in auth))
        for case in self.cases:
            visible = json.dumps(self.bundles[case['scenario_id']])
            for private in ('ground_truth', 'family_id', 'scenario_type', 'expected_result', case['scenario_id']):
                self.assertNotIn(private, visible)
            self.assertEqual(self.bundles[case['scenario_id']]['email']['structured_data']['historical_context'], [])

    def test_annotations_follow_time_recipient_dns_and_authorization_scope(self):
        base = next(s for s in self.cases if s['variant']=='b000')
        root = self.path.parent
        email = base['events'][0]['input_data']
        logs = json.loads(artifact(root, base['events'][1]['input_data']).read_text())
        network = json.loads(artifact(root, base['events'][2]['observation_file']).read_text())
        self.assertEqual(observed_truth(email, logs, network, 'credential_interaction'), (True, True))
        wrong_user = copy.deepcopy(logs); wrong_user[0]['user_id'] = 'someone_else'
        self.assertEqual(observed_truth(email, wrong_user, network, 'credential_interaction'), (True, False))
        stale = copy.deepcopy(logs); stale[0]['timestamp'] = '2020-01-01T00:00:00Z'
        self.assertEqual(observed_truth(email, stale, network, 'credential_interaction'), (True, False))
        changed_dns = copy.deepcopy(network)
        changed_dns[0]['address'], changed_dns[1]['address'] = changed_dns[1]['address'], changed_dns[0]['address']
        self.assertEqual(observed_truth(email, logs, changed_dns, 'credential_interaction'), (True, False))
        with self.assertRaisesRegex(ValueError, 'escapes'):
            artifact(root, '../outside.json')

    def test_bundle_is_portable_and_existing_datasets_cannot_be_overwritten(self):
        import shutil
        moved = self.root/'moved'
        shutil.copytree(self.path.parent, moved)
        self.assertEqual(len(validate_dataset(self.cases, moved/'tasks.json')), len(self.cases))
        with self.assertRaisesRegex(ValueError, 'never overwritten'):
            build_dataset(self.path)
        changed = copy.deepcopy(self.cases)
        changed[0]['ground_truth_correlated'] = not changed[0]['ground_truth_correlated']
        (moved/'tasks.json').write_bytes(encoded(changed))
        manifest = json.loads((moved/'tasks.manifest.json').read_text())
        manifest['dataset_sha256'] = sha((moved/'tasks.json').read_bytes())
        (moved/'tasks.manifest.json').write_bytes(encoded(manifest))
        with self.assertRaisesRegex(ValueError, 'Ground truth disagrees'):
            validate_dataset(changed, moved/'tasks.json')

    def test_preflight_is_free_and_defaults_to_development(self):
        from tools.benchmark import run_evaluation
        with patch('tools.benchmark.prepare') as prepare, patch('tools.benchmark.build_investigation_graph') as graph, patch('judge.config.JudgeConfig.from_env') as judge, patch('tools.benchmark.validate_holdout') as holdout, patch('builtins.print'):
            result = run_evaluation(('baseline','cyclic'), self.path, dry_run=True, judge_enabled=True)
            self.assertEqual(result['split'], 'development')
            self.assertEqual(result['scenarios'], 60)
            result = run_evaluation(('baseline','cyclic'), self.path, dry_run=True, split='test')
            self.assertEqual(result['scenarios'], 40)
            for tool in (prepare, graph, judge, holdout):
                tool.assert_not_called()

    def test_real_graphs_accept_bundles_and_share_primary_model_prompts(self):
        from test_architecture_parity import Model
        from tools.audit import audit_sink
        from tools.workflow import build_investigation_graph
        from tools.benchmark import assemble_inputs
        case = next(s for s in self.cases if s['variant'] == 'b000')
        calls = {}
        for cyclic in (False, True):
            events = []
            token = audit_sink.set(events.append)
            try:
                with patch('tools.structured_llm.get_llm', return_value=Model()), patch('tools.analysis_engine.prepare', side_effect=AssertionError('Live preparation')):
                    result = build_investigation_graph(cyclic).invoke({
                        'raw_inputs': assemble_inputs(case),
                        'prepared_inputs': copy.deepcopy(self.bundles[case['scenario_id']]),
                        'assessment_context': PUBLIC_PROTOCOL, 'iteration_count':0, 'max_iterations':12},
                        config={'recursion_limit':32})
                self.assertEqual(result['assessment_context'], PUBLIC_PROTOCOL)
                self.assertFalse(result['investigation_limits'])
                self.assertFalse(result['unresolved_inquiries'])
                self.assertEqual(json.loads(events[-1]['messages'][1][1])['assessment_context'], PUBLIC_PROTOCOL)
                calls[cyclic] = events
            finally:
                audit_sink.reset(token)
        for domain in ('email','log','ip'):
            primary = [next(e for e in calls[mode] if e['role'] == domain) for mode in (False,True)]
            self.assertEqual(primary[0]['messages'], primary[1]['messages'])

    def test_paired_pipeline_uses_only_identical_frozen_inputs_and_writes_comparison(self):
        from tools.benchmark import run_evaluation
        from judge.runner import build_payload
        from state.findings import Incident
        seen = {False: [], True: []}

        class Graph:
            def __init__(self, cyclic): self.cyclic = cyclic
            def invoke(self, state, config):
                seen[self.cyclic].append(copy.deepcopy(state))
                self.assert_clean(state)
                incident = Incident(status='complete', verdict='malicious', severity='high', confidence=.8,
                    summary='Observed behavior.', evidence_ids=[], recommendations=[], correlated=False,
                    correlation_confidence=.8, relationship_ids=[], hypotheses=[]).model_dump()
                result = {**state, 'incident': incident, 'threat_narrative': 'Observed behavior.'}
                for domain, payload in state['prepared_inputs'].items():
                    result[domain+'_reports'] = [{**payload, 'finding': {k:v for k,v in incident.items() if k not in ('correlated','correlation_confidence','relationship_ids','hypotheses')}, 'raw_analysis':'Observed behavior.'}]
                # Mutating graph state must not affect the peer or stored bundle.
                state['prepared_inputs']['email']['structured_data']['mutated_by_graph'] = True
                return result
            @staticmethod
            def assert_clean(state):
                if set(state) & {'scenario_id', 'ground_truth_malicious', 'family_id', 'variant', 'evaluation_labels', 'security_outcomes'}:
                    raise AssertionError('Private metadata reached model state')

        output = self.root/'results'
        snapshot = self.root/'must_not_be_written.json'
        with patch('tools.benchmark.build_investigation_graph', side_effect=lambda value: Graph(value)), patch('tools.benchmark.prepare', side_effect=AssertionError('Live tools used')), patch('tools.benchmark.snapshot_signature', side_effect=AssertionError('Live signature used')), patch('builtins.print'):
            result = run_evaluation(('baseline','cyclic'), self.path, output, snapshot, split='test')
        self.assertFalse(snapshot.exists())
        self.assertEqual(seen[False], seen[True])
        self.assertTrue(all(s['assessment_context'] == PUBLIC_PROTOCOL for s in seen[False]))
        self.assertTrue(all('mutated_by_graph' not in p['email']['structured_data'] for p in self.bundles.values()))
        run = output/result['baseline']['run_id']
        comparison = json.loads((run/'architecture_comparison.json').read_text())
        saved = json.loads((run/'baseline/summary.json').read_text())
        ontology = saved['endpoint_ontology']['metrics']
        self.assertEqual(ontology['threat_association']['answerable_binary'],40)
        self.assertEqual(ontology['causation']['status'],'not_assessed_out_of_scope')
        self.assertIn('secret_submission_attempt', saved['security_outcomes']['by_outcome'])
        self.assertIn('successful compromise', saved['security_outcomes']['excluded_inferences'])
        primary = comparison['endpoints']['primary_binding_correlation']
        self.assertEqual(primary['families'], 2)
        self.assertEqual(primary['cyclic_minus_baseline_balanced_accuracy_points'], 0)
        self.assertEqual(primary['baseline']['balanced_accuracy_all_attempts_percent'], 50)
        reference_summary=json.loads((run/'references/summary.json').read_text())
        reference_comparison=json.loads((run/'reference_comparison.json').read_text())
        self.assertEqual(reference_summary['split'],'test')
        self.assertFalse(reference_summary['fit_evaluation_overlap'])
        self.assertEqual(reference_summary['selected_cases'],40)
        self.assertEqual(reference_summary['fit']['development_cases'],60)
        self.assertEqual(set(reference_comparison['comparisons']),{'baseline','cyclic'})
        self.assertEqual(reference_comparison['comparisons']['baseline']['public_join']['by_capability']['binding']['correlated']['reference']['accuracy_all_attempts_percent'],100)
        payload = build_payload(json.loads((run/'baseline/0000.json').read_text()))
        self.assertEqual(payload['assessment_context'], PUBLIC_PROTOCOL)
        self.assertNotIn('ground_truth', json.dumps(payload))
        self.assertNotIn('evaluation_labels', json.dumps(payload))
        self.assertNotIn('security_outcomes', json.dumps(payload))


class ArchitectureMetricsTests(unittest.TestCase):
    def rows(self):
        return [{'scenario_id':f'{group}{truth}', 'correlated':truth, 'truth':truth,
                 'dataset_annotations':{'family_id':group}} for group in ('a','b') for truth in (True,False)]

    def test_failures_are_incorrect_and_bootstrap_preserves_clusters(self):
        left = self.rows(); right = copy.deepcopy(left)
        for row in left: row['correlated'] = None
        result = paired_endpoint(left, right, 'correlated', 'truth', samples=100)
        self.assertEqual(result['baseline']['answered'], 0)
        self.assertEqual(result['cyclic_minus_baseline_balanced_accuracy_points'], 100)
        self.assertEqual(result['family_bootstrap_95_percent_interval_points'], [100,100])
        self.assertEqual(result['cyclic_only_correct'], 4)
        with self.assertRaisesRegex(ValueError, 'identical unique'):
            paired_endpoint(left, right[:-1], 'correlated', 'truth')
        self.assertEqual(endpoint([], 'correlated', 'truth')['accuracy_all_attempts_percent'], None)

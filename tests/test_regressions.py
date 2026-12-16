import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from state.findings import Finding, Incident
from tools.evidence import record, relationships, select_records
from tools.log_processors import execute_log_preprocessing
from tools.structured_llm import invoke_validated
from tools.evaluation import parse_detection_decision, parse_correlation_decision
from tools.nmap_scanner import execute_ip_extraction, target_allowed, run_nmap_scan
from cyclic_threat_detector.router import route_swarm_cycle


def finding(ids=(), **extra):
    return dict(status='complete', verdict='benign', severity='low', confidence=0.8,
                summary='No evidence of brute force; suspicious words alone do not imply an attack.',
                evidence_ids=list(ids), recommendations=[], **extra)


class FakeModel:
    def invoke(self, messages):
        context = json.loads(messages[1][1])
        evidence = context['evidence']['records']
        result = finding([e['evidence_id'] for e in evidence])
        if 'relationships' in context:
            result.update(correlated=False, correlation_confidence=0.1, relationship_ids=[], hypotheses=[])
        return SimpleNamespace(content=json.dumps(result), usage_metadata={'input_tokens': 10, 'output_tokens': 5, 'total_tokens': 15})


class RegressionTests(unittest.TestCase):
    def test_json_context_and_success_retained(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'events.json'
            path.write_text(json.dumps([{'raw_entry': 'Failed password from 192.0.2.1'},
                                        {'raw_entry': 'Accepted publickey from 192.0.2.1', 'outcome': 'success'}]))
            data = execute_log_preprocessing(str(path))
            self.assertEqual(len(data['evidence']), 2)
            self.assertEqual(data['evidence'][1]['outcome'], 'success')
            self.assertEqual(data['signature_alerts_found'], 1)
            self.assertEqual(data['evidence'], execute_log_preprocessing(str(path))['evidence'])

    def test_csv_and_missing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'events.csv'
            path.write_text('timestamp,source_ip,outcome\n2026-11-01T00:00:00Z,192.0.2.1,success\n')
            data = execute_log_preprocessing(str(path))
            self.assertEqual(data['evidence'][0]['source_ip'], '192.0.2.1')
            self.assertEqual(execute_log_preprocessing(str(path)+'missing')['status'], 'unavailable')

    def test_correlation_exact_and_time_bounded(self):
        email = record('email', 'mail', 'http://192.0.2.1', '2026-11-01T00:00:00Z')
        near = record('log', 'log1', '192.0.2.1', '2026-11-01T00:01:00Z')
        far = record('ip', 'scan1', '192.0.2.1', '2026-11-03T00:00:00Z')
        other = record('log', 'log2', '192.0.2.10')
        self.assertEqual(len(relationships([email, near, far, other])), 1)
        self.assertFalse(relationships([near, dict(near, source='duplicate')]))

    def test_selection_keeps_whole_records(self):
        small = record('email', 'small', 'hello')
        large = record('email', 'large', 'hello ' * 1000)
        result = select_records([large, small], 100)
        self.assertEqual(result['records'], [small])
        self.assertEqual(result['omitted_evidence_ids'], [large['evidence_id']])

    def test_invalid_citations_repaired_and_usage_preserved(self):
        outputs = [finding(['fabricated']), finding(['real'])]
        class Model:
            calls = 0
            def invoke(self, messages):
                value = outputs[self.calls]
                self.calls += 1
                return SimpleNamespace(content=json.dumps(value), usage_metadata={'input_tokens': 1,'output_tokens':1,'total_tokens':2})
        value, usage = invoke_validated(Finding, {}, ['real'], llm=Model())
        self.assertEqual(value['evidence_ids'], ['real'])
        self.assertEqual(usage['total_tokens'], 4)

    def test_unsupported_correlation_rejected(self):
        output = finding(['real'], correlated=True, correlation_confidence=.9, relationship_ids=[], hypotheses=[])
        model = SimpleNamespace(invoke=lambda _: SimpleNamespace(content=json.dumps(output)))
        with self.assertRaises(ValueError):
            invoke_validated(Incident, {}, ['real'], llm=model)

    def test_scoring_ignores_negated_threat_words(self):
        state = {'incident': finding(['x'], correlated=False, correlation_confidence=.1, relationship_ids=[], hypotheses=[])}
        self.assertFalse(parse_detection_decision(state))
        self.assertFalse(parse_correlation_decision(state))
        with self.assertRaises(ValueError):
            parse_detection_decision({'threat_narrative': 'risk level: high'})

    def test_scan_scope_blocks_before_scanner(self):
        with patch.dict(os.environ, {'SCAN_ALLOWED_CIDRS':'192.0.2.0/24', 'SCAN_MAX_HOSTS':'16'}):
            self.assertTrue(target_allowed('192.0.2.1'))
            self.assertFalse(target_allowed('192.0.2.0/24'))
            self.assertEqual(execute_ip_extraction('198.51.100.1')['status'], 'unavailable')

    def test_primary_analysis_has_priority(self):
        state = {'raw_inputs': {'email': 'From: ops@example.org\nSubject: Maintenance', 'log': 'local.json'}, 'email_reports': [{}],
                 'inquiries': [{'status':'pending','target_agent':'ip_node'}]}
        self.assertEqual(route_swarm_cycle(state), 'log_node')

    def test_offline_graphs_and_incremental_revision(self):
        from main import build_threat_analyzer_graph
        from cyclic_threat_detector.main import build_cyclic_threat_graph
        def prepare(domain, value):
            evidence = [record(domain, domain, '192.0.2.1 approved maintenance', '2026-11-01T00:00:00Z')]
            return {'status':'complete'}, evidence
        with patch('tools.analysis_engine.prepare', side_effect=prepare), patch('tools.structured_llm.get_llm', return_value=FakeModel()):
            app = build_threat_analyzer_graph()
            state = app.invoke({'current_input':'From: ops@example.org\nSubject: Maintenance', 'email_reports':[], 'log_reports':[], 'ip_reports':[]})
            self.assertEqual(state['incident']['verdict'], 'benign')
            state['current_input'] = 'local.json'
            state = app.invoke(state)
            self.assertEqual(len(state['email_reports']), 1)
            self.assertEqual(len(state['log_reports']), 1)
            result = build_cyclic_threat_graph().invoke({'raw_inputs':{'email':'From: ops@example.org\nSubject: Maintenance','log':'local.json','ip':'192.0.2.1'},
                'email_reports':[], 'log_reports':[], 'ip_reports':[], 'inquiries':[], 'swarm_trace':[],
                'iteration_count':0,'max_iterations':12})
            self.assertFalse(result['unresolved_inquiries'])
            self.assertLessEqual(result['iteration_count'], 12)
            self.assertTrue(result['relationships'])
            self.assertEqual(len(result['inquiries']), 6)
            for domain in ('email','log','ip'):
                self.assertEqual(len(result[domain+'_reports'][0]['consumed_inquiries']), 2)
            self.assertGreater(result['token_usage']['total_tokens'], 0)

    def test_fixture_mode_never_falls_back_to_live(self):
        import hashlib
        from tools.analysis_engine import prepare
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'tools.json'
            key = hashlib.sha256(b'email').hexdigest()
            path.write_text(json.dumps({'email': {key: {'data': {'status': 'complete'}, 'evidence': []}}}))
            with patch.dict(os.environ, {'THREAT_TOOL_FIXTURES': str(path)}):
                self.assertEqual(prepare('email', 'email')[0]['status'], 'complete')
                with self.assertRaises(ValueError):
                    prepare('ip', '192.0.2.1')

    def test_loop_limit_discloses_skipped_primary_work(self):
        from cyclic_threat_detector.main import build_cyclic_threat_graph
        def prepare(domain, value):
            return {'status': 'complete'}, [record(domain, domain, '192.0.2.1')]
        with patch('tools.analysis_engine.prepare', side_effect=prepare), patch('tools.structured_llm.get_llm', return_value=FakeModel()):
            result = build_cyclic_threat_graph().invoke({'raw_inputs': {'email': 'From: ops@example.org\nSubject: Maintenance', 'log': 'local.json'},
                'iteration_count': 0, 'max_iterations': 1, 'inquiries': [], 'swarm_trace': []})
            self.assertEqual(result['incident']['status'], 'partial')
            self.assertIn('log: primary analysis not completed', result['investigation_limits'])
            self.assertTrue(result['unresolved_inquiries'])

    def test_holdout_exact_overlap_rejected(self):
        from tools.corpus_validation import fingerprint, validate_holdout
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, 'corpus_hashes.json').write_text(json.dumps([fingerprint('From: same')]))
            with patch.dict(os.environ, {'EMAIL_INDEX_PATH': directory, 'THREAT_TOOL_FIXTURES': ''}):
                with self.assertRaises(ValueError):
                    validate_holdout([{'scenario_id': 'overlap', 'events': [
                        {'task_type': 'email_analysis', 'input_data': 'From:   same'}]}])

    def test_legacy_index_explains_safe_rebuild(self):
        from tools.corpus_validation import HoldoutValidationError, validate_holdout
        with patch.dict(os.environ, {'THREAT_TOOL_FIXTURES': '', 'EMAIL_INDEX_PATH': 'faiss_index'}):
            with patch('tools.corpus_validation.Path.exists', side_effect=[True, False]):
                with self.assertRaisesRegex(HoldoutValidationError, 'python build_faiss_index.py'):
                    validate_holdout([])

    def test_failed_scenarios_separate_from_confusion_matrix(self):
        from metrics_tracker import PerformanceTracker
        tracker = PerformanceTracker()
        tracker.log_failure('missing', 'timeout')
        tracker.log_system_scenario(False, False, False, False)
        metrics = tracker.calculate_system_metrics()
        self.assertEqual(metrics['total_attempted'], 2)
        self.assertEqual(metrics['total_scenarios'], 1)
        self.assertEqual(metrics['failed_scenarios'], 1)
        self.assertEqual(metrics['detection']['accuracy'], 100)

if __name__ == '__main__':
    unittest.main()

import json
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.legacy.build_evaluation_tasks import build_rigorous_evaluation_set
from test_ip_property_evaluation import source_cases,Model
from tools.ip_property_dataset import build_dataset,load_dataset
from tools.integrated_evaluation import build_integrated,validate_integrated
from tools.benchmark import run_evaluation
from tools.evidence import record


class IntegratedTests(unittest.TestCase):
    def fixture(self,root):
        with patch('tools.legacy.build_evaluation_tasks.validate_holdout'),patch('builtins.print'):
            scenarios=build_rigorous_evaluation_set(root/'base/tasks.json')
        base=[next(s for s in scenarios if s['scenario_type']==k) for k in ('linked_attack','benign_disjoint')]
        path=root/'base/tasks.json';path.write_text(json.dumps(base))
        path.with_suffix('.manifest.json').write_text(json.dumps({'dataset_sha256':hashlib.sha256(path.read_bytes()).hexdigest()}))
        bundle=build_dataset([source_cases(root/'source')],root/'props/dataset.json',include_unknown=False,include_stress=False)
        props,_=load_dataset(bundle)
        bindings={s['scenario_id']:c['case_id'] for s,c in zip(base,props['cases'])}
        return build_integrated(path,bundle,root/'integrated/tasks.json',bindings),bundle

    def test_bound_states_share_target_but_not_payload_and_unknown_host_is_not_benign(self):
        with tempfile.TemporaryDirectory() as d:
            path,_=self.fixture(Path(d));data=json.loads(path.read_text());bound=validate_integrated(data,path)
            items=list(bound.values())
            self.assertEqual(items[0]['payload']['target'],items[1]['payload']['target'])
            self.assertNotEqual(items[0]['case']['input_sha256'],items[1]['case']['input_sha256'])
            self.assertTrue(data[0]['ground_truth_malicious'])
            self.assertIsNone(data[1]['ground_truth_malicious'])
            self.assertIsNone(data[1]['ground_truth_correlated'])
            self.assertNotIn('is_malicious',data[1]['events'][-1])

    def test_main_paired_pipeline_scores_properties_and_runs_judge_after_summaries(self):
        from judge.config import JudgeConfig
        from judge.runner import build_payload
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);path,_=self.fixture(root);prepared=[]
            def prepare(domain,value):
                self.assertNotEqual(domain,'ip')
                prepared.append(domain)
                return {'status':'complete'},[record(domain,'source','192.168.56.101 observations')]
            def judge(run,config):
                self.assertTrue((run/'baseline/ip_property_metrics.json').exists())
                self.assertIn('ip_properties',json.loads((run/'paired_summary.json').read_text()))
                row=json.loads((run/'baseline/0000.json').read_text());payload=build_payload(row)
                self.assertIn('SCOPED PROPERTY',payload['reports']['ip'])
                self.assertNotIn('expected_result',json.dumps(payload))
                self.assertNotIn('PRIVATE_CONFIG',json.dumps(payload))
            with patch('tools.benchmark.prepare',side_effect=prepare),patch('tools.benchmark.validate_holdout'),patch('builtins.print'),patch('tools.structured_llm.get_llm',return_value=Model()),patch('judge.config.JudgeConfig.from_env',return_value=JudgeConfig(model='test',api_key='test')),patch('judge.runner.judge_saved_run',side_effect=judge) as run_judge:
                result=run_evaluation(('baseline','cyclic'),path,root/'out',root/'cache.json',judge_enabled=True)
            run_judge.assert_called_once()
            self.assertEqual(prepared,['email','log','email','log'])
            for summary in result.values():
                self.assertEqual(summary['ip_properties']['metrics']['three_way_accuracy_percent'],100)
                self.assertEqual(summary['final_classification']['scored'],1)
                self.assertEqual(summary['specialists']['ip']['attempted'],0)
                self.assertEqual(summary['ground_truth_coverage']['ground_truth_malicious']['unlabeled'],1)

    def test_dry_run_and_tampering_never_create_graph_or_call_tools(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);path,bundle=self.fixture(root)
            with patch('tools.benchmark.build_investigation_graph') as graph,patch('tools.benchmark.prepare') as prepare,patch('judge.config.JudgeConfig.from_env') as judge,patch('tools.benchmark.validate_holdout'),patch('builtins.print'):
                result=run_evaluation(('baseline','cyclic'),path,dry_run=True,judge_enabled=True)
                self.assertEqual(result['bound_ip_cases'],2)
                graph.assert_not_called();prepare.assert_not_called();judge.assert_not_called()
                data=json.loads(bundle.read_text());(bundle.parent/data['cases'][0]['input_file']).write_text('{}')
                with self.assertRaises(ValueError):run_evaluation(('baseline','cyclic'),path)
                graph.assert_not_called()

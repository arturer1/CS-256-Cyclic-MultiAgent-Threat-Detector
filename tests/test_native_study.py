import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch,Mock

from tools.study import freeze,validate_lock,run


class NativeStudyTests(unittest.TestCase):
    def test_each_native_cohort_freezes_its_own_supporting_endpoint_and_sources(self):
        root=Path('reports').resolve()
        with tempfile.TemporaryDirectory(prefix='native-study-',dir=root) as tmp,contextlib.redirect_stdout(io.StringIO()),patch(
            'tools.benchmark.build_investigation_graph',side_effect=AssertionError('No model graph')
        ):
            assert Path(tmp).resolve().is_relative_to(root)
            for cohort in ('mechanism','renderer'):
                dataset=f'data/architecture_{cohort}_v1/tasks.json';path=Path(tmp)/(cohort+'.json')
                plan=freeze(path,dataset=dataset)
                self.assertEqual('supporting_exploratory_generalization',plan['study_role'])
                self.assertEqual('supporting_binding_correlation_balanced_accuracy_all_attempts',plan['primary_endpoint'])
                self.assertEqual(cohort,plan['generalization']['cohort'])
                self.assertEqual(8,len(plan['case_ids']));self.assertEqual(24,plan['execution_budget']['case_arm_attempts'])
                self.assertIn(dataset.replace('tasks.json','links_v3.json'),plan['dataset_files'])
                self.assertIn(dataset.replace('tasks.json','tasks.manifest.json'),plan['dataset_files'])
                self.assertTrue(any(name.endswith('.txt') for name in plan['dataset_files']))
                self.assertEqual(plan['lock_sha256'],validate_lock(path)['lock_sha256'])
                test_cases = [c for c in json.loads(Path(dataset).read_bytes()) if c['split'] == 'test']
                self.assertEqual(48, len(test_cases))
                self.assertEqual(6, len({c['family_id'] for c in test_cases}))
                self.assertFalse(plan['scientific_claim_authorized'])
                # The current design reserves final locks for the two selected panels.
                final_path = Path(tmp) / (cohort + '_final.json')
                with self.assertRaisesRegex(ValueError, 'outside the prespecified study'):
                    freeze(final_path, dataset=dataset, stage='final', acknowledge_inspected=True)
                self.assertFalse(final_path.exists())

    def test_interruption_before_checkpoint_keeps_native_group_metadata_and_never_reissues_calls(self):
        root=Path('reports').resolve()
        class Failed:
            def invoke(self,*args,**kwargs):raise ValueError('Offline fake failure; no API')
        with tempfile.TemporaryDirectory(prefix='native-resume-',dir=root) as tmp,contextlib.redirect_stdout(io.StringIO()):
            assert Path(tmp).resolve().is_relative_to(root)
            plan_path=Path(tmp)/'pilot.json';plan=freeze(plan_path,dataset='data/architecture_renderer_v1/tasks.json')
            output=Path(tmp)/'outputs'
            from tools.study import AttemptLedger
            output.mkdir();ledger=AttemptLedger(output/'attempts.json',plan)
            first=ledger.value['attempts'][0]
            ledger.start(first,output/'never_written.json')
            with patch('tools.benchmark.build_investigation_graph',return_value=Failed()):
                result=run(plan_path,output)
            self.assertEqual(1,sum(u['state']=='interrupted' for u in result['attempts']))
            self.assertEqual(23,sum(u['state']=='completed' for u in result['attempts']))
            forbidden=Mock()
            forbidden.invoke.side_effect=AssertionError('Terminal calls may not repeat')
            with patch('tools.benchmark.build_investigation_graph',return_value=forbidden):
                again=run(plan_path,output)
            forbidden.invoke.assert_not_called()
            self.assertEqual(result,again)
            for arm in ('baseline','baseline_revise','cyclic'):
                summary=json.loads((output/'repetition_001'/arm/'summary.json').read_text())
                self.assertEqual(8,summary['generalization']['cases'])
                self.assertEqual(0,summary['primary_metrics']['correlation']['accuracy_all_attempts_percent'])


if __name__=='__main__':unittest.main()

import contextlib
import csv
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.study import freeze,validate_lock,run,content_hash
from tools.investigation_budget import policy


class BudgetStudyTests(unittest.TestCase):
    def test_cli_rejects_budget_overrides_during_execution(self):
        from freeze_study import main
        with patch('sys.argv',['freeze_study.py','run','unused.json','--max-inquiries','0']),patch('freeze_study.run') as runner,contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):main()
            runner.assert_not_called()

    def test_custom_budget_is_locked_forwarded_to_every_arm_and_visible_when_all_attempts_fail(self):
        root=Path('reports').resolve()
        test=self
        observed=[]
        class Failed:
            def invoke(self,state,config):
                observed.append((state.get('max_iterations'),state.get('max_inquiries')))
                test.assertEqual(3,state['max_iterations']);test.assertEqual(0,state['max_inquiries'])
                raise ValueError('Offline failure fixture; no provider')
        with tempfile.TemporaryDirectory(prefix='budget-study-',dir=root) as tmp,contextlib.redirect_stdout(io.StringIO()):
            assert Path(tmp).resolve().is_relative_to(root)
            path=Path(tmp)/'pilot.json';plan=freeze(path,max_iterations=3,max_inquiries=0)
            self.assertEqual(policy(3,0),plan['investigation_budget'])
            self.assertEqual('supporting_budget_sensitivity',plan['investigation_budget_role'])
            self.assertEqual(plan['lock_sha256'],validate_lock(path)['lock_sha256'])
            with patch('tools.benchmark.build_investigation_graph',return_value=Failed()):
                ledger=run(path,Path(tmp)/'out')
            self.assertEqual([(3,0)]*(3*len(plan['case_ids'])),observed)
            self.assertTrue(all(u['state']=='completed' for u in ledger['attempts']))
            for arm in ('baseline','baseline_revise','cyclic'):
                folder=Path(tmp)/'out/repetition_001'/arm
                summary=json.loads((folder/'summary.json').read_text())
                self.assertEqual(policy(3,0),summary['evaluation_identity']['investigation_budget'])
                self.assertEqual(26,summary['investigation_budget']['completion']['missing_completion_telemetry_cases'])
                self.assertEqual(0,summary['primary_metrics']['correlation']['correct'])
                with (folder/'summary.csv').open() as stream:
                    first=next(csv.DictReader(stream));self.assertEqual('3',first['max_iterations']);self.assertEqual('0',first['max_inquiries'])
            # Rehashing the outer JSON cannot make a mismatch with its original
            # preflight budget into a valid frozen study.
            altered={**plan,'investigation_budget':policy(18,96)}
            altered['lock_sha256']=content_hash({k:v for k,v in altered.items() if k!='lock_sha256'})
            path.write_text(json.dumps(altered))
            with self.assertRaisesRegex(ValueError,'budget'):
                validate_lock(path)


if __name__=='__main__': unittest.main()

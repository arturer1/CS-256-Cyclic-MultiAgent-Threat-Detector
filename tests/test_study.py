import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.study import (freeze, validate_lock, source_snapshot, AttemptLedger,
                         atomic_json, exclusive_run, content_hash)


class StudyTests(unittest.TestCase):
    def freeze(self, path, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()):
            return freeze(path, **kwargs)

    def test_freeze_check_is_offline_immutable_and_rejects_source_or_settings_drift(self):
        with tempfile.TemporaryDirectory() as tmp, patch('tools.benchmark.build_investigation_graph',side_effect=AssertionError('No graph')):
            path=Path(tmp)/'pilot.json'
            plan=self.freeze(path)
            self.assertEqual(26,len(plan['case_ids']))
            self.assertEqual(78,plan['execution_budget']['case_arm_attempts'])
            self.assertIn(str(Path(plan['dataset']).with_suffix('.manifest.json')).replace('\\','/'),plan['dataset_files'])
            self.assertEqual(plan['lock_sha256'],validate_lock(path)['lock_sha256'])
            with self.assertRaisesRegex(ValueError,'immutable'):self.freeze(path)
            with patch.dict(os.environ,{'ANALYSIS_OUTPUT_TOKENS':'1999'}):
                with self.assertRaisesRegex(ValueError,'configuration changed'):validate_lock(path)
            original=source_snapshot()
            original['files']['tools/study.py']['text']+='\n# change'
            with patch('tools.study.source_snapshot',return_value=original):
                with self.assertRaisesRegex(ValueError,'Source'):validate_lock(path)
            plan['case_ids'].append(plan['case_ids'][0])
            plan['lock_sha256']=content_hash({k:v for k,v in plan.items() if k!='lock_sha256'})
            atomic_json(path,plan)
            with self.assertRaisesRegex(ValueError,'unique'):validate_lock(path)

    def test_final_requires_honest_access_and_repeated_complete_schedule(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'final.json'
            with self.assertRaisesRegex(ValueError,'inspected'):self.freeze(path,stage='final')
            with self.assertRaisesRegex(ValueError,'three'):self.freeze(path,stage='final',acknowledge_inspected=True,repetitions=1)
            plan=self.freeze(path,stage='final',acknowledge_inspected=True)
            self.assertEqual(312,len(plan['case_ids']))
            self.assertEqual(12,len(plan['families']))
            self.assertEqual(2808,plan['execution_budget']['case_arm_attempts'])
            self.assertNotEqual(plan['schedule']['1'],plan['schedule']['2'])
            for schedule in plan['schedule'].values():
                self.assertEqual(sorted(plan['case_ids']),sorted(c['scenario_id'] for c in schedule))
            self.assertFalse(plan['scientific_claim_authorized'])

    def test_provenance_is_allowlisted_and_archives_exact_source_bytes(self):
        with patch.dict(os.environ,{'OPENROUTER_API_KEY':'DO_NOT_ARCHIVE_THIS','UNRELATED_SECRET':'HIDE'}):
            snapshot=source_snapshot()
        encoded=json.dumps(snapshot)
        self.assertNotIn('DO_NOT_ARCHIVE_THIS',encoded)
        self.assertNotIn('UNRELATED_SECRET',encoded)
        self.assertNotIn('.env',snapshot['files'])
        import hashlib
        for file in snapshot['files'].values():
            self.assertEqual(file['sha256'],hashlib.sha256(file['text'].encode('utf-8')).hexdigest())
        self.assertTrue(snapshot['runtime']['dependencies'])

    def ledger_plan(self):
        return {'lock_sha256':'abc','schedule':{'1':[{'scenario_id':'case','arms':['baseline','cyclic']}]}}

    def test_upfront_ledger_preserves_interrupted_attempt_without_rerun(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);plan=self.ledger_plan()
            ledger=AttemptLedger(p/'attempts.json',plan)
            self.assertEqual(2,len(ledger.value['attempts']))
            unit=ledger.unit(1,'case','baseline')
            row=p/'row.json'
            ledger.start(unit,row)
            atomic_json(row,{'study_lock_sha256':'abc','scenario_id':'case','errors':[],
                             'calls':[{'token_usage':{'total_tokens':12}}],'detected':True})
            restarted=AttemptLedger(p/'attempts.json',plan)
            interrupted=restarted.recover(restarted.unit(1,'case','baseline'))
            self.assertIsNone(interrupted['detected'])
            self.assertEqual(12,interrupted['token_usage']['total_tokens'])
            self.assertEqual('interrupted',interrupted['attempt_state'])
            with self.assertRaisesRegex(ValueError,'planned'):restarted.start(restarted.unit(1,'case','baseline'),row)
            self.assertEqual(interrupted,restarted.load_finished(restarted.unit(1,'case','baseline')))
            row.write_text('{}')
            with self.assertRaisesRegex(ValueError,'artifact changed'):restarted.load_finished(restarted.unit(1,'case','baseline'))

    def test_ledger_recovers_terminal_checkpoint_and_rejects_mixed_or_duplicate_units(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);plan=self.ledger_plan();ledger=AttemptLedger(p/'a.json',plan)
            unit=ledger.unit(1,'case','baseline');row=p/'r.json'
            ledger.start(unit,row)
            atomic_json(row,{'study_lock_sha256':'abc','attempt_state':'completed','calls':[],'detected':True})
            self.assertTrue(ledger.recover(unit)['detected'])
            self.assertEqual('completed',unit['state'])
            with self.assertRaisesRegex(ValueError,'different study'):AttemptLedger(p/'a.json',{**plan,'lock_sha256':'other'})
            ledger.value['attempts'].append(dict(unit));ledger.save()
            with self.assertRaisesRegex(ValueError,'duplicated'):AttemptLedger(p/'a.json',plan)

    def test_exclusive_output_lock_releases_after_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with exclusive_run(tmp):
                with self.assertRaisesRegex(ValueError,'Another process'):
                    with exclusive_run(tmp):pass
            with exclusive_run(tmp):pass

    def test_runner_interrupt_resume_keeps_all_units_and_never_reissues_terminal_calls(self):
        from tools.study import run
        class Interrupted:
            def invoke(self,*args,**kwargs):raise KeyboardInterrupt('Simulated process stop')
        class Failed:
            def invoke(self,*args,**kwargs):raise ValueError('Simulated provider failure; no API calls')
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            root=Path(tmp);path=root/'pilot.json';plan=self.freeze(path)
            with patch('tools.benchmark.build_investigation_graph',return_value=Interrupted()):
                with self.assertRaises(KeyboardInterrupt):run(path,root/'outputs')
            ledger=json.loads((root/'outputs/attempts.json').read_text())
            self.assertEqual(78,len(ledger['attempts']))
            self.assertEqual(1,sum(u['state']=='running' for u in ledger['attempts']))
            with patch('tools.benchmark.build_investigation_graph',return_value=Failed()):
                finished=run(path,root/'outputs')
            self.assertEqual(1,sum(u['state']=='interrupted' for u in finished['attempts']))
            self.assertEqual(77,sum(u['state']=='completed' for u in finished['attempts']))
            with patch('tools.benchmark.build_investigation_graph',return_value=Interrupted()) as graph:
                again=run(path,root/'outputs')
            self.assertEqual(finished,again)
            for arm in plan['arms']:
                summary=json.loads((root/'outputs/repetition_001'/arm/'summary.json').read_text())
                self.assertEqual(26,summary['detection']['attempted'])
                self.assertEqual(0,summary['detection']['scored'])
                self.assertEqual(26,summary['interaction_scoring']['metrics']['attempted_cases'])


if __name__=='__main__':unittest.main()

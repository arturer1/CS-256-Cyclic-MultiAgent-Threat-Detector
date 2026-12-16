import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.study import freeze,run
from test_resource_usage_study import UsageFixture

PROBE={}


class TimingStudyTests(unittest.TestCase):
    def test_scoped_full_session_and_resume_do_not_create_fast_new_trials(self):
        with tempfile.TemporaryDirectory(dir='reports') as temp,contextlib.redirect_stdout(io.StringIO()):
            planfile=Path(temp)/'plan.json';plan=freeze(planfile,dataset='data/architecture_renderer_v1/tasks.json')
            with patch('tools.structured_llm.get_llm',return_value=UsageFixture()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')):
                ledger=run(planfile,Path(temp)/'out')
            root=Path(temp)/'out/repetition_001';first=json.loads((root/'runtime_timing.json').read_text())
            PROBE.update(scope='Offline timer/export/resume fixtures, not measured model latency.',real_model_calls=0,live_tool_calls=0,first_session=first)
            self.assertEqual(24,first['new_attempts']);self.assertEqual(0,first['reused_attempts'])
            self.assertEqual(1,first['client_orchestration_concurrency'])
            self.assertEqual('evaluation_complete',first['status'])
            self.assertIsNone(first['judge_observed_seconds'])
            self.assertGreater(first['evaluation_function_observed_seconds'],first['new_attempt_wall_seconds'])
            self.assertGreaterEqual(first['case_loop_other_overhead_seconds'],0)
            row_bytes={}
            for arm in plan['arms']:
                summary=json.loads((root/arm/'summary.json').read_text());PROBE[arm]=summary
                timing=summary['runtime_timing']
                self.assertEqual(8,timing['metrics']['attempt_wall_seconds']['known'])
                self.assertEqual(0,timing['cases_with_inconsistent_serial_partition'])
                self.assertEqual(8,summary['evidence_access']['verified_source_access_cases'])
                for file in (root/arm).glob('*.json'):
                    if not file.stem.isdecimal():continue
                    row_bytes[file]=file.read_bytes();row=json.loads(row_bytes[file]);self.assertFalse(row['errors'])
                    t=row['runtime_timing'];self.assertAlmostEqual(t['attempt_wall_seconds'],t['before_graph_seconds']+t['graph_and_decisions_seconds']+t['after_graph_diagnostics_export_seconds'])
                    self.assertGreater(t['recording_seconds'],0)
                    for call in row['calls']:
                        payload=json.loads(call['messages'][1][1])
                        self.assertFalse({'runtime_timing','timing_progress','shared_preparation_timing'} & set(payload))
            with patch('tools.structured_llm.get_llm',side_effect=AssertionError('Resume must not issue model requests')):
                resumed=run(planfile,Path(temp)/'out')
            last=json.loads((root/'runtime_timing.json').read_text());PROBE['resume_session']=last
            self.assertEqual((0,24),(last['new_attempts'],last['reused_attempts']))
            self.assertEqual(0,last['new_attempt_wall_seconds'])
            self.assertNotEqual(first['session_id'],last['session_id'])
            self.assertEqual(2,len(list((root/'runtime_sessions').glob('*.json'))))
            self.assertTrue(all(file.read_bytes()==raw for file,raw in row_bytes.items()))
            self.assertEqual(len(ledger['attempts']),len(resumed['attempts']))


if __name__=='__main__':unittest.main()

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.study import freeze,run
from tools.audit import call_context
from test_backend_study import WireFixture

PROBE={}


class RepairFixture(WireFixture):
    def invoke(self,messages):
        result=super().invoke(messages)
        if call_context.get().get('role')=='synthesis' and len(messages)==2:
            result.content='{'
        return result


class QualityStudyTests(unittest.TestCase):
    def test_all_planned_outputs_and_repair_chains_are_exported(self):
        with tempfile.TemporaryDirectory(dir='reports') as temp,contextlib.redirect_stdout(io.StringIO()):
            planfile=Path(temp)/'plan.json';plan=freeze(planfile,dataset='data/architecture_renderer_v1/tasks.json')
            with patch('tools.structured_llm.get_llm',return_value=RepairFixture()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live inputs')):
                ledger=run(planfile,Path(temp)/'out')
            root=Path(temp)/'out/repetition_001'
            report=json.loads((root/'output_quality_comparison.json').read_text())
            PROBE['report']=report
            self.assertEqual(24,len(ledger['attempts']))
            self.assertEqual(8,report['planned_cases_per_arm'])
            for arm in plan['arms']:
                summary=json.loads((root/arm/'summary.json').read_text())
                PROBE[arm]=summary
                q=summary['output_quality'];self.assertEqual(0,q['missing_planned_slots'])
                self.assertEqual(0,q['unexpected_or_duplicate_slots'])
                s=q['by_role_phase']['synthesis:synthesis']
                self.assertEqual((8,0,8,8),(s['invocations_including_missing_planned'],s['first_pass_valid'],s['final_schema_valid'],s['repair_recovered_validity']))
                self.assertEqual(0,q['wire_retries_observed'])
                self.assertEqual(8,summary['evidence_access']['verified_source_access_cases'])
                for file in (root/arm).glob('*.json'):
                    if not file.stem.isdecimal():continue
                    r=json.loads(file.read_text());self.assertFalse(r['errors'])
                    self.assertEqual(4 if arm=='baseline' else 7,r['output_quality']['planned_invocations'])
                    self.assertEqual(5 if arm=='baseline' else 8,len(r['calls']))
                    first,second=[c for c in r['calls'] if c['role']=='synthesis']
                    self.assertEqual(first['invocation_id'],second['invocation_id'])


if __name__=='__main__':unittest.main()

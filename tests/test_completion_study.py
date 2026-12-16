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


class CompletionStudyTests(unittest.TestCase):
    def test_short_budget_keeps_partial_control_outcomes_and_complete_baseline(self):
        with tempfile.TemporaryDirectory(dir='reports') as temp,contextlib.redirect_stdout(io.StringIO()):
            path=Path(temp)/'pilot.json';plan=freeze(path,dataset='data/architecture_renderer_v1/tasks.json',max_iterations=3)
            with patch('tools.structured_llm.get_llm',return_value=UsageFixture()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')):
                ledger=run(path,Path(temp)/'out')
            root=Path(temp)/'out/repetition_001'
            report=json.loads((root/'completion_comparison.json').read_text())
            PROBE.update(scope='Offline partial-completion fixture, not measured detector accuracy.',real_model_calls=0,live_tool_calls=0,report=report)
            self.assertEqual(24,len(ledger['attempts']));self.assertEqual(8,report['planned_cases_per_arm'])
            for arm in plan['arms']:
                summary=json.loads((root/arm/'summary.json').read_text());PROBE[arm]=summary
                c=summary['completion_strata'];self.assertEqual(8,c['planned_cases'])
                expected='complete' if arm=='baseline' else 'partial'
                self.assertEqual(8,c['by_completion_dimension']['overall'][expected]['cases'])
                self.assertEqual(8,c['all_planned']['all_attempt_association']['attempted'])
                self.assertEqual(8,summary['evidence_access']['verified_source_access_cases'])
                for file in (root/arm).glob('*.json'):
                    if file.stem.isdecimal():self.assertFalse(json.loads(file.read_text())['errors'])
            self.assertEqual(8,report['paired_completion_cohorts']['cyclic_vs_baseline']['complete|partial']['cases'])
            self.assertEqual(8,report['paired_completion_cohorts']['cyclic_vs_baseline_revise']['partial|partial']['cases'])


if __name__=='__main__':unittest.main()

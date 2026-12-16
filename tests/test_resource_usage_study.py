import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.audit import transport_sink
from tools.study import freeze,run
from test_output_quality_study import RepairFixture

PROBE={}


class UsageFixture(RepairFixture):
    def invoke(self,messages):
        sink=transport_sink.get()
        def with_usage(event):
            if event.get('event')=='http_response':
                event['body']['usage']={'prompt_tokens':1,'completion_tokens':1,'total_tokens':2,'cost':.001}
            if sink:sink(event)
        token=transport_sink.set(with_usage)
        try:return super().invoke(messages)
        finally:transport_sink.reset(token)


class UsageStudyTests(unittest.TestCase):
    def test_complete_frozen_wire_cost_and_repair_accounting_exports(self):
        with tempfile.TemporaryDirectory(dir='reports') as temp,contextlib.redirect_stdout(io.StringIO()):
            path=Path(temp)/'plan.json';plan=freeze(path,dataset='data/architecture_renderer_v1/tasks.json')
            with patch('tools.structured_llm.get_llm',return_value=UsageFixture()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')):
                ledger=run(path,Path(temp)/'out')
            root=Path(temp)/'out/repetition_001'
            report=json.loads((root/'resource_usage_comparison.json').read_text())
            PROBE.update(scope='Offline synthetic usage/charge fixture, not measured API billing or detector accuracy.',real_model_calls=0,live_tool_calls=0,report=report)
            self.assertEqual(24,len(ledger['attempts']))
            for arm in plan['arms']:
                summary=json.loads((root/arm/'summary.json').read_text());PROBE[arm]=summary
                usage=summary['resource_usage'];count=40 if arm=='baseline' else 64
                self.assertEqual(8,usage['cases_with_complete_wire_token_coverage'])
                self.assertEqual(8,usage['cases_with_complete_reported_cost_coverage'])
                self.assertAlmostEqual(count*.001,usage['known_reported_cost'])
                self.assertEqual(count*2,usage['wire_attempts']['known_token_totals']['total_tokens'])
                self.assertEqual(16,usage['schema_repair_attempts']['known_token_totals']['total_tokens'])
                self.assertAlmostEqual(.008,usage['wire_schema_repair_attempts']['known_reported_cost'])
                self.assertEqual(0,usage['transport_retry_attempts']['attempts'])
                self.assertEqual(8,summary['evidence_access']['verified_source_access_cases'])
                for file in (root/arm).glob('*.json'):
                    if file.stem.isdecimal():self.assertFalse(json.loads(file.read_text())['errors'])
            self.assertAlmostEqual(0,report['contrasts']['cyclic_minus_baseline_revise']['complete_reported_cost_difference'])
            self.assertAlmostEqual(.024,report['contrasts']['cyclic_minus_baseline']['complete_reported_cost_difference'])


if __name__=='__main__':unittest.main()

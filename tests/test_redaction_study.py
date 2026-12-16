import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.study import freeze,run
from judge.runner import load_candidate,build_payload
from tools.redaction import VERSION
from test_resource_usage_study import UsageFixture

PROBE={}


class RedactionStudyTests(unittest.TestCase):
    def test_frozen_policy_source_witnesses_and_safe_judge_payloads(self):
        with tempfile.TemporaryDirectory(dir='reports') as temp,contextlib.redirect_stdout(io.StringIO()):
            path=Path(temp)/'pilot.json';plan=freeze(path,dataset='data/architecture_renderer_v1/tasks.json')
            self.assertEqual(VERSION,plan['redaction_policy'])
            with patch('tools.structured_llm.get_llm',return_value=UsageFixture()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')):
                ledger=run(path,Path(temp)/'out')
            root=Path(temp)/'out/repetition_001'
            PROBE.update(scope='Offline redaction/source/judge-payload persistence fixture; no model performance.',real_model_calls=0,live_tool_calls=0,arms={})
            self.assertEqual(24,len(ledger['attempts']))
            for arm in plan['arms']:
                summary=json.loads((root/arm/'summary.json').read_text());PROBE['arms'][arm]=summary
                self.assertEqual(8,summary['evidence_access']['verified_source_access_cases'])
                self.assertEqual(VERSION,summary['evaluation_identity']['redaction_policy'])
                for file in (root/arm).glob('*.json'):
                    if not file.stem.isdecimal():continue
                    row=json.loads(file.read_text());self.assertFalse(row['errors'])
                    self.assertEqual(build_payload(row),build_payload(load_candidate(file)))
                    self.assertNotIn('redaction_notice',build_payload(load_candidate(file)))
                    self.assertTrue(all(not c['_credential_redaction']['changed'] for c in row['calls']))


if __name__=='__main__':unittest.main()

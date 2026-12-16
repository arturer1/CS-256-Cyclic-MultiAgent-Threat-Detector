import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.study import freeze,run,validate_lock,content_hash,atomic_json
from tools.audit import call_context,transport_sink
from test_budget_volume import ShortModel

PROBE={}


class WireFixture(ShortModel):
    def invoke(self,messages):
        result=super().invoke(messages)
        from tools.study import runtime_configuration
        ctx=call_context.get();sink=transport_sink.get()
        if sink:
            common={**ctx,'http_id':ctx['call_id']+'-wire'}
            sink({**common,'event':'http_request','body':{'provider':runtime_configuration()['routing']}})
            sink({**common,'event':'http_response','status_code':200,'body':{'provider':'OfflineFixtureProvider','model':'offline-fixture-model'}})
        return result


class BackendStudyTests(unittest.TestCase):
    def test_frozen_three_arm_exports_routes_without_changing_source_access(self):
        with tempfile.TemporaryDirectory(dir='reports') as temp,contextlib.redirect_stdout(io.StringIO()):
            path=Path(temp)/'pilot.json';plan=freeze(path,dataset='data/architecture_renderer_v1/tasks.json')
            self.assertEqual('backend_provenance_v1',plan['backend_provenance_policy'])
            with patch('tools.structured_llm.get_llm',return_value=WireFixture()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')):
                ledger=run(path,Path(temp)/'out')
            self.assertEqual(24,len(ledger['attempts']))
            root=Path(temp)/'out/repetition_001'
            report=json.loads((root/'backend_comparison.json').read_text())
            PROBE['report']=report
            PROBE['arms']={arm:{'summary':json.loads((root/arm/'summary.json').read_text()),
                'cases':[{'scenario_id':r['scenario_id'],'errors':r.get('errors'),'call_roles':[(c.get('role'),c.get('attempt'),c.get('status')) for c in r['calls']],
                          'wire_requests':r['backend_provenance']['wire_requests']} for file in (root/arm).glob('*.json') if file.stem.isdecimal() for r in [json.loads(file.read_text())]]}
                for arm in plan['arms']}
            self.assertEqual(8,report['cohorts']['same_fully_reported_provider']['cases'])
            for arm in plan['arms']:
                summary=json.loads((root/arm/'summary.json').read_text())
                self.assertTrue(all(not c['errors'] for c in PROBE['arms'][arm]['cases']),PROBE['arms'][arm]['cases'])
                self.assertEqual(8,summary['backend_provenance']['complete_wire_identity_cases'])
                self.assertEqual(0,summary['backend_provenance']['request_policy_mismatch_cases'])
                self.assertEqual(8,summary['evidence_access']['verified_source_access_cases'])
                self.assertEqual(32 if arm=='baseline' else 56,summary['backend_provenance']['wire_requests'])
            plan['backend_provenance_policy']='fabricated-policy'
            plan['lock_sha256']=content_hash({k:v for k,v in plan.items() if k!='lock_sha256'})
            atomic_json(path,plan)
            with self.assertRaisesRegex(ValueError,'backend'):validate_lock(path)


if __name__=='__main__':unittest.main()

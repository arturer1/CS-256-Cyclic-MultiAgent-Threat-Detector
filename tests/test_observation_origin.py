import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.observation_origin import source_origins,notice
from tools.reporting import ScenarioRecorder


class OriginTests(unittest.TestCase):
    def fixture(self):
        evidence={'evidence_id':'unchanged','domain':'ip','raw_entry':'Authoritative answer captured for session','entities':[]}
        report={'structured_data':{'status':'complete','observation_origin':'synthetic'},'evidence':[evidence],
                'finding':{},'raw_analysis':'Synthetic binding'}
        return {'scenario_id':'private','calls':[],'errors':[],
                'result':{'ip_reports':[report],'threat_narrative':'A binding was captured.'}}

    def test_judge_keeps_blinding_and_explicit_origin_without_modifying_ids_or_sources(self):
        from judge.runner import build_payload
        row=self.fixture();original=copy.deepcopy(row)
        payload=build_payload(row)
        self.assertEqual(payload['observation_origins']['ip'],['synthetic'])
        self.assertIn('SYNTHETIC EVIDENCE',payload['observation_origin_notice'])
        self.assertEqual(payload['source_evidence'][0]['evidence_id'],'unchanged')
        self.assertEqual(payload['source_evidence'][0]['observation_origin'],'synthetic')
        self.assertNotIn('private',json.dumps(payload))
        self.assertEqual(row,original)

    def test_text_exports_have_unavoidable_synthetic_origin_and_unknown_is_not_measured(self):
        row=self.fixture()
        with tempfile.TemporaryDirectory() as tmp:
            recorder=ScenarioRecorder(tmp,0,row);recorder.finish()
            for path in (Path(tmp)/'0000.txt',Path(tmp)/'0000/agents/ip.txt'):
                self.assertIn('SYNTHETIC EVIDENCE',path.read_text())
        row['result']['ip_reports'][0]['structured_data'].pop('observation_origin')
        self.assertEqual(source_origins(row['result'])['ip'],['unknown'])
        self.assertNotIn('measured',source_origins(row['result'])['ip'])

    def test_synthesis_context_and_final_export_preserve_origin_in_both_profiles(self):
        from tools.analysis_engine import synthesize
        row=self.fixture();finding={'status':'complete','verdict':'benign','severity':'low','confidence':.5,
            'summary':'Test','evidence_ids':['unchanged'],'recommendations':[],'correlated':False,
            'correlation_confidence':.5,'relationship_ids':[],'hypotheses':[]}
        row['result']['ip_reports'][0]['finding']={k:v for k,v in finding.items() if k not in ('correlated','correlation_confidence','relationship_ids','hypotheses')}
        for profile in (None,'one_source_review_v1'):
            with patch('tools.analysis_engine.invoke_validated',return_value=(finding,{})) as call:
                state=copy.deepcopy(row['result']);state['revision_control_policy']=profile
                result=synthesize(state)
            self.assertEqual(call.call_args.args[1]['observation_origins']['ip'],['synthetic'])
            self.assertIn('SYNTHETIC EVIDENCE',result['threat_narrative'])


if __name__=='__main__':unittest.main()

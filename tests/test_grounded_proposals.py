import copy
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from state.findings import Incident
from state.interactions import GroundedIncident,validate_interactions
from tools.structured_llm import invoke_validated
from tools.evidence import record,relationships
from tools.workflow import build_investigation_graph
from tools.audit import audit_sink


class Fixed:
    def __init__(self,value):self.value=value;self.calls=0
    def invoke(self,messages):
        self.calls+=1
        return SimpleNamespace(content=json.dumps(self.value),usage_metadata={'input_tokens':1,'output_tokens':1,'total_tokens':2})


class GroundedProposalTests(unittest.TestCase):
    def fixture(self):
        email='From: ops@example.org\nTo: alice@example.org\nSubject: Session\n\nContinue at https://mail.example/x'
        records=[record('email','message',email,'2026-01-01T00:00:00Z'),
            record('email','receiver','Trusted receiver time 2026-01-03T00:00:00Z','2026-01-03T00:00:00Z'),
            record('ip','binding','mail.example maps to 192.0.2.1, valid through 2026-01-04','2025-12-31T00:00:00Z'),
            record('log','request','alice POST /x destination 192.0.2.1','2026-01-03T00:01:00Z')]
        ids=[r['evidence_id'] for r in records]
        value={'status':'complete','verdict':'malicious','severity':'high','confidence':.8,'summary':'Offline contract fixture.',
            'evidence_ids':ids,'recommendations':[],'correlated':True,'correlation_confidence':.8,'relationship_ids':[],'hypotheses':[],
            'interactions':[{'hostname':'mail.example','destination_ip':'192.0.2.1','user_id':'alice','path':'/x',
                'log_evidence_id':records[-1]['evidence_id'],'evidence_ids':ids}]}
        return email,records,value

    def test_grounded_interaction_survives_no_heuristic_candidate_but_legacy_and_invented_ids_still_fail(self):
        _,records,value=self.fixture();self.assertEqual([],relationships(records))
        context={'evidence':{'records':records,'omitted_evidence_ids':[]},'relationships':[]};ids=[r['evidence_id'] for r in records]
        model=Fixed(value)
        result,_=invoke_validated(GroundedIncident,context,ids,role='synthesis',llm=model,
            output_validator=lambda finding:validate_interactions(finding,records))
        self.assertTrue(result['correlated']);self.assertEqual(1,model.calls)
        legacy={k:v for k,v in value.items() if k!='interactions'}
        with self.assertRaisesRegex(ValueError,'cited cross-domain'):invoke_validated(Incident,context,ids,role='synthesis',llm=Fixed(legacy))
        wrong=copy.deepcopy(value);wrong['relationship_ids']=['invented']
        with self.assertRaisesRegex(ValueError,'Unknown relationship'):invoke_validated(GroundedIncident,context,ids,role='synthesis',llm=Fixed(wrong))

    def test_all_three_workflows_share_grounded_instructions_and_allow_supported_no_candidate_output(self):
        email,records,value=self.fixture();prepared={d:{'structured_data':{'status':'complete'},
            'evidence':[r for r in records if r['domain']==d]} for d in ('email','log','ip')}
        systems=[]
        class Model:
            def invoke(self,messages):
                context=json.loads(messages[1][1])
                if 'relationships' in context:return SimpleNamespace(content=json.dumps(value))
                response={k:copy.deepcopy(v) for k,v in value.items() if k in ('status','verdict','severity','confidence','summary','evidence_ids','recommendations')}
                response['evidence_ids']=[e['evidence_id'] for e in context['evidence']['records']]
                return SimpleNamespace(content=json.dumps(response))
        for arm in ('baseline','baseline_revise','cyclic'):
            calls=[];token=audit_sink.set(calls.append)
            try:
                with patch('tools.structured_llm.get_llm',return_value=Model()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')):
                    result=build_investigation_graph(arm=='cyclic',revision_control=arm!='baseline').invoke({
                        'raw_inputs':{'email':email,'log':'local.json','ip':'192.0.2.1'},'prepared_inputs':copy.deepcopy(prepared),
                        'require_complete_evidence':True,'structured_interactions':True,'iteration_count':0,'max_iterations':12},config={'recursion_limit':32})
                self.assertTrue(result['incident']['correlated']);self.assertEqual([],result['relationships'])
                systems.append(calls[-1]['messages'][0][1])
                self.assertIn('heuristic relationship IDs are optional',systems[-1])
                self.assertNotIn('Cite relationship IDs\nand their evidence when asserting correlation.',systems[-1])
                self.assertEqual(4 if arm=='baseline' else 7,len(calls))
            finally:audit_sink.reset(token)
        self.assertEqual(systems,[systems[0]]*3)


if __name__=='__main__':unittest.main()

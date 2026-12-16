import copy
import hashlib
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import tiktoken
from tools.evidence_policy import preflight,check_requests
from tools.audit import audit_sink
from tools.workflow import build_investigation_graph
from tools.benchmark import assemble_inputs
from tools.request_policy import limits

REPORT = {}


class FullRepairModel:
    """Near-allowance output and one citation repair; no provider or accuracy claim."""
    def __init__(self):self.failed=False
    def invoke(self,messages):
        context=json.loads(messages[1][1]);ids=[e['evidence_id'] for e in context['evidence']['records']]
        result={'status':'complete','verdict':'benign','severity':'low','confidence':.5,
            'summary':'Observation','evidence_ids':ids[:1],'recommendations':[]}
        if 'relationships' in context:
            result.update(correlation_confidence=.5,hypotheses=[],interactions=[])
            if 'association_contract' in context:
                result.update(association_answer='supported_negative',association_reason='Offline capacity fixture.')
            else:
                result.update(correlated=False,relationship_ids=[])
            if not self.failed:
                result['evidence_ids']=['invalid-citation'];self.failed=True
        encoder=tiktoken.get_encoding('cl100k_base');low,high=1,limits()['output_tokens']*2
        while low<high:
            middle=(low+high+1)//2;result['summary']='Observation '*middle
            if len(encoder.encode(json.dumps(result)))<=limits()['output_tokens']:low=middle
            else:high=middle-1
        result['summary']='Observation '*low
        return SimpleNamespace(content=json.dumps(result),usage_metadata={'input_tokens':1,'output_tokens':len(encoder.encode(json.dumps(result))),'total_tokens':1+len(encoder.encode(json.dumps(result)))})


class EvidenceAccessRuntimeTests(unittest.TestCase):
    def test_all_cases_fit_and_largest_sources_preserve_facts_in_all_arms_orders_and_repairs(self):
        encoder=tiktoken.get_encoding('cl100k_base');plan=json.loads(Path('docs/EVALUATION_PLAN.json').read_text())
        proofs={};runs=[]
        for identifier in ('DS_CONTROLLED','DS_UNCERTAINTY','DS_MECHANISM','DS_RENDERER','DS_PRESENTATION'):
            component=next(d for d in plan['datasets'] if d['id']==identifier);path=Path(component['path']);cases=json.loads(path.read_text());bundles={}
            for case in cases:
                raw=(path.parent/case['frozen_inputs']['file']).read_bytes()
                self.assertEqual(case['frozen_inputs']['sha256'],hashlib.sha256(raw).hexdigest())
                bundles[case['scenario_id']]=json.loads(raw)
            proof=preflight(bundles);self.assertEqual(len(cases),proof['cases']);proofs[identifier]=proof
            def cost(case):
                return sum(len(encoder.encode(json.dumps(e,ensure_ascii=False),disallowed_special=()))+4 for part in bundles[case['scenario_id']].values() for e in part['evidence'])
            case=max(cases,key=cost);original=bundles[case['scenario_id']]
            for reverse in (False,True):
                bundle=copy.deepcopy(original)
                if reverse:
                    for part in bundle.values():part['evidence'].reverse()
                self.assertEqual(preflight({'case':original}),preflight({'case':bundle}))
                for arm in ('baseline','baseline_revise','cyclic'):
                    calls=[];token=audit_sink.set(calls.append)
                    try:
                        with patch('tools.structured_llm.get_llm',return_value=FullRepairModel()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')):
                            result=build_investigation_graph(arm=='cyclic',revision_control=arm!='baseline').invoke({
                                'raw_inputs':assemble_inputs(case),'prepared_inputs':copy.deepcopy(bundle),'require_complete_evidence':True,
                                'assessment_context':bundle['email']['structured_data']['assessment_context'],
                                'structured_interactions':True,'association_uncertainty':case['schema_version'] in (11,12,13),
                                'iteration_count':0,'max_iterations':12},config={'recursion_limit':32})
                        checked=check_requests(calls,original)
                        self.assertTrue(checked['passed'],checked)
                        available=sum(part['structured_data'].get('status')!='unavailable' for part in bundle.values())
                        self.assertEqual(2+available*(1 if arm=='baseline' else 2),len(calls))
                        self.assertEqual(1,sum(c.get('is_repair',False) for c in calls))
                        self.assertTrue(all(c['estimated_prompt_tokens']<=c['prompt_budget'] for c in calls))
                        expected='partial' if any(part['structured_data'].get('status') in ('partial','unavailable') for part in bundle.values()) else 'complete'
                        self.assertEqual(expected,result['incident']['status'])
                        self.assertFalse(result['omitted_evidence_ids'])
                        runs.append({'component':identifier,'case_id':case['scenario_id'],'reverse_source_order':reverse,'arm':arm,
                            'requests':len(calls),'maximum_estimated_prompt_tokens':max(c['estimated_prompt_tokens'] for c in calls),'request_source_check':checked})
                    finally:audit_sink.reset(token)
        self.assertEqual(30,len(runs));self.assertEqual(2268,sum(p['cases'] for p in proofs.values()))
        REPORT.update(version='full_source_access_runtime_probe_v1',preflights=proofs,runs=runs,real_model_calls=0,live_tool_calls=0,
            scope='All current frozen source unions, plus source-largest cases in each component, both evidence orders, all three arms and one full-output citation repair. Engineering fixtures, not empirical accuracy or a guarantee for every possible output/provider tokenizer.')


if __name__=='__main__':unittest.main()

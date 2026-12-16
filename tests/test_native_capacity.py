import copy
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import tiktoken

from tools.audit import audit_sink
from tools.benchmark import assemble_inputs
from tools.evidence import select_records
from tools.generalization_dataset import validate_dataset
from tools.request_policy import limits
from tools.workflow import build_investigation_graph


class FullNativeModel:
    """Valid near-allowance synthetic responses; no provider or accuracy claim."""
    def invoke(self,messages):
        context=json.loads(messages[1][1])
        ids=[r['evidence_id'] for r in context['evidence']['records']]
        response={'status':'complete','verdict':'benign','severity':'low','confidence':.5,
                  'summary':'Observation','evidence_ids':ids[:1],'recommendations':[]}
        if 'relationships' in context:
            response.update(correlation_confidence=.5,hypotheses=[],interactions=[],
                            association_answer='supported_negative',association_reason='Synthetic capacity fixture; no detector result.')
        encoder=tiktoken.get_encoding('cl100k_base');low,high=1,limits()['output_tokens']*2
        while low<high:
            middle=(low+high+1)//2;response['summary']='Observation '*middle
            if len(encoder.encode(json.dumps(response)))<=limits()['output_tokens']:low=middle
            else:high=middle-1
        response['summary']='Observation '*low
        size=len(encoder.encode(json.dumps(response)))
        assert size<=limits()['output_tokens']
        return SimpleNamespace(content=json.dumps(response),usage_metadata={'input_tokens':1,'output_tokens':size,'total_tokens':size+1})


class NativeCapacityTests(unittest.TestCase):
    def test_every_native_mechanism_and_renderer_fits_all_arms_with_full_outputs(self):
        encoder=tiktoken.get_encoding('cl100k_base')
        for kind in ('mechanism','renderer'):
            path=Path(f'data/architecture_{kind}_v1/tasks.json');cases=json.loads(path.read_text())
            bundles=validate_dataset(cases,path)
            # Cover all mechanism/format transitions, using the largest frozen
            # source in each split rather than a convenient tiny example.
            selected=[max((c for c in cases if c['split']==split),key=lambda c:len(encoder.encode(json.dumps(bundles[c['scenario_id']]))))
                      for split in ('development','validation','test')]
            for case in selected:
                bundle=bundles[case['scenario_id']]
                for part in bundle.values():
                    self.assertFalse(select_records(part['evidence'])['omitted_evidence_ids'])
                for arm in ('baseline','baseline_revise','cyclic'):
                    with self.subTest(cohort=kind,split=case['split'],arm=arm):
                        calls=[];token=audit_sink.set(calls.append)
                        try:
                            with patch('tools.structured_llm.get_llm',return_value=FullNativeModel()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live preparation')):
                                state=build_investigation_graph(arm=='cyclic',revision_control=arm!='baseline').invoke({
                                    'raw_inputs':assemble_inputs(case),'prepared_inputs':copy.deepcopy(bundle),
                                    'assessment_context':bundle['email']['structured_data']['assessment_context'],
                                    'structured_interactions':True,'association_uncertainty':True,'iteration_count':0,'max_iterations':12},config={'recursion_limit':32})
                            self.assertEqual('evidence_aware_incident_v1',state['output_contract'])
                            self.assertEqual('complete',state['incident']['status'])
                            self.assertFalse(state['omitted_evidence_ids'])
                            self.assertFalse(state['investigation_limits'])
                            self.assertEqual(4 if arm=='baseline' else 7,len(calls))
                            self.assertTrue(all(c['estimated_prompt_tokens']<=c['prompt_budget'] for c in calls))
                            for domain in ('email','log','ip'):
                                self.assertEqual(bundle[domain]['evidence'],state[domain+'_reports'][0]['evidence'])
                        finally:audit_sink.reset(token)


if __name__=='__main__':unittest.main()

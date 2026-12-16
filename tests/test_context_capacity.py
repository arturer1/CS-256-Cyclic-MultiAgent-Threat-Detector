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
from tools.peer_context import compact_peer_context
from tools.raw_observation_dataset import validate_dataset
from tools.workflow import build_investigation_graph
from tools.request_policy import limits


class BoundedModel:
    """Valid outputs filling the declared allowance; no provider involved."""
    def invoke(self,messages):
        context=json.loads(messages[1][1]);ids=[r['evidence_id'] for r in context['evidence']['records']]
        result={'status':'complete','verdict':'benign','severity':'low','confidence':.5,
            'summary':'Evidence','evidence_ids':ids[:1],'recommendations':[]}
        if 'relationships' in context:
            result.update(correlated=False,correlation_confidence=.5,relationship_ids=[],hypotheses=[],interactions=[])
            if 'association_contract' in context:
                result.update(association_answer='supported_negative',association_reason='Offline capacity fixture.')
            if context.get('association_contract','').startswith('association_assessment_v2'):
                result.pop('correlated');result.pop('relationship_ids')
        encoder=tiktoken.get_encoding('cl100k_base');low,high=1,limits()['output_tokens']*2
        while low<high:
            midpoint=(low+high+1)//2;result['summary']='Evidence '*midpoint
            if len(encoder.encode(json.dumps(result)))<=limits()['output_tokens']:low=midpoint
            else:high=midpoint-1
        result['summary']='Evidence '*low
        size=len(encoder.encode(json.dumps(result)))
        assert size<=limits()['output_tokens']
        return SimpleNamespace(content=json.dumps(result),usage_metadata={'input_tokens':1,'output_tokens':size,'total_tokens':size+1})


class ContextCapacityTests(unittest.TestCase):
    def test_compact_relation_fields_are_reconstructable_from_unchanged_source_records(self):
        from tools.analysis_engine import synthesize
        from tools.evidence import record,relationships,utc_time
        records=[record(d,d,'192.0.2.1','2026-09-01T09:00:00Z',role=d+'_artifact') for d in ('email','log','ip')]
        finding={'status':'complete','verdict':'benign','severity':'low','confidence':.5,
            'summary':'Observation','evidence_ids':[r['evidence_id'] for r in records],'recommendations':[]}
        state={d+'_reports':[{'evidence':[r],'finding':finding,'structured_data':{'status':'complete'}}] for d,r in zip(('email','log','ip'),records)}
        incident={**finding,'correlated':False,'correlation_confidence':.5,'relationship_ids':[],'hypotheses':[]}
        with patch('tools.analysis_engine.invoke_validated',return_value=(incident,{})) as call:
            result=synthesize(state)
        context=call.call_args.args[1];original={r['relationship_id']:r for r in relationships(records)}
        public=context['evidence']['records']
        self.assertEqual('indexed_co_occurrences_v2',context['relationship_metadata']['format'])
        for compact in context['relationships']:
            a,b=[public[index] for index in compact['evidence_indices']]
            restored={'relationship_id':compact['relationship_id'],
                'evidence_ids':[a['evidence_id'],b['evidence_id']],
                'entities':sorted(set(a['entities'])&set(b['entities'])),
                'roles':[a.get('role','unknown'),b.get('role','unknown')],
                'temporal_support':'within_window' if utc_time(a.get('timestamp')) and utc_time(b.get('timestamp')) else 'unknown',
                'kind':'co_occurrence'}
            self.assertEqual(restored,original[compact['relationship_id']])
        self.assertEqual(result['relationships'],relationships(records))

    def test_peer_compaction_is_lossless_and_preserves_all_query_scopes(self):
        peers=[]
        for i in range(3):
            peers.append({'inquiry_id':str(i),'target_agent':'log_node','ioc_value':str(i),'answer':'observed',
                'finding':{'summary':'Long source assessment','evidence_ids':['e']},'finding_scope':'source-wide',
                'property_assessments':[{'result':'unknown'}],'property_scope_notice':'scope','evidence':[{'evidence_id':'e'}]})
        before=copy.deepcopy(peers);packed=compact_peer_context(peers)
        self.assertEqual(peers,before)
        self.assertEqual(len(packed['peer_source_assessments']),1)
        self.assertEqual(len(packed['peer_answers']),3)
        assessments={a['assessment_id']:a for a in packed['peer_source_assessments']}
        for original,answer in zip(peers,packed['peer_answers']):
            restored={k:v for k,v in answer.items() if k!='assessment_id'}
            restored.update({k:v for k,v in assessments[answer['assessment_id']].items() if k not in ('assessment_id','target_agent')})
            self.assertEqual(restored,{k:v for k,v in original.items() if k!='evidence'})

    def test_competing_source_cases_fit_all_three_arms_with_full_allowance_findings(self):
        path=Path('data/architecture_v7/tasks.json');cases=json.loads(path.read_text());bundles=validate_dataset(cases,path)
        encoder=tiktoken.get_encoding('cl100k_base')
        ranked=sorted(cases,key=lambda c:len(encoder.encode(json.dumps(bundles[c['scenario_id']]))),reverse=True)
        selected=[];families=set()
        for c in ranked:
            if c['family_id'] not in families and c['scenario_type']=='binding':
                selected.append(c);families.add(c['family_id'])
            if len(selected)==3:break
        selected.append(next(c for c in cases if c['variant']=='a00'))
        for case in selected:
            bundle=bundles[case['scenario_id']]
            evidence=[e for part in bundle.values() for e in part['evidence']]
            self.assertFalse(select_records(evidence)['omitted_evidence_ids'])
            for arm in ('baseline','baseline_revise','cyclic'):
                with self.subTest(case=case['scenario_id'],arm=arm):
                    calls=[];token=audit_sink.set(calls.append)
                    try:
                        with patch('tools.structured_llm.get_llm',return_value=BoundedModel()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')):
                            state=build_investigation_graph(arm=='cyclic',revision_control=arm!='baseline').invoke({
                                'raw_inputs':assemble_inputs(case),'prepared_inputs':copy.deepcopy(bundle),
                                'assessment_context':bundle['email']['structured_data']['assessment_context'],
                                'structured_interactions':True,'association_uncertainty':True,'iteration_count':0,'max_iterations':12},config={'recursion_limit':32})
                        self.assertEqual(state['incident']['status'],'complete')
                        self.assertFalse(state['omitted_evidence_ids'])
                        self.assertFalse(state['investigation_limits'])
                        self.assertEqual(len(calls),4 if arm=='baseline' else 7)
                        self.assertTrue(all(c['estimated_prompt_tokens']<=c['prompt_budget'] for c in calls))
                    finally:audit_sink.reset(token)


if __name__=='__main__':unittest.main()

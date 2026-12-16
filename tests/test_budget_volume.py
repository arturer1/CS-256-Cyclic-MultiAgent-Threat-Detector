"""Offline work-limit probes on source-selected high-query-volume cases."""
import copy
import hashlib
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from tools.benchmark import assemble_inputs
from tools.workflow import build_investigation_graph
from tools.audit import audit_sink
from tools.investigation_budget import completion

PROBE = {}


class ShortModel:
    def invoke(self, messages):
        context = json.loads(messages[1][1])
        ids = [e['evidence_id'] for e in context['evidence']['records']]
        output = {'status':'complete','verdict':'benign','severity':'low','confidence':.5,
            'summary':'Offline scheduling fixture; no detector accuracy claim.', 'evidence_ids':ids[:1],'recommendations':[]}
        if 'relationships' in context:
            output.update(correlated=False,correlation_confidence=.5,relationship_ids=[],hypotheses=[])
            if 'interaction_contract' in context: output['interactions']=[]
            if 'association_contract' in context:
                output.update(association_answer='supported_negative',association_reason='Offline scheduling fixture.')
            if context.get('association_contract','').startswith('association_assessment_v2'):
                output.pop('correlated');output.pop('relationship_ids')
        return SimpleNamespace(content=json.dumps(output), usage_metadata={'input_tokens':1,'output_tokens':1,'total_tokens':2})


class BudgetVolumeTests(unittest.TestCase):
    def test_declared_profiles_expose_query_truncation_and_keep_sources_and_scheduled_reviews(self):
        plan=json.loads(Path('docs/EVALUATION_PLAN.json').read_text())
        profiles=plan['investigation_budget_policy']['supporting_sensitivity_profiles']
        rows=[]
        for component in ('DS_CONTROLLED','DS_UNCERTAINTY','DS_MECHANISM','DS_RENDERER','DS_PRESENTATION'):
            item=next(d for d in plan['datasets'] if d['id']==component);path=Path(item['path'])
            cases=json.loads(path.read_text());choices=[]
            for case in cases:
                if case['split']!='development':continue
                raw=(path.parent/case['frozen_inputs']['file']).read_bytes()
                self.assertEqual(case['frozen_inputs']['sha256'],hashlib.sha256(raw).hexdigest())
                bundle=json.loads(raw)
                initial={'raw_inputs':assemble_inputs(case),'prepared_inputs':bundle,'communication_enabled':True}
                count=completion(initial)['known_candidate_inquiries']
                choices.append((count,case['scenario_id'],case,bundle))
            count,sid,case,bundle=max(choices,key=lambda v:(v[0],v[1]))
            original=copy.deepcopy(bundle)
            for label,limits in profiles.items():
                for arm in ('baseline','baseline_revise','cyclic'):
                    events=[];token=audit_sink.set(events.append)
                    try:
                        with patch('tools.structured_llm.get_llm',return_value=ShortModel()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')):
                            result=build_investigation_graph(arm=='cyclic',revision_control=arm!='baseline').invoke({
                                'raw_inputs':assemble_inputs(case),'prepared_inputs':copy.deepcopy(bundle),
                                'assessment_context':bundle['email']['structured_data']['assessment_context'],
                                'structured_interactions':True,'association_uncertainty':case['schema_version'] in (11,12,13),
                                'iteration_count':0,**limits},config={'recursion_limit':max(32,limits['max_iterations']+4)})
                        info=result['investigation_completion']
                        self.assertLessEqual(info['iterations_used'],limits['max_iterations'])
                        self.assertLessEqual(info['issued_inquiries'],limits['max_inquiries'])
                        self.assertTrue(info['candidate_enumeration_complete'])
                        if arm=='cyclic':
                            self.assertEqual(count,info['known_candidate_inquiries'])
                            self.assertEqual(count,info['issued_inquiries']+len(info['unissued_queries']))
                        if label=='short_iterations' and arm!='baseline':
                            self.assertFalse(info['scheduled_work_completed'])
                            self.assertEqual('partial',result['incident']['status'])
                        else:self.assertTrue(info['scheduled_work_completed'])
                        if label=='no_peer_queries' and arm=='cyclic':
                            self.assertEqual(0,info['issued_inquiries'])
                            self.assertEqual(count,len(info['unissued_queries']))
                            self.assertIn('inquiry_limit',info['stop_reasons'])
                        for domain,part in bundle.items():
                            self.assertEqual(part['evidence'],result[domain+'_reports'][0]['evidence'])
                        self.assertEqual(bundle,original)
                        rows.append({'component':component,'case_id':sid,'selection_candidate_count':count,
                            'profile':label,'arm':arm,'logical_model_calls':sum(e.get('attempt')==1 for e in events),
                            'incident_status':result['incident']['status'],'completion':info,
                            'estimated_prompt_max':max((e['estimated_prompt_tokens'] for e in events),default=0)})
                    finally:audit_sink.reset(token)
        self.assertEqual(75,len(rows))
        PROBE.update(version='offline_budget_stress_v1', profiles=profiles, rows=rows,
            real_model_calls=0,live_tool_calls=0,
            scope='Largest scripted-query count among development cases in each retained candidate component; source selection precedes outcomes. Short synthetic model responses test scheduling/diagnostics, not full-output capacity or model correctness. Reported token usage is a fixture. No empirical architecture accuracy or budget advantage inferred.')


if __name__=='__main__': unittest.main()

import contextlib,copy,io,json,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from tools.audit import audit_sink,call_context
from tools.benchmark import assemble_inputs
from tools.workflow import build_investigation_graph
from tools.study import freeze,run,validate_lock,atomic_json,content_hash
from tools.task_interface import VERSION
from test_context_capacity import BoundedModel
from test_backend_study import WireFixture
from assess_pilot_readiness import main as assess_cli

PROBE={}


class InterfaceIntegrationTests(unittest.TestCase):
    def test_positive_two_event_repair_fits_real_sources_full_findings_and_all_arms(self):
        self.positive_repair_fixture(Path('data/architecture_v7/tasks.json'))

    def test_largest_positive_extra_identity_view_fits_repair_with_full_findings(self):
        plan=json.loads(Path('docs/EVALUATION_PLAN.json').read_text())
        path=Path(next(d['path'] for d in plan['datasets'] if d['id']=='DS_PRESENTATION'))
        self.positive_repair_fixture(path,view='extra_identity')

    def test_deep_alias_configuration_positive_repair_fits_all_arms(self):
        self.positive_repair_fixture(Path('data/architecture_configuration_v2/tasks.json'),link_count=1,shape='deep_alias')

    def test_composed_alias_translation_configuration_repair_fits_all_arms(self):
        self.positive_repair_fixture(Path('data/architecture_configuration_v2/tasks.json'),link_count=1,shape='alias_translation')

    def positive_repair_fixture(self,path,view=None,link_count=2,shape=None):
        cases=json.loads(path.read_text(encoding='utf-8'))
        gold=json.loads(path.with_name('links_v1.json').read_text())['cases']
        choices=[c for c in cases if len(gold[c['scenario_id']]['links'])==link_count and
                 (not shape or c['generalization_groups'].get('identity_structure')==[shape]) and
                 (c.get('presentation',{}).get('view')==view if view else c['split']=='development')]
        case=max(choices,key=lambda c:(path.parent/c['frozen_inputs']['file']).stat().st_size)
        bundle=json.loads((path.parent/case['frozen_inputs']['file']).read_text());original=copy.deepcopy(bundle)
        links=gold[case['scenario_id']]['links']
        class Model(BoundedModel):
            def invoke(self,messages):
                context=json.loads(messages[1][1])
                if 'relationships' not in context:return super().invoke(messages)
                value={'status':'complete','verdict':'malicious','severity':'low','confidence':.5,'summary':'Offline positive capacity fixture.',
                    'evidence_ids':sorted({e for link in links for e in link['evidence_ids']}),'recommendations':[],
                    'correlated':True,'correlation_confidence':.5,'relationship_ids':[],'hypotheses':[],'interactions':copy.deepcopy(links),
                    'association_answer':'supported_positive','association_reason':'Two source-grounded fixture associations.'}
                domains={r['evidence_id']:r['domain'] for r in context['evidence']['records']}
                value.pop('correlated');value.pop('relationship_ids');value['evidence_ids']=[]
                value['interactions']=[{**{k:v for k,v in link.items() if k not in ('evidence_ids','log_evidence_id')},
                    'email_evidence_ids':[e for e in link['evidence_ids'] if domains[e]=='email'],
                    'log_evidence_ids':[link['log_evidence_id']]+[e for e in link['evidence_ids'] if domains[e]=='log' and e!=link['log_evidence_id']],
                    'ip_evidence_ids':[e for e in link['evidence_ids'] if domains[e]=='ip']} for link in links]
                if len(messages)==2:
                    for link in value['interactions']:link['ip_evidence_ids']=[]
                return SimpleNamespace(content=json.dumps(value),response_metadata={})
        for arm in ('baseline','baseline_revise','cyclic'):
            events=[];token=audit_sink.set(events.append)
            try:
                with patch('tools.structured_llm.get_llm',return_value=Model()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')):
                    result=build_investigation_graph(arm=='cyclic',revision_control=arm!='baseline').invoke({
                        'raw_inputs':assemble_inputs(case),'prepared_inputs':copy.deepcopy(bundle),
                        'assessment_context':bundle['email']['structured_data']['assessment_context'],
                        'structured_interactions':True,'association_uncertainty':True,'require_complete_evidence':True,'iteration_count':0,'max_iterations':12},config={'recursion_limit':32})
                def normalized(values):
                    return [{**v,'evidence_ids':sorted(v['evidence_ids'])} for v in values]
                self.assertEqual(normalized(links),normalized(result['incident']['interactions']));self.assertEqual(original,bundle)
                self.assertEqual(5 if arm=='baseline' else 8,len(events))
                self.assertTrue(all(e['estimated_prompt_tokens']<=e['prompt_budget'] for e in events))
                repairs=[e for e in events if e['is_repair']];self.assertEqual(1,len(repairs))
                self.assertIn('ip_evidence_ids',repairs[0]['messages'][-1][1])
                PROBE.setdefault('positive_repair_capacity',[]).append({'path':str(path),'view':view,'case':case['scenario_id'],'arm':arm,
                    'maximum_prompt_tokens':max(e['estimated_prompt_tokens'] for e in events),
                    'compact_feedback':'allowed_id_examples' not in repairs[0]['messages'][-1][1],
                    'source_records_unchanged':original==bundle,'supported_links_retained':len(result['incident']['interactions'])})
            finally:audit_sink.reset(token)

    def test_frozen_pilot_binds_interface_and_criteria_and_offline_cli_reports_unknown_cost(self):
        with tempfile.TemporaryDirectory(dir='reports') as temp,contextlib.redirect_stdout(io.StringIO()):
            root=Path(temp);planfile=root/'pilot.json';out=root/'out'
            plan=freeze(planfile,dataset='data/architecture_v7/tasks.json')
            self.assertEqual(VERSION,plan['task_interface_policy']['version'])
            self.assertEqual('evidence_aware_incident_v1',plan['preflight_identity']['output_contract'])
            self.assertFalse(plan['development_readiness_policy']['require_cyclic_advantage'])
            class UnknownActivityWire(WireFixture):
                def invoke(self,messages):
                    response=super().invoke(messages)
                    if 'relationships' in json.loads(messages[1][1]):
                        body=json.loads(response.content);body['verdict']='unknown';response.content=json.dumps(body)
                    return response
            with patch('tools.structured_llm.get_llm',return_value=UnknownActivityWire()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')),patch('tools.association_policy.association_answer',side_effect=AssertionError('No reference answers in model pipeline')):run(planfile,out)
            report=root/'readiness.json'
            with patch('sys.argv',['assess_pilot_readiness.py',str(planfile),'--run-dir',str(out),'--output',str(report)]):assess_cli()
            result=json.loads(report.read_text());PROBE.update(result)
            self.assertTrue(result['request_invariants']['passed'],result['request_invariants'])
            for arm in result['arms'].values():
                self.assertEqual(26,arm['valid_final_outputs'])
                self.assertTrue(arm['checks']['final_validity_target'])
                self.assertTrue(arm['checks']['primary_invalid_weight_budget'])
                self.assertTrue(arm['checks']['current_shared_interface_observed'])
                self.assertFalse(arm['checks']['resource_coverage'])  # Fixture wire bodies deliberately omit usage/cost.
            self.assertFalse(result['engineering_targets_met']);self.assertFalse(result['scientific_claim_authorized'])
            for arm in plan['arms']:
                rows=[json.loads(p.read_text()) for p in (out/'repetition_001'/arm).glob('*.json') if p.stem.isdecimal()]
                self.assertEqual(26,len(rows))
                self.assertTrue(all(r['final_detected'] is None and r['correlated'] is False for r in rows))
                self.assertTrue(all(r['result']['output_contract']=='evidence_aware_incident_v1' for r in rows))
                from tools.association_policy import definition
                import hashlib
                public=json.dumps(definition(),ensure_ascii=False,separators=(',',':'))
                digest=hashlib.sha256(public.encode()).hexdigest()
                self.assertTrue(all(c['task_interface']['association_definition_sha256']==digest and public in c['messages'][0][1] for r in rows for c in r['calls']))
            with patch('sys.argv',['assess_pilot_readiness.py',str(planfile),'--run-dir',str(out),'--output',str(report)]),self.assertRaisesRegex(ValueError,'immutable'):assess_cli()
            plan['development_readiness_policy']['require_cyclic_advantage']=True
            plan['lock_sha256']=content_hash({k:v for k,v in plan.items() if k!='lock_sha256'});atomic_json(planfile,plan)
            with self.assertRaisesRegex(ValueError,'readiness policy'):validate_lock(planfile)
            plan['development_readiness_policy']['require_cyclic_advantage']=False
            plan['preflight_identity']['output_contract']='grounded_incident_v1'
            plan['lock_sha256']=content_hash({k:v for k,v in plan.items() if k!='lock_sha256'});atomic_json(planfile,plan)
            with self.assertRaisesRegex(ValueError,'independent association certainty'):validate_lock(planfile)


if __name__=='__main__':unittest.main()

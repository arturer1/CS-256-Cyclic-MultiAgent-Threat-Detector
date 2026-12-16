import copy,json,unittest
from unittest.mock import patch
from tools.development_readiness import assess,primary_envelope,request_invariants
from tools.task_interface import VERSION


def fixture():
    cases=[{'scenario_id':str(i),'family_id':'f','scenario_type':'binding' if i<8 else 'authorization' if i<18 else 'controls',
        'ground_truth_correlated':i<4} for i in range(26)]
    results={1:{a:[] for a in ('baseline','baseline_revise','cyclic')}}
    for arm in results[1]:
        for c in cases:
            calls=[]
            for role,phase in [(d,'primary') for d in ('email','log','ip')]+([] if arm=='baseline' else [(d,'revision') for d in ('email','log','ip')])+[('synthesis','synthesis')]:
                domains=('email','log','ip') if role=='synthesis' else (role,)
                context={'evidence':{'records':[{'evidence_id':d,'domain':d} for d in domains],'omitted_evidence_ids':[]},'peer_answers':[],'peer_source_assessments':[]}
                from tools.task_interface import prepare
                from tools.raw_observation_dataset import protocol
                from tools.prompts import instructions,REVISION_INSTRUCTIONS
                from state.findings import Finding
                from state.assessment import AssociationAssessment
                context['assessment_context']=protocol()
                if phase=='revision':context['revision']={'pass':1}
                system,context,interface=prepare(instructions(role)+(REVISION_INSTRUCTIONS if phase=='revision' else ''),
                    context,AssociationAssessment if role=='synthesis' else Finding,role)
                calls.append({'role':role,'logical_phase':phase,'attempt':1,'invocation_id':role+phase,
                    'messages':[['system',system],['human',json.dumps(context)]],'request_options':{'max_tokens':2048},'request_settings':{'model':'offline-fixture'},
                    'task_interface':interface,'status':'success'})
            results[1][arm].append({'scenario_id':c['scenario_id'],'correlated':c['ground_truth_correlated'],'source_status':dict.fromkeys(('email','log','ip'),'complete'),
                'evidence_access':{'passed':True},'calls':calls,'errors':[],'runtime_timing':{'attempt_wall_seconds':1.},
                'result':{'investigation_completion':{'scheduled_work_completed':True,'communication_enabled':arm=='cyclic','all_candidate_queries_issued':True}}})
    return {'stage':'pilot','repetitions':1,'preflight_identity':{'protocol':'raw_http_policy_v1'},'configuration':{'provider':'openrouter'}},cases,results,{'all_planned_units_terminal':True}


def resources(rows,provider):
    return {'cases_with_complete_reported_cost_coverage':len(rows),'cases_with_complete_wire_token_coverage':len(rows)}


class ReadinessTests(unittest.TestCase):
    def check(self,p,c,r,v):
        with patch('tools.resource_usage.summarize',side_effect=resources):return assess(p,c,r,v)

    def test_engineering_pass_does_not_require_an_advantage_or_authorize_science(self):
        p,c,r,v=fixture();out=self.check(p,c,r,v)
        self.assertTrue(out['engineering_targets_met']);self.assertFalse(out['scientific_claim_authorized'])
        self.assertEqual(0,out['primary_observed_workflow_difference_points'])
        self.assertTrue(all(a['saturation_flag'] for a in out['arms'].values()))
        for a in r[1]:
            for case,row in zip(c,r[1][a]):row['correlated']=not case['ground_truth_correlated']
        out=self.check(p,c,r,v)
        self.assertTrue(out['engineering_targets_met'])
        self.assertEqual(0,out['arms']['cyclic']['primary']['all_attempt_correct_percent'])

    def test_one_invalid_binding_fails_the_weight_budget_despite_overall_96_percent_validity(self):
        p,c,r,v=fixture();r[1]['cyclic'][0]['correlated']=None
        out=self.check(p,c,r,v)
        self.assertFalse(out['engineering_targets_met'])
        self.assertTrue(out['arms']['cyclic']['checks']['final_validity_target'])
        self.assertEqual(12.5,out['arms']['cyclic']['primary']['primary_invalid_weight_points'])
        self.assertEqual([-12.5,0],out['hypothetical_invalid_output_sensitivity_points'])

    def test_secondary_failures_remain_in_denominator_and_scheduled_trace_still_checks(self):
        p,c,r,v=fixture()
        for row in r[1]['cyclic'][8:10]:row['correlated']=None
        out=self.check(p,c,r,v)
        self.assertTrue(out['engineering_targets_met']);self.assertEqual(24,out['arms']['cyclic']['valid_final_outputs'])
        r[1]['cyclic'][8]['calls'].pop(0)
        self.assertFalse(self.check(p,c,r,v)['engineering_targets_met'])

    def test_source_loss_asymmetric_prompts_unknown_telemetry_and_truncation_block(self):
        p,c,r,v=fixture();before=copy.deepcopy(r)
        for mutate in (lambda r:r[1]['baseline'][0]['evidence_access'].update(passed=False),
                       lambda r:r[1]['cyclic'][0]['calls'][0]['messages'][0].__setitem__(1,'changed'),
                       lambda r:[row['runtime_timing'].update(attempt_wall_seconds=True) for row in r[1]['cyclic'][:2]],
                       lambda r:r[1]['cyclic'][0]['errors'].append('Provider reported truncated output')):
            current=copy.deepcopy(before);mutate(current);self.assertFalse(self.check(p,c,current,v)['engineering_targets_met'])
        self.assertEqual(before,r)

    def test_primary_bounds_keep_whole_parent_views_and_class_weights(self):
        cases=[];rows=[]
        for truth in (True,False):
            for view in ('base','order','rename'):
                sid=str(truth)+view;cases.append({'scenario_id':sid,'family_id':'f','scenario_type':'binding','ground_truth_correlated':truth,
                    'presentation':{'parent_scenario_id':str(truth),'view':view}})
                rows.append({'scenario_id':sid,'correlated':truth})
        rows[0]['correlated']=None
        out=primary_envelope(rows,cases,'raw_http_presentation_v1',('base','order','rename'))
        self.assertEqual(50,out['primary_invalid_weight_points']);self.assertEqual([50,100],out['hypothetical_correctness_bounds_percent'])
        with self.assertRaises(ValueError):primary_envelope(rows[:-1],cases,'raw_http_presentation_v1',('base','order','rename'))


if __name__=='__main__':unittest.main()

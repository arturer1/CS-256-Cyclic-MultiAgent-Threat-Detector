import copy,json,unittest
from itertools import permutations
from pathlib import Path
from tools.order_metrics import planned_exposure,summarize,correctness

ARMS=['baseline','baseline_revise','cyclic']


class OrderMetricsTests(unittest.TestCase):
    def test_cycle_exposure_is_exact_for_final_panels_and_bounded_for_pilot(self):
        orders=list(permutations(ARMS))
        for n in (8,26,48,312,432,576):
            schedule={'1':[{'scenario_id':str(i),'arms':orders[i%6]} for i in range(n)]}
            result=planned_exposure(schedule,ARMS)['1']
            self.assertLessEqual(result['position_count_spread'],2)
            self.assertLessEqual(result['permutation_count_spread'],1)
            if n%6==0:self.assertEqual(0,result['position_count_spread'])

    def test_all_components_use_real_ontology_and_keep_unanswered_in_denominator(self):
        for name,protocol in [('architecture_v7','raw_http_policy_v1'),('architecture_uncertainty_v1','raw_http_uncertainty_v1'),
                              ('architecture_mechanism_v1','source_identity_policy_v1'),('architecture_renderer_v1','source_identity_policy_v1'),
                              ('architecture_presentation_v2','raw_http_presentation_v1')]:
            cases=json.loads(Path('data',name,'tasks.json').read_text())
            values=[correctness({'correlated':None,'errors':['offline fixture']},c,protocol) for c in cases]
            self.assertEqual(len(cases),len(values));self.assertTrue(all(v is False for v in values))

    def test_actual_order_missing_times_and_ancillary_cells_are_visible(self):
        cases=[{'scenario_id':'x','ground_truth_correlated':False}]
        plan={'schedule':{'1':[{'scenario_id':'x','arms':ARMS}]},'arms':ARMS,'preflight_identity':{'protocol':'raw_http_policy_v1'}}
        results={1:{a:[{'scenario_id':'x','correlated':False,'analysis_execution':{'state':'completed','started_at':t,'ended_at':'2026-11-23T02:00:00+00:00'}}] for a,t in zip(ARMS,['2026-11-23T01:00:00+00:00','2026-11-23T00:00:00+00:00',None])}}
        results[1]['cyclic'][0].update(attempt_state='interrupted',errors=['offline fixture'])
        before=copy.deepcopy(results);out=summarize(plan,cases,results)
        self.assertEqual(before,results)
        self.assertEqual(1,len(out['observed_order_reversals']));self.assertEqual(1,out['missing_start_timestamps'])
        self.assertEqual(3,out['missing_session_ids']);self.assertEqual(3,sum(c['planned_units'] for c in out['scheduled_position_block_cells']))
        self.assertEqual([-100,-100],[c['cyclic_minus_comparator_points'] for c in out['paired_case_correctness_by_scheduled_block_positions']])
        self.assertTrue(all(c['attempt_wall_seconds']['known']==0 for c in out['scheduled_position_block_cells']))


if __name__=='__main__':unittest.main()

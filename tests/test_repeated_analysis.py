import json
import unittest
from pathlib import Path
from tools.repeated_analysis import paired_matrix,family_rates


class RepeatedAnalysisTests(unittest.TestCase):
    def test_pairing_preserves_zero_effect_despite_heterogeneous_scores(self):
        values=[[0,100,20],[100,0,80],[30,70,60]]
        d=paired_matrix(values,values,samples=1000)
        self.assertEqual(0,d['cyclic_minus_comparator_points'])
        self.assertEqual([0,0],d['crossed_95_percent_interval_points'])
        self.assertTrue(d['degenerate_effect_matrix'])
        self.assertEqual([-100,100],d['conservative_independent_run_mean_95_bound_points'])

    def test_run_family_and_interaction_variation_are_distinct(self):
        zero=[[0,0],[0,0]]
        run=paired_matrix(zero,[[0,0],[100,100]],samples=2000)
        self.assertEqual([50,50],run['family_only_95_percent_interval_points'])
        self.assertEqual([0,100],run['run_only_95_percent_interval_points'])
        family=paired_matrix(zero,[[0,100],[0,100]],samples=2000)
        self.assertEqual([50,50],family['run_only_95_percent_interval_points'])
        self.assertEqual([0,100],family['family_only_95_percent_interval_points'])
        interaction=paired_matrix(zero,[[0,100],[100,0]],samples=2000)
        self.assertEqual([50,50],interaction['run_only_95_percent_interval_points'])
        self.assertEqual([50,50],interaction['family_only_95_percent_interval_points'])
        self.assertEqual([0,100],interaction['crossed_95_percent_interval_points'])
        self.assertEqual(run,paired_matrix(zero,[[0,0],[100,100]],samples=2000))

    def test_pilot_does_not_fabricate_between_family_run_intervals(self):
        d=paired_matrix([[50]],[[0]],samples=100)
        self.assertEqual(-50,d['cyclic_minus_comparator_points'])
        self.assertIsNone(d['crossed_95_percent_interval_points'])
        self.assertIsNone(d['run_only_95_percent_interval_points'])
        with self.assertRaises(ValueError):paired_matrix([[0,0]],[[0]])
        with self.assertRaises(ValueError):paired_matrix([[True]],[[0]])

    def test_family_and_class_weights_do_not_count_variants_as_independent(self):
        cases=[];rows=[]
        for family,count,correct in [('small',2,True),('large',10,False)]:
            for i in range(count):
                truth=i%2==0;sid=family+str(i)
                cases.append({'scenario_id':sid,'family_id':family,'scenario_type':'binding','ground_truth_correlated':truth})
                rows.append({'scenario_id':sid,'correlated':truth if correct else not truth})
        self.assertEqual({'large':0,'small':100},family_rates(rows,cases,'raw_http_policy_v1'))

    def test_all_current_endpoint_panels_have_declared_support(self):
        for dataset,protocol in [('architecture_v7','raw_http_policy_v1'),('architecture_uncertainty_v1','raw_http_uncertainty_v1'),
                                 ('architecture_mechanism_v1','source_identity_policy_v1'),('architecture_renderer_v1','source_identity_policy_v1')]:
            cases=[c for c in json.loads((Path('data')/dataset/'tasks.json').read_text()) if c['split']=='test']
            rows=[{'scenario_id':c['scenario_id'],'correlated':False} for c in cases]
            rates=family_rates(rows,cases,protocol)
            expected=100/3 if 'uncertainty' in dataset else 50
            self.assertTrue(all(abs(v-expected)<1e-8 for v in rates.values()))

    def test_presentation_joint_parent_correctness_requires_all_views(self):
        all_cases=json.loads(Path('data/architecture_presentation_v2/tasks.json').read_text())
        family=next(c['family_id'] for c in all_cases if c['split']=='test')
        cases=[c for c in all_cases if c['family_id']==family and c['scenario_type']=='binding']
        rows=[{'scenario_id':c['scenario_id'],'correlated':c['ground_truth_correlated']} for c in cases]
        next(r for r,c in zip(rows,cases) if c['ground_truth_correlated'])['correlated']=False
        views=sorted({c['presentation']['view'] for c in cases})
        self.assertEqual({family:50},family_rates(rows,cases,'raw_http_presentation_v1',expected_views=views))
        with self.assertRaises(ValueError):family_rates(rows[:-1],cases,'raw_http_presentation_v1',expected_views=views)


if __name__=='__main__':unittest.main()

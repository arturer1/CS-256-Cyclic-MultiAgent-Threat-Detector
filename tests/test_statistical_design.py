import contextlib
import io
import json
import math
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.statistical_design import precision_design, required_units, hoeffding_half_width
from tools.study import freeze, validate_lock, atomic_json, content_hash


class PrecisionTests(unittest.TestCase):
    def setUp(self):
        self.cases = [c for c in json.loads(Path('data/architecture_v7/tasks.json').read_text()) if c['split']=='test']

    def test_actual_units_costs_and_family_dependence(self):
        d=precision_design(self.cases,3)
        self.assertEqual((312,96,12),(d['selected_cases'],d['binding_cases'],d['binding_families']))
        self.assertTrue(all(s=={'positive':4,'negative':4} for s in d['binding_family_class_support'].values()))
        self.assertAlmostEqual(200*math.sqrt(math.log(40)/24),d['conditional_hoeffding_95_half_width_points'])
        self.assertEqual(185,d['conditional_required_independent_families'])
        self.assertEqual([2808,5616,9360],[r['case_arm_attempts'] for r in d['repetition_cost_sensitivity']])
        more=precision_design(self.cases,10)
        self.assertEqual(d['conditional_hoeffding_95_half_width_points'],more['conditional_hoeffding_95_half_width_points'])
        self.assertEqual(d['binding_families'],more['binding_families'])
        self.assertIsNone(d['minimum_useful_effect_points'])
        self.assertFalse(d['power_claim_authorized'])

    def test_bound_formula_and_inversion(self):
        for target in (1,10,20,30,50):
            n=required_units(target)
            self.assertLessEqual(hoeffding_half_width(n),target)
            if n>1:self.assertGreater(hoeffding_half_width(n-1),target)
        self.assertAlmostEqual(hoeffding_half_width(12)/2,hoeffding_half_width(48))

    def test_inapplicable_panels_and_invalid_inputs(self):
        for subset in ([c for c in self.cases if c['ground_truth_correlated']],
                       [{**self.cases[0],'scenario_type':'binding','ground_truth_correlated':None}]):
            d=precision_design(subset,3)
            self.assertFalse(d['binary_binding_mean_bound_applicable'])
            self.assertIsNone(d['conditional_hoeffding_95_half_width_points'])
        for target in (0,-1,True,float('nan'),float('inf'),101):
            with self.assertRaises(ValueError):precision_design(self.cases,3,target)
        for reps in (0,-1,True,1.5):
            with self.assertRaises(ValueError):precision_design(self.cases,reps)
        with self.assertRaises(ValueError):precision_design(self.cases+self.cases,3)

    def test_frozen_final_plan_binds_target_and_rejects_rehashed_fabrication(self):
        with tempfile.TemporaryDirectory(dir='reports') as temp:
            path=Path(temp)/'final.json'
            with patch('tools.benchmark.build_investigation_graph',side_effect=AssertionError('No models')),contextlib.redirect_stdout(io.StringIO()):
                # A 10-point sensitivity calculation is valid outside the locked final design.
                self.assertEqual(738, precision_design(self.cases, 3, 10)['conditional_required_independent_families'])
                with self.assertRaisesRegex(ValueError, 'precision settings differ'):
                    freeze(path, stage='final', acknowledge_inspected=True, precision_target_points=10)
                self.assertFalse(path.exists())
                p = freeze(path, stage='final', acknowledge_inspected=True, precision_target_points=20)
                self.assertEqual(20, p['precision_design']['precision_target_half_width_points'])
                self.assertEqual(185, p['precision_design']['conditional_required_independent_families'])
                self.assertEqual(p['lock_sha256'],validate_lock(path)['lock_sha256'])
                p['precision_design']['binding_families']=96
                p['lock_sha256']=content_hash({k:v for k,v in p.items() if k!='lock_sha256'})
                atomic_json(path,p)
                with self.assertRaisesRegex(ValueError,'precision'):validate_lock(path)


if __name__=='__main__':unittest.main()

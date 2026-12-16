import copy
import json
import unittest
from pathlib import Path
from tools.coverage_inventory import inventory


class CoverageTests(unittest.TestCase):
    def test_actual_ancestry_and_nonindependence(self):
        d=inventory()
        self.assertEqual(3132,d['total_cases'])
        self.assertEqual(162,d['distinct_constructed_family_ids'])
        self.assertIsNone(d['independent_population_sample_size'])
        self.assertEqual(0,d['independent_observed_incidents'])
        self.assertFalse(d['pool_components_for_primary_inference'])
        self.assertEqual(18,d['shared_family_ids']['DS_CONTROLLED__DS_UNCERTAINTY'])
        self.assertEqual(18,d['shared_family_ids']['DS_CONTROLLED__DS_PRESENTATION'])
        self.assertEqual({'cases':312,'families':12},d['components']['DS_CONTROLLED']['splits']['test'])
        native=d['components']['DS_MECHANISM']['generalization_groups']
        self.assertEqual(3,len(native['identity_resolution_mechanism']))
        self.assertEqual(1,len(native['email_instruction_grammar']))

    def test_changed_sources_and_missing_cohorts_fail(self):
        p=json.loads(Path('docs/EVALUATION_PLAN.json').read_text())
        broken=copy.deepcopy(p)
        next(d for d in broken['datasets'] if d['id']=='DS_CONTROLLED')['sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'source changed'):inventory(broken)
        p['datasets']=[d for d in p['datasets'] if d['id']!='DS_PRESENTATION']
        with self.assertRaisesRegex(ValueError,'Incomplete'):inventory(p)


if __name__=='__main__':unittest.main()

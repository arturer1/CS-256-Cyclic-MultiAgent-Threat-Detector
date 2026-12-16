import unittest
from tools.repeated_analysis import interval_stability,paired_matrix,policy


class IntervalStabilityTests(unittest.TestCase):
    def test_prespecified_counts_seeds_keep_the_estimate_and_primary_interval(self):
        left=[[0,50,100],[100,0,50],[50,100,0]];right=[[100,50,0],[0,50,100],[50,0,100]]
        out=interval_stability(left,right);self.assertEqual(5,len(out['configurations']))
        self.assertEqual({0},{r['effect_points'] for r in out['configurations']})
        self.assertEqual(paired_matrix(left,right)['crossed_95_percent_interval_points'],out['configurations'][0]['crossed_interval_points'])
        self.assertGreaterEqual(out['lower_endpoint_spread_points'],0)
        self.assertEqual(out,interval_stability(left,right))

    def test_unsupported_pilot_and_degenerate_panel_stay_explicit(self):
        pilot=interval_stability([[0]],[[100]])
        self.assertIsNone(pilot['lower_endpoint_spread_points'])
        self.assertTrue(all(r['crossed_interval_points'] is None for r in pilot['configurations']))
        degenerate=interval_stability([[0,0]]*3,[[0,0]]*3)
        self.assertEqual(0,degenerate['upper_endpoint_spread_points'])
        self.assertIn('cannot establish',degenerate['scope'])
        self.assertEqual('crossed_study_analysis_v2',policy()['version'])


if __name__=='__main__':unittest.main()

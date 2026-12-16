import copy
import unittest
from tools.architecture_metrics import (paired_negative_controls,architecture_comparison,
    family_macro_endpoint,paired_endpoint,prevalence_sensitivity)


def rows(values,truths=None):
    return [{'scenario_id':str(i),'correlated':value,'ground_truth_correlated':False if truths is None else truths[i],
             'dataset_annotations':{'family_id':str(i//2),'scenario_type':'controls'}} for i,value in enumerate(values)]


class NegativeControlTests(unittest.TestCase):
    def test_paired_false_links_and_correct_rejection_have_intervals_without_balanced_accuracy(self):
        a=rows([True,True,True,True]);b=rows([False,False,False,False])
        report=paired_negative_controls(a,b,samples=200,comparator_name='baseline_revise')
        self.assertEqual(report['effects']['false_link']['cyclic_minus_baseline_revise_points'],-100)
        self.assertEqual(report['effects']['correct_rejection']['family_bootstrap_95_percent_interval_points'],[100,100])
        self.assertEqual(report['families'],2)
        self.assertIsNone(report['cyclic']['balanced_accuracy_all_attempts_percent'])

    def test_abstention_does_not_become_perfect_negative_control_performance(self):
        report=paired_negative_controls(rows([False]*4),rows([None]*4),samples=100)
        self.assertEqual(report['effects']['false_link']['cyclic_minus_baseline_points'],0)
        self.assertEqual(report['effects']['correct_rejection']['cyclic_minus_baseline_points'],-100)
        self.assertEqual(report['effects']['unanswered']['cyclic_minus_baseline_points'],100)
        self.assertEqual(report['cyclic']['correct'],0)

    def test_empty_positive_mixed_unknown_and_single_family_are_explicit(self):
        for a,b in (([],[]),(rows([True,False],[True,True]),rows([False,True],[True,True]))):
            report=paired_negative_controls(a,b)
            self.assertEqual(report['status'],'no_known_negative_truth')
            self.assertIsNone(report['effects']['false_link']['cyclic_minus_baseline_points'])
        a=rows([False,False,None],[False,True,None]);b=rows([True,False,None],[False,True,None])
        report=paired_negative_controls(a,b)
        self.assertEqual(report['negative_cases'],1)
        self.assertEqual(report['excluded_positive_or_unknown_truth'],2)
        self.assertIsNone(report['effects']['false_link']['family_bootstrap_95_percent_interval_points'])

    def test_bad_pairs_are_rejected_and_architecture_report_integrates_control_endpoint(self):
        a=rows([False]*4);b=copy.deepcopy(a);b[0]['ground_truth_correlated']=True
        with self.assertRaisesRegex(ValueError,'truth'):paired_negative_controls(a,b)
        with self.assertRaisesRegex(ValueError,'unique'):paired_negative_controls(a,a+[a[0]])
        b=copy.deepcopy(a);b[0]['dataset_annotations']['family_id']='other'
        with self.assertRaisesRegex(ValueError,'family'):paired_negative_controls(a,b)
        report=architecture_comparison({'baseline':a,'cyclic':a})
        self.assertEqual(report['endpoints']['secondary_control_correlation']['negative_class_analysis']['negative_cases'],4)

    def test_unequal_family_sizes_do_not_silently_change_the_primary_weights(self):
        # Large easy family and small difficult family. Pooled case accuracy
        # is 90%; the prespecified equal-family estimand is 50%.
        a=[]
        for family,count,correct in [('large',18,True),('small',2,False)]:
            for i in range(count):
                truth=i%2==0
                a.append({'scenario_id':family+str(i),'correlated':truth if correct else not truth,
                    'ground_truth_correlated':truth,'dataset_annotations':{'family_id':family}})
        b=copy.deepcopy(a)
        for r in b:r['correlated']=r['ground_truth_correlated']
        macro=family_macro_endpoint(a,'correlated','ground_truth_correlated')
        self.assertEqual(macro['balanced_accuracy_all_attempts_percent'],50)
        report=paired_endpoint(a,b,'correlated','ground_truth_correlated',samples=100)
        self.assertEqual(report['baseline']['accuracy_all_attempts_percent'],90)
        self.assertEqual(report['cyclic_minus_baseline_balanced_accuracy_points'],50)
        self.assertEqual(report['family_weighted_metrics']['baseline'],macro)

    def test_hypothetical_prevalence_is_separate_from_class_balanced_score(self):
        a=rows([True,True],[True,False])
        values=prevalence_sensitivity(a,'correlated','ground_truth_correlated',prevalences=(.1,.9))
        self.assertEqual([v['hypothetical_accuracy_percent'] for v in values['assumed_positive_prevalence']],[10,90])


if __name__=='__main__':unittest.main()

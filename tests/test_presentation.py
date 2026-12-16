import copy
import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from tools import presentation_dataset as data
from tools.presentation_semantics import check_dataset
from tools.presentation_metrics import summarize,comparison
from tools.evidence import select_records
from tools.reference_baselines import public_observations,join_prediction
from tools.benchmark import assemble_inputs
from tools.link_evaluation import load_link_truth
from test_native_integration import incident


class PresentationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path=Path('data/architecture_presentation_v2/tasks.json')
        cls.cases=json.loads(cls.path.read_text());cls.bundles=data.validate_dataset(cls.cases,cls.path)
        cls.truth=load_link_truth(cls.path.parent/'links_v1.json',cls.path,cls.cases,cls.bundles)

    def rows(self,mode='correct'):
        rows=[]
        for c in self.cases:
            gold=self.truth['cases'][c['scenario_id']]
            answer='supported_positive' if c['ground_truth_correlated'] else 'supported_negative'
            links=gold['links']
            if mode=='negative':answer='supported_negative';links=[]
            final=incident(answer,links,gold['available_evidence_ids'])
            final['verdict']='malicious' if c['ground_truth_malicious'] else 'benign'
            row={'scenario_id':c['scenario_id'],'correlated':final['correlated'],'final_detected':c['ground_truth_malicious'],
                 'ground_truth_correlated':c['ground_truth_correlated'],'ground_truth_malicious':c['ground_truth_malicious'],
                 'dataset_annotations':{'family_id':c['family_id'],'scenario_type':c['scenario_type']},
                 'result':{'output_contract':'evidence_aware_incident_v1','incident':final}}
            if mode=='failed':row.update(correlated=None,final_detected=None,result={},errors=['Offline failure fixture'])
            rows.append(row)
        return rows

    def test_parent_views_are_complete_grouped_and_keep_native_order_and_all_source_records(self):
        self.assertEqual(648,len(self.cases));self.assertEqual(18,len({c['family_id'] for c in self.cases}))
        self.assertEqual(dict.fromkeys(data.VIEWS,108),dict(Counter(c['presentation']['view'] for c in self.cases)))
        for c in self.cases:
            bundle=self.bundles[c['scenario_id']]
            records=[e for part in bundle.values() for e in part['evidence']]
            self.assertFalse(select_records(records)['omitted_evidence_ids'])
            public=public_observations(assemble_inputs(c),bundle)
            self.assertIs(c['ground_truth_correlated'],join_prediction(public)['prediction'])
            self.assertNotIn('presentation',public)
        with patch('tools.presentation_dataset.transform',side_effect=AssertionError('No primary transform')):
            checked=check_dataset(self.path)
        self.assertTrue(checked['passed'],checked['issues'][:2])
        self.assertEqual(648,checked['logical_edge_preservation_cases'])
        self.assertFalse(checked['paired_derivatives_are_independent'])

    def test_joint_accuracy_and_logical_event_graphs_align_across_renames_and_permutations(self):
        report=summarize(self.rows(),self.cases,self.truth)
        self.assertEqual(108,report['base_parents'])
        self.assertEqual(100,report['primary_binding_joint_all_views']['balanced_joint_correct_percent'])
        self.assertEqual(100,report['grounded_graph_joint_all_views']['balanced_joint_correct_percent'])
        self.assertEqual(100,report['activity_joint_all_views']['balanced_joint_correct_percent'])
        for view,row in report['by_view'].items():
            self.assertEqual(100,row['logical_graph_agreement_all_planned_percent'])
            self.assertIn('perturbed_view_minus_base_view_balanced_accuracy_points',row['paired_family_effect'])
            self.assertNotIn('cyclic',row['paired_family_effect'])

    def test_constant_wrong_answers_and_failures_do_not_get_robust_correctness_credit(self):
        stable=summarize(self.rows('negative'),self.cases,self.truth)
        self.assertEqual(100,stable['by_view']['identifiers']['agreement_all_planned_pairs_percent'])
        self.assertEqual(50,stable['primary_binding_joint_all_views']['balanced_joint_correct_percent'])
        failed=summarize(self.rows('failed'),self.cases,self.truth)
        self.assertEqual(0,failed['primary_binding_joint_all_views']['balanced_joint_correct_percent'])
        self.assertEqual(0,failed['by_view']['identifiers']['agreement_all_planned_pairs_percent'])
        self.assertIsNone(failed['by_view']['identifiers']['agreement_when_both_definite_percent'])

    def test_joint_architecture_effect_uses_original_families_and_not_derivative_sample_count(self):
        report=comparison({'baseline_revise':self.rows('negative'),'cyclic':self.rows()},self.cases,samples=100)
        self.assertEqual(36,report['binding_parents'])
        self.assertEqual(18,report['ancestral_families'])
        self.assertEqual({'baseline_revise':50,'cyclic':100},report['balanced_joint_correct_percent'])
        self.assertEqual(50,report['cyclic_minus_comparator_points'])
        self.assertEqual([50,50],report['paired_family_bootstrap_95_percent_interval_points'])

    def test_alignment_and_identifier_whitelist_guards_reject_rehashed_semantic_mutations(self):
        # A one-case diagnostic keeps the complete portable parent archive but
        # asks for the specific semantic rejection, not merely missing pairs.
        root=Path('reports').resolve()
        with tempfile.TemporaryDirectory(prefix='presentation-mutation-',dir=root) as tmp:
            target=Path(tmp).resolve();assert target.is_relative_to(root)
            import shutil
            shutil.copytree(self.path.parent,target/'bundle',copy_function=shutil.copyfile)
            path=target/'bundle/tasks.json';case=copy.deepcopy(next(c for c in self.cases if c['presentation']['view']=='identifiers'))
            case['presentation']['inverse_identifiers']['PUT']='POST'
            path.write_bytes(data.encoded([case]));manifest=json.loads(path.with_suffix('.manifest.json').read_text())
            manifest['dataset_sha256']=data.sha(path.read_bytes());path.with_suffix('.manifest.json').write_bytes(data.encoded(manifest))
            checked=check_dataset(path)
            self.assertFalse(checked['passed'])
            self.assertTrue(any('non-identifier' in i['reason'] for i in checked['issues']),checked['issues'][:3])
            case=copy.deepcopy(next(c for c in self.cases if c['presentation']['view']=='record_order' and len(c['presentation']['log_alignment'])>1))
            keys=list(case['presentation']['log_alignment']);a,b=keys[:2]
            case['presentation']['log_alignment'][a],case['presentation']['log_alignment'][b]=case['presentation']['log_alignment'][b],case['presentation']['log_alignment'][a]
            path.write_bytes(data.encoded([case]));manifest['dataset_sha256']=data.sha(path.read_bytes());path.with_suffix('.manifest.json').write_bytes(data.encoded(manifest))
            checked=check_dataset(path)
            self.assertTrue(any('alignment changes' in i['reason'] for i in checked['issues']),checked['issues'][:3])


if __name__=='__main__':unittest.main()

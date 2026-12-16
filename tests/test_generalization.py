import copy
import unittest
from pathlib import Path
import hashlib

from tools.generalization import DIMENSIONS, public_features, partition_report, validate_holdout, load_component, text_signature,text_similarity_report


class GeneralizationTests(unittest.TestCase):
    def test_lexical_reuse_distinguishes_intended_derivatives_from_cross_split_templates(self):
        records=self.records()
        for row in records:
            row['features']['email_instruction_grammar']=['common']
            row['text_signature']=text_signature('Subject: test\n\nPlease provide your work password at https://one.example/path 123.')
        derivative=copy.deepcopy(records[0]);derivative['case_id']='derivative'
        derivative['text_signature']=text_signature('Subject: test\n\nPlease provide your work password at https://two.example/path 456.')
        report=text_similarity_report(records+[derivative])
        self.assertEqual(1,report['categories']['within_ancestor:same_declared_grammar']['exact_normalized_bodies'])
        self.assertGreater(report['categories']['cross_split:same_declared_grammar']['pairs_at_or_above_threshold'],0)
        self.assertFalse(text_similarity_report([{'ancestor_group':'one'}])['available'])
    def records(self):
        return [{'case_id': split, 'ancestor_group': split, 'split': split,
                 'features': {dimension: [dimension + '_' + split] for dimension in DIMENSIONS}}
                for split in ('development', 'validation', 'test')]

    def test_observed_groups_do_not_read_gold_or_assume_material_is_attack_type(self):
        email = 'From: a@example.test\nTo: b@example.test\n\nSubmit the token. Continue at https://a.example/path.'
        rows = [{'action': 'http_request', 'submitted_fields': ['session_cookie', 'api_token']}]
        groups = public_features(email, rows, [])
        self.assertEqual(['browser_session_material', 'programmatic_api_credential'], groups['request_material'])
        self.assertEqual(['explicit_unavailable_binding'], groups['network_serialization'])
        self.assertNotIn('supported_positive', str(groups))
        with self.assertRaisesRegex(ValueError, 'Unknown email'):
            public_features('Subject: unknown\n\nDifferent construction.', rows, [])
        with self.assertRaisesRegex(ValueError, 'Unsupported log'):
            public_features(email, [{'action': 'attack_alert'}], [])

    def test_family_separation_does_not_authorize_shared_mechanisms_or_formats(self):
        records = self.records()
        for row in records:
            row['features']['request_material'] = ['same_material']
        report = partition_report(records)
        self.assertEqual([], report['ancestor_groups_crossing_splits'])
        overlap = report['dimensions']['request_material']['overlap']['development_vs_test']
        self.assertEqual(['same_material'], overlap['shared_groups'])
        self.assertEqual(1, overlap['second_split_cases_with_shared_group'])
        with self.assertRaisesRegex(ValueError, 'group overlap'):
            validate_holdout(records, ['request_material'])
        self.assertTrue(validate_holdout(records, ['log_serialization'])['passed'])

    def test_all_pairwise_splits_and_all_derivatives_are_protected(self):
        records = self.records()
        records[2]['features']['log_serialization'] = records[1]['features']['log_serialization'][:]
        with self.assertRaisesRegex(ValueError, 'group overlap'):
            validate_holdout(records, ['log_serialization'])
        records = self.records()
        records[2]['ancestor_group'] = records[0]['ancestor_group']
        with self.assertRaisesRegex(ValueError, 'Ancestral derivatives'):
            validate_holdout(records, ['request_material'])

    def test_missing_duplicate_unknown_and_ambiguous_group_definitions_fail(self):
        records = self.records()
        for bad in ([], ['missing_dimension'], ['request_material', 'request_material']):
            with self.assertRaises(ValueError):
                validate_holdout(records, bad)
        with self.assertRaisesRegex(ValueError, 'needs development'):
            validate_holdout(records[:2], ['request_material'])
        with self.assertRaisesRegex(ValueError, 'Duplicate case'):
            partition_report(records + [records[0]])
        bad = copy.deepcopy(records)
        bad[0]['features']['request_material'] = []
        with self.assertRaisesRegex(ValueError, 'Incomplete'):
            partition_report(bad)
        bad[0]['features']['request_material'] = ['x', 'x']
        with self.assertRaisesRegex(ValueError, 'repeated'):
            partition_report(bad)

    def test_real_component_has_family_separation_but_no_declared_group_exclusion(self):
        path = Path('data/architecture_v7/tasks.json')
        before = hashlib.sha256(path.read_bytes()).hexdigest()
        component = load_component(path)
        self.assertEqual(before, component['sha256'])
        report = partition_report(component['records'])
        self.assertEqual(468, report['cases'])
        self.assertEqual(18, report['ancestor_groups'])
        self.assertEqual([], report['ancestor_groups_crossing_splits'])
        for dimension in DIMENSIONS:
            with self.assertRaisesRegex(ValueError, 'Held-out group overlap'):
                validate_holdout(component['records'], [dimension])
        for dimension in ('email_instruction_grammar', 'email_container', 'log_serialization', 'network_serialization'):
            self.assertEqual(312, report['dimensions'][dimension]['overlap']['development_vs_test']['second_split_cases_with_shared_group'])
        self.assertEqual(before, hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()

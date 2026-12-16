import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import generalization_dataset as primary
from tools import generalization_semantics as separate
from tools.architecture_dataset import encoded, sha


class IdentitySourceTests(unittest.TestCase):
    def sources(self, index=0):
        return primary._family_sources('mechanism', index, 0, 0, 0)[:4]

    def compare(self, sources):
        self.assertEqual(primary.observed_targets(*sources), separate.source_targets(*sources))
        return primary.observed_targets(*sources)

    def test_translation_requires_port_as_well_as_shared_gateway_address(self):
        sources = list(self.sources(12))
        self.assertTrue(self.compare(sources)['associated'])
        original = sources[1][0]['destination_ip']
        sources[1][0]['destination_port'] = 9443
        result = self.compare(sources)
        self.assertEqual(original, sources[1][0]['destination_ip'])
        self.assertFalse(result['associated'])
        self.assertTrue(result['detected'])
        sources[2].append({**sources[2][0], 'destination_port': 10443})
        # Ensure the conflict concerns the actual requested hostname.
        target = primary.email_request(sources[0])[0]
        relevant = next(r for r in sources[2] if r['dns_name'] == target)
        sources[2][-1] = {**relevant, 'destination_port': 10443}
        self.assertIsNone(self.compare(sources)['associated'])

    def test_alias_paths_require_all_edges_and_reject_cycle_conflict_or_stale_leaf(self):
        original = self.sources(6)
        self.assertTrue(self.compare(original)['associated'])
        target = primary.email_request(original[0])[0]
        for mutation in ('cycle','missing','conflict','expired'):
            sources = list(copy.deepcopy(original)); network = sources[2]
            alias = next(r for r in network if r['dns_name'] == target)
            leaf = next(r for r in network if r['dns_name'] == alias['alias_target'])
            if mutation == 'cycle':
                alias['alias_target'] = target
            elif mutation == 'missing':
                network.remove(leaf)
            elif mutation == 'conflict':
                network.append({**leaf, 'address': '198.51.100.250'})
            else:
                leaf['binding_valid_from'] = '2026-01-01T00:00:00Z'
                leaf['timestamp'] = '2026-01-01T01:00:00Z'
                leaf['binding_valid_until'] = '2026-01-02T00:00:00Z'
            result = self.compare(sources)
            self.assertIsNone(result['associated'], mutation)
            self.assertTrue(result['detected'], mutation)

    def test_receiver_interval_never_uses_sender_date_and_other_failures_can_be_definite(self):
        sources = list(self.sources())
        self.assertTrue(self.compare(sources)['associated'])
        sources[3]['clock_uncertainty_seconds'] = 180
        self.assertIsNone(self.compare(sources)['associated'])
        sources[1][0]['user_id'] = 'another_account'
        self.assertFalse(self.compare(sources)['associated'])
        sources = list(self.sources())
        sources[3]['message_handle'] = 'not-the-message'
        self.assertIsNone(self.compare(sources)['associated'])
        sources=list(self.sources(12));sources[3]['message_handle']='not-the-message'
        sources[1][0]['destination_port']=9443
        self.assertFalse(self.compare(sources)['associated'])

    def test_native_codecs_preserve_observations_and_csv_headers_reach_evidence(self):
        email, logs, network, receipt = self.sources()
        for format_id in primary.FORMATS:
            log_text = primary.encode_native(logs, format_id)
            net_text = primary.encode_native(network, format_id)
            self.assertEqual(logs, primary.decode_native(log_text, format_id))
            self.assertEqual(network, separate._native(net_text, format_id)[0])
            bundle = primary.prepare(email, log_text, net_text, receipt, format_id)
            entries = [e['raw_entry'] for e in bundle['log']['evidence']]
            self.assertEqual(separate._native(log_text, format_id)[1], entries)
            if format_id == 'csv_json_cells':
                self.assertIn('destination_port', entries[0].splitlines()[0])
                self.assertGreater(len(entries[0].splitlines()), 1)
            if format_id == 'pipe_key_json_value':
                self.assertIn('destination_port=443', entries[0])
                self.assertFalse(entries[0].startswith('{'))
        malformed = 'timestamp,timestamp\n"a","b"\n'
        for decoder in (primary.decode_native, lambda text, mode: separate._native(text, mode)[0]):
            with self.assertRaises(ValueError):
                decoder(malformed, 'csv_json_cells')


class GeneralizationDatasetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace = Path('reports').resolve()
        cls.temporary = tempfile.TemporaryDirectory(prefix='generalization-tests-', dir=cls.workspace)
        cls.root = Path(cls.temporary.name).resolve()
        assert cls.root.is_relative_to(cls.workspace)
        cls.paths = {cohort: primary.build_dataset(cohort, cls.root/cohort/'tasks.json') for cohort in ('mechanism','renderer')}

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_complete_cohorts_have_distinct_native_groups_and_balanced_source_subsets(self):
        for cohort, path in self.paths.items():
            cases = json.loads(path.read_text())
            report = separate.check_dataset(path)
            self.assertTrue(report['passed'], report['issues'][:2])
            self.assertEqual(144, report['cases_checked'])
            self.assertEqual({'True':72,'False':72}, report['association_labels'])
            self.assertTrue(all(value == 0.5 for split in report['proper_source_subset_ceiling'].values() for value in split.values()))
            self.assertTrue(all(not values for splits in report['declared_group_overlap'].values() for values in splits.values()))
            self.assertEqual({'development':48,'validation':48,'test':48}, json.loads(path.with_suffix('.manifest.json').read_text())['splits'])
            self.assertTrue(all(c['ground_truth_malicious'] for c in cases))
            self.assertEqual(18, len({c['family_id'] for c in cases}))
            self.assertEqual(144, len(primary.validate_dataset(cases,path)))
            with self.assertRaisesRegex(ValueError, 'immutable'):
                primary.build_dataset(cohort,path)
        mechanism_ids={c['family_id'] for c in json.loads(self.paths['mechanism'].read_text())}
        renderer_ids={c['family_id'] for c in json.loads(self.paths['renderer'].read_text())}
        self.assertFalse(mechanism_ids & renderer_ids)

    def test_separate_checker_never_uses_primary_oracle_preparation_or_decoder(self):
        with patch.object(primary, 'observed_targets', side_effect=AssertionError('Primary oracle prohibited')), patch.object(
            primary, 'prepare', side_effect=AssertionError('Primary preparation prohibited')
        ), patch.object(primary,'decode_native',side_effect=AssertionError('Primary decoder prohibited')):
            for path in self.paths.values():
                checked=separate.check_dataset(path)
                self.assertTrue(checked['passed'],checked['issues'][:2])

    def test_rebuilding_in_another_directory_preserves_task_and_source_identities(self):
        original=self.paths['renderer']
        rebuilt=primary.build_dataset('renderer',self.root/'rebuilt_renderer'/'tasks.json')
        self.assertEqual(original.read_bytes(),rebuilt.read_bytes())
        self.assertEqual(original.with_suffix('.manifest.json').read_bytes(),rebuilt.with_suffix('.manifest.json').read_bytes())
        cases=json.loads(original.read_text())
        for case in cases:
            for source in (case['frozen_inputs']['file'],*[e['receipt_observation_file'] for e in case['events'] if 'receipt_observation_file' in e],
                           *[e['input_data'] for e in case['events'] if e['task_type']=='log_analysis'],
                           *[e['observation_file'] for e in case['events'] if e['task_type']=='ip_analysis']):
                self.assertEqual((original.parent/source).read_bytes(),(rebuilt.parent/source).read_bytes())

    def test_private_truth_mutation_is_rejected_even_with_updated_manifest_hash(self):
        path = self.paths['mechanism']
        original = path.read_bytes(); manifest_path=path.with_suffix('.manifest.json'); original_manifest=manifest_path.read_bytes()
        try:
            cases=json.loads(original); cases[0]['ground_truth_correlated']=not cases[0]['ground_truth_correlated']
            path.write_bytes(encoded(cases)); manifest=json.loads(original_manifest); manifest['dataset_sha256']=sha(path.read_bytes());manifest_path.write_bytes(encoded(manifest))
            with self.assertRaisesRegex(ValueError,'target disagrees'):
                primary.validate_dataset(cases,path)
            checked=separate.check_dataset(path)
            self.assertFalse(checked['passed'])
            self.assertTrue(any('source-derived' in i['reason'] for i in checked['issues']))
        finally:
            path.write_bytes(original);manifest_path.write_bytes(original_manifest)

    def test_source_origin_cannot_be_promoted_by_rehashing_private_metadata(self):
        path=self.paths['mechanism'];original=path.read_bytes();manifest_path=path.with_suffix('.manifest.json');original_manifest=manifest_path.read_bytes()
        try:
            cases=json.loads(original);cases[0]['events'][2]['provenance']['kind']='recorded_lab_capture'
            path.write_bytes(encoded(cases));manifest=json.loads(original_manifest);manifest['dataset_sha256']=sha(path.read_bytes());manifest_path.write_bytes(encoded(manifest))
            with self.assertRaisesRegex(ValueError,'origin cannot be promoted'):
                primary.validate_dataset(cases,path)
            checked=separate.check_dataset(path)
            self.assertFalse(checked['passed'])
            self.assertTrue(any('origin cannot be promoted' in i['reason'] for i in checked['issues']))
        finally:
            path.write_bytes(original);manifest_path.write_bytes(original_manifest)

    def test_native_evidence_cannot_be_replaced_with_normalized_json(self):
        path=self.paths['renderer']; original=path.read_bytes(); manifest_path=path.with_suffix('.manifest.json');original_manifest=manifest_path.read_bytes()
        cases=json.loads(original);case=next(c for c in cases if c['split']=='test')
        frozen_path=path.parent/case['frozen_inputs']['file']; frozen_original=frozen_path.read_bytes()
        try:
            bundle=json.loads(frozen_original)
            email,logs,network,receipt,mode=primary.source_case(case,path)
            row=primary.decode_native(logs,mode)[0]
            bundle['log']['evidence'][0]['raw_entry']=json.dumps(row,sort_keys=True)
            # Recompute the evidence ID and every storage hash to make this a
            # semantic/native-format mutation rather than a stale-checksum test.
            e=bundle['log']['evidence'][0]
            identity=json.dumps(['log',e['source'],e['raw_entry'],e['timestamp'],{'role':e['role']}],sort_keys=True)
            e['evidence_id']=sha(identity.encode())[:20]
            frozen_path.write_bytes(encoded(bundle));case['frozen_inputs']['sha256']=sha(frozen_path.read_bytes())
            path.write_bytes(encoded(cases));manifest=json.loads(original_manifest);manifest['dataset_sha256']=sha(path.read_bytes());manifest_path.write_bytes(encoded(manifest))
            with self.assertRaisesRegex(ValueError,'Native source preparation'):
                primary.validate_dataset(cases,path)
            checked=separate.check_dataset(path)
            self.assertFalse(checked['passed'])
            self.assertTrue(any('normalized evidence' in i['reason'] for i in checked['issues']))
        finally:
            frozen_path.write_bytes(frozen_original);path.write_bytes(original);manifest_path.write_bytes(original_manifest)


if __name__ == '__main__':
    unittest.main()

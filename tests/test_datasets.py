import csv
import json
import os
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from tools.legacy.build_evaluation_tasks import build_rigorous_evaluation_set, read_benign_pool
from tools.corpus_validation import fingerprint
from tools.dataset_conversion import convert_email_csv
from tools.dataset_validation import validate_dataset


class DatasetTests(unittest.TestCase):
    def csv_file(self, root, rows, fields=('subject', 'body', 'label')):
        source = root/'input.csv'
        with source.open('w', encoding='utf-8', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)
        return source

    def test_enron_content_and_spam_semantics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self.csv_file(root, [{'subject': 'Team report', 'body': 'The full body\nwith a second line.', 'label': '0'},
                                          {'subject': 'Cheap offers', 'body': 'Buy this product.', 'label': '1'}])
            tasks = convert_email_csv(source, root/'tasks.json', 'enron',
                                      {'0': 'legitimate', '1': 'spam'}, 'Reviewed test fixture')
            self.assertIn('Subject: Team report\n\nThe full body\nwith a second line.', tasks[0]['content'])
            self.assertNotIn('From:', tasks[0]['content'])
            self.assertEqual(tasks[1]['label'], 'spam')
            self.assertEqual(len(read_benign_pool([root/'tasks.json'])), 1)
            self.assertEqual(tasks[1]['provenance']['original_label'], '1')

    def test_numeric_labels_require_documentation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self.csv_file(root, [{'subject': 'Hello', 'body': 'Unmapped message', 'label': '0'}])
            tasks = convert_email_csv(source, root/'tasks.json', 'test')
            self.assertEqual(tasks[0]['label'], 'unreviewed')
            self.assertEqual(read_benign_pool([root/'tasks.json']), [])
            with self.assertRaisesRegex(ValueError, 'documentation'):
                convert_email_csv(source, root/'other.json', 'test', {'0': 'legitimate'})
            with self.assertRaisesRegex(ValueError, 'Unmapped source label'):
                convert_email_csv(source, root/'other.json', 'test', {'1': 'spam'}, 'fixture')

    def test_ceas_preserves_actual_headers_and_empty_body_is_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fields = ('sender','receiver','date','subject','body','label')
            row = dict(zip(fields, ['Alice <alice@example.org>','bob@example.org',
                                   'Mon, 02 Nov 2026 11:00:00 +0000','Meeting','Agenda and attachments','ham']))
            source = self.csv_file(root, [row, dict(row,body='   ')], fields)
            tasks = convert_email_csv(source,root/'tasks.json','ceas')
            self.assertEqual(len(tasks),1)
            self.assertIn('From: Alice <alice@example.org>',tasks[0]['content'])
            self.assertIn('Date: Mon, 02 Nov 2026',tasks[0]['content'])
            self.assertTrue(tasks[0]['content'].endswith('Agenda and attachments'))

    def test_untrusted_legacy_controls_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'legacy.json'
            path.write_text(json.dumps([{'label':'legitimate','content':'An offer'}]))
            with self.assertRaisesRegex(ValueError,'Unverified'):
                read_benign_pool([path])

    def test_missing_body_schema_does_not_fall_back_to_subject(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            source=self.csv_file(root,[{'subject':'Subject only','label':'ham'}],('subject','label'))
            with self.assertRaisesRegex(ValueError,'named body'):
                convert_email_csv(source,root/'tasks.json','test')

    def test_only_verified_legitimate_source_controls_enter_pack(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ,{'EMAIL_INDEX_PATH':str(Path(directory)/'no-index')}):
            root=Path(directory)
            rows=[{'subject':f'Agenda {i}','body':f'Meeting agenda document {i}.','label':'0'} for i in range(10)]
            rows.append({'subject':'Advertisement','body':'Buy this product','label':'1'})
            source=self.csv_file(root,rows)
            convert_email_csv(source,root/'controls.json','test',{'0':'legitimate','1':'spam'},'Reviewed fixture')
            scenarios=build_rigorous_evaluation_set(root/'pack/tasks.json',benign_tasks=[str(root/'controls.json')])
            controls=[s['events'][0] for s in scenarios if s['scenario_type']=='benign_disjoint']
            self.assertEqual(len(controls),10)
            self.assertTrue(all(e['provenance']['original_label']=='0' for e in controls))
            self.assertTrue(all('Advertisement' not in e['input_data'] for e in controls))

    def test_changed_manifest_rejected_before_detector_construction(self):
        from tools.benchmark import run_evaluation
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ,{'EMAIL_INDEX_PATH':str(Path(directory)/'no-index')}):
            root=Path(directory);path=root/'tasks.json'
            scenarios=build_rigorous_evaluation_set(path)
            scenarios[0]['ground_truth_rationale']='Changed after generation'
            path.write_text(json.dumps(scenarios),encoding='utf-8')
            with patch('tools.benchmark.build_investigation_graph') as graph:
                with self.assertRaisesRegex(ValueError,'manifest hash mismatch'):
                    run_evaluation(json_path=path,output_dir=root/'out')
                graph.assert_not_called()

    def test_versioned_dataset_integrity_and_strata(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ,{'EMAIL_INDEX_PATH':str(Path(directory)/'no-index')}):
            path=Path(directory)/'tasks.json'
            scenarios=build_rigorous_evaluation_set(path)
            validate_dataset(scenarios,path)
            self.assertEqual(Counter(s['scenario_type'] for s in scenarios),
                             dict.fromkeys(['linked_attack','unrelated_attack','benign_disjoint','benign_shared'],10))
            self.assertEqual(sum(s['ground_truth_malicious'] for s in scenarios),20)
            self.assertEqual(sum(s['ground_truth_correlated'] for s in scenarios),10)
            self.assertEqual({e['task_type'] for s in scenarios for e in s['events']}, {'email_analysis','log_analysis'})
            for s in scenarios:
                email,log=s['events']
                self.assertNotIn('malicious-c2',email['input_data'])
                self.assertNotIn(s['scenario_type'],log['input_data'])
            with self.assertRaisesRegex(ValueError,'already exists'):
                build_rigorous_evaluation_set(path)
            logpath=Path(scenarios[0]['events'][1]['input_data'])
            logpath.write_bytes(b'[{"raw_entry":"replacement"}]')
            with self.assertRaisesRegex(ValueError,'changed input'):
                validate_dataset(scenarios,path)

    def test_reproducibility_and_label_consistency(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ,{'EMAIL_INDEX_PATH':str(Path(directory)/'no-index')}):
            root=Path(directory)
            first=build_rigorous_evaluation_set(root/'a/tasks.json',seed=7)
            second=build_rigorous_evaluation_set(root/'b/tasks.json',seed=7)
            self.assertEqual([s['scenario_id'] for s in first],[s['scenario_id'] for s in second])
            self.assertEqual([fingerprint(s['events'][0]['input_data']) for s in first],
                             [fingerprint(s['events'][0]['input_data']) for s in second])
            first[0]['ground_truth_malicious']=not first[0]['ground_truth_malicious']
            with self.assertRaisesRegex(ValueError,'ground truth disagree'):
                validate_dataset(first)


if __name__ == '__main__':
    unittest.main()

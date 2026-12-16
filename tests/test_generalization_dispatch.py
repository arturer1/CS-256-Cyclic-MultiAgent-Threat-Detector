import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class GeneralizationDispatchTests(unittest.TestCase):
    def test_common_semantic_checker_routes_native_sources_without_primary_oracle(self):
        from tools.semantic_validation import check_dataset
        with patch('tools.generalization_dataset.observed_targets',side_effect=AssertionError('No primary oracle')):
            for cohort in ('mechanism','renderer'):
                report=check_dataset(f'data/architecture_{cohort}_v1/tasks.json')
                self.assertTrue(report['passed'],report['issues'][:1])
                self.assertEqual(144,report['checked_cases'])
                self.assertEqual(18,report['families'])
                self.assertFalse(report['human_review'])
                self.assertTrue(all(v==50 for splits in report['source_subset_ceiling_percent'].values() for v in splits.values()))

    def test_semantic_cli_saves_immutable_native_report_with_no_model_construction(self):
        root=Path('reports').resolve()
        with tempfile.TemporaryDirectory(prefix='native-check-cli-',dir=root) as directory:
            assert Path(directory).resolve().is_relative_to(root)
            output=Path(directory)/'check.json'
            command=[sys.executable,'validate_policy_semantics.py','--dataset','data/architecture_renderer_v1/tasks.json','--output',str(output)]
            result=subprocess.run(command,capture_output=True,text=True)
            self.assertEqual(0,result.returncode,result.stderr)
            printed=json.loads(result.stdout)
            self.assertTrue(printed['passed'])
            self.assertEqual(144,printed['checked_cases'])
            saved=output.read_bytes()
            again=subprocess.run(command,capture_output=True,text=True)
            self.assertNotEqual(0,again.returncode)
            self.assertIn('immutable',again.stderr)
            self.assertEqual(saved,output.read_bytes())


if __name__=='__main__':
    unittest.main()

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.study import freeze, validate_lock


class UncertaintyStudyTests(unittest.TestCase):
    def test_supporting_component_freezes_its_own_endpoint_and_annotations(self):
        with tempfile.TemporaryDirectory() as temporary, contextlib.redirect_stdout(io.StringIO()), patch(
            'tools.benchmark.build_investigation_graph', side_effect=AssertionError('No model graph permitted')
        ):
            path = Path(temporary) / 'uncertainty.json'
            plan = freeze(path, dataset='data/architecture_uncertainty_v1/tasks.json')
            self.assertEqual('supporting_exploratory_uncertainty', plan['study_role'])
            self.assertEqual('association_macro_observable_state_accuracy', plan['primary_endpoint'])
            self.assertEqual(48, len(plan['case_ids']))
            self.assertEqual(1, len(plan['families']))
            self.assertTrue(plan['annotation'].endswith('/links_v2.json'))
            self.assertIn('data/architecture_uncertainty_v1/tasks.manifest.json', plan['dataset_files'])
            self.assertIn('Upper bound', plan['execution_budget']['logical_call_count_scope'])
            self.assertFalse(plan['scientific_claim_authorized'])
            self.assertEqual(plan['lock_sha256'], validate_lock(path)['lock_sha256'])


if __name__ == '__main__':
    unittest.main()

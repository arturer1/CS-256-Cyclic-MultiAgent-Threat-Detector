import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.study import freeze, validate_lock


class PresentationStudyTests(unittest.TestCase):
    def test_frozen_paired_component_keeps_complete_families_and_parent_provenance(self):
        root = Path('reports').resolve()
        dataset = 'data/architecture_presentation_v2/tasks.json'
        with tempfile.TemporaryDirectory(prefix='presentation-study-', dir=root) as tmp, contextlib.redirect_stdout(io.StringIO()), patch(
            'tools.benchmark.build_investigation_graph', side_effect=AssertionError('No model graph')
        ):
            assert Path(tmp).resolve().is_relative_to(root)
            path = Path(tmp) / 'pilot.json'
            pilot = freeze(path, dataset=dataset)
            self.assertEqual('supporting_paired_presentation', pilot['study_role'])
            self.assertEqual('binding_all_views_joint_correctness', pilot['primary_endpoint'])
            self.assertEqual(36, len(pilot['case_ids']))
            self.assertEqual(6, pilot['presentation']['selected_base_scenarios'])
            self.assertEqual(6, len(pilot['presentation']['selected_views']))
            self.assertIn(dataset.replace('tasks.json', 'links_v1.json'), pilot['dataset_files'])
            self.assertIn(dataset.replace('tasks.json', 'parent/tasks.json'), pilot['dataset_files'])
            self.assertTrue(any('/parent/' in name and '/sources/' in name for name in pilot['dataset_files']))
            self.assertEqual(pilot['lock_sha256'], validate_lock(path)['lock_sha256'])
            test_cases = [c for c in json.loads(Path(dataset).read_bytes()) if c['split'] == 'test']
            self.assertEqual(432, len(test_cases))
            self.assertEqual(72, len({c['presentation']['parent_scenario_id'] for c in test_cases}))
            self.assertEqual(12, len({c['family_id'] for c in test_cases}))
            self.assertFalse(pilot['scientific_claim_authorized'])
            final_path = Path(tmp) / 'final.json'
            with self.assertRaisesRegex(ValueError, 'outside the prespecified study'):
                freeze(final_path, dataset=dataset, stage='final', acknowledge_inspected=True)
            self.assertFalse(final_path.exists())


if __name__ == '__main__':
    unittest.main()

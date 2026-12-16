import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.study import freeze,run,validate_lock,content_hash
from test_budget_volume import ShortModel


class EvidenceAccessStudyTests(unittest.TestCase):
    def test_frozen_policy_matches_actual_sources_and_exports_verified_requests(self):
        root=Path('reports').resolve()
        with tempfile.TemporaryDirectory(prefix='evidence-study-',dir=root) as tmp,contextlib.redirect_stdout(io.StringIO()):
            assert Path(tmp).resolve().is_relative_to(root)
            path=Path(tmp)/'pilot.json';plan=freeze(path,dataset='data/architecture_renderer_v1/tasks.json')
            self.assertEqual('full_public_records_v1',plan['evidence_policy']['version'])
            self.assertEqual('grounded_interactions_without_required_cooccurrences_v1',plan['proposal_policy']['validation'])
            self.assertEqual(144,plan['evidence_policy']['cases'])
            self.assertEqual(plan['lock_sha256'],validate_lock(path)['lock_sha256'])
            with patch('tools.structured_llm.get_llm',return_value=ShortModel()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')):
                ledger=run(path,Path(tmp)/'out')
            self.assertEqual(24,len(ledger['attempts']))
            proposals=json.loads((Path(tmp)/'out/repetition_001/proposal_coverage.json').read_text())
            self.assertEqual(144,proposals['summary']['cases'])
            self.assertTrue(all(unit['state']=='completed' for unit in ledger['attempts']))
            for arm in plan['arms']:
                summary=json.loads((Path(tmp)/'out/repetition_001'/arm/'summary.json').read_text())
                self.assertEqual(8,summary['evidence_access']['verified_source_access_cases'])
                self.assertEqual(0,summary['evidence_access']['invalid_source_access_cases'])
                self.assertEqual(0,summary['evidence_access']['requests_with_omissions'])
                self.assertEqual(32 if arm=='baseline' else 56,summary['evidence_access']['requests_with_selection_witness'])
            changed=copy.deepcopy(plan)
            changed['evidence_policy']['case_access_sha256']='fabricated-source-proof'
            changed['preflight_identity']['evidence_policy']=copy.deepcopy(changed['evidence_policy'])
            changed['lock_sha256']=content_hash({k:v for k,v in changed.items() if k!='lock_sha256'})
            path.write_text(json.dumps(changed))
            with patch('tools.benchmark.build_investigation_graph',side_effect=AssertionError('No graph')) as graph:
                with self.assertRaisesRegex(ValueError,'Evidence-access policy differs'):
                    run(path,Path(tmp)/'bad')
                graph.assert_not_called()


if __name__=='__main__':unittest.main()

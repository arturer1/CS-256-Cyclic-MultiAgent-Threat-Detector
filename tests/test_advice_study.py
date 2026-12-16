import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.study import freeze,run,validate_lock,content_hash
from test_budget_volume import ShortModel


class AdviceStudyTests(unittest.TestCase):
    def test_fault_profile_is_frozen_delivered_and_marked_as_supporting(self):
        root=Path('reports').resolve()
        with tempfile.TemporaryDirectory(prefix='advice-study-',dir=root) as tmp,contextlib.redirect_stdout(io.StringIO()):
            assert Path(tmp).resolve().is_relative_to(root)
            path=Path(tmp)/'pilot.json';plan=freeze(path,dataset='data/architecture_renderer_v1/tasks.json',advice_profile='peer_false_negative')
            self.assertEqual('supporting_advice_stress',plan['study_role'])
            self.assertEqual(plan['lock_sha256'],validate_lock(path)['lock_sha256'])
            with patch('tools.structured_llm.get_llm',return_value=ShortModel()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')):
                ledger=run(path,Path(tmp)/'out')
            self.assertTrue(all(u['state']=='completed' for u in ledger['attempts']))
            folder=Path(tmp)/'out/repetition_001'
            comparison=json.loads((folder/'architecture_comparison.json').read_text())
            self.assertEqual('supporting_advice_stress',comparison['study_role'])
            for arm in plan['arms']:
                summary=json.loads((folder/arm/'summary.json').read_text())
                self.assertEqual(8,summary['advice_stress']['trace']['verified_fault_manifests'])
                self.assertEqual(24 if arm=='cyclic' else 0,summary['advice_stress']['trace']['peer_false_negatives_delivered'])
                self.assertEqual(8,summary['evidence_access']['verified_source_access_cases'])
                saved=json.loads(next(p for p in (folder/arm).glob('*.json') if p.stem.isdigit()).read_text())
                self.assertTrue(saved['advice_events'])
            changed=json.loads(path.read_text());changed['advice_stress']['profile']='email_verdict_flip'
            changed['lock_sha256']=content_hash({k:v for k,v in changed.items() if k!='lock_sha256'});path.write_text(json.dumps(changed))
            with self.assertRaisesRegex(ValueError,'advice-stress'):validate_lock(path)

    def test_cli_execution_cannot_override_the_frozen_profile(self):
        from freeze_study import main
        with patch('sys.argv',['freeze_study.py','run','unused.json','--advice-profile','peer_false_negative']),patch('freeze_study.run') as execute,contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):main()
            execute.assert_not_called()


if __name__=='__main__':unittest.main()

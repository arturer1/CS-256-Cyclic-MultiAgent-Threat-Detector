import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from tools.advice_comparison import compare
from tools.advice_stress import policy


class AdviceComparisonTests(unittest.TestCase):
    def fixture(self,root,profile,fail=False):
        source=Path('data/architecture_renderer_v1/tasks.json').resolve();raw=source.read_bytes();cases=json.loads(raw)
        selected=[next(c for c in cases if c['split']=='development' and c['ground_truth_correlated'] is value) for value in (True,False)]
        folder=root/profile;folder.mkdir()
        identity={'architectures':['baseline','baseline_revise','cyclic'],'selected_cases':2,
            'dataset_path':str(source),'source_file_sha256':hashlib.sha256(raw).hexdigest(),
            'selected_ids_sha256':hashlib.sha256(json.dumps(sorted(c['scenario_id'] for c in selected),sort_keys=True).encode()).hexdigest(),
            'advice_stress':policy(profile),'component_id':'DS_RENDERER','split':'development','protocol':'source_identity_policy_v1'}
        (folder/'evaluation_identity.json').write_text(json.dumps(identity))
        for arm in identity['architectures']:
            (folder/arm).mkdir();summary={'evaluation_identity':identity,'provider':'offline','model':'fixture','token_policy':{},
                'provider_routing':None,'prompt_hash':'same','analysis_code_hash':'same'}
            (folder/arm/'summary.json').write_text(json.dumps(summary))
            for index,case in enumerate(selected):
                row={'scenario_id':case['scenario_id'],'correlated':case['ground_truth_correlated'],
                    'final_detected':case['ground_truth_malicious'],'evaluation_identity':identity}
                if fail and index==0:row.update(correlated=None,final_detected=None,attempt_state='interrupted',errors=['Offline interruption'])
                (folder/arm/(str(index).zfill(4)+'.json')).write_text(json.dumps(row))
        return folder

    def test_all_planned_gains_losses_and_missing_source_trace_are_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);normal=self.fixture(root,'none');stress=self.fixture(root,'email_verdict_flip',True)
            report=compare(normal,stress)
            for arm in ('baseline','baseline_revise','cyclic'):
                table=report['arms'][arm]['task_outcome_transitions']['threat_association']
                self.assertEqual(2,table['planned_pairs']);self.assertEqual(1,table['correctness_lost'])
                self.assertEqual(-50,table['stress_minus_reference_correctness_points'])
                self.assertEqual(2,report['arms'][arm]['stress_advice_trace']['cases_without_primary_snapshots'])
            self.assertEqual(0,report['real_model_calls'])
            (stress/'cyclic/0001.json').unlink()
            with self.assertRaisesRegex(ValueError,'every planned case'):compare(normal,stress)

    def test_different_repetition_or_model_and_wrong_reference_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);normal=self.fixture(root,'none');stress=self.fixture(root,'peer_false_negative')
            with self.assertRaisesRegex(ValueError,'Reference must'):compare(stress,normal)
            path=stress/'cyclic/summary.json';summary=json.loads(path.read_text());summary['model']='other';path.write_text(json.dumps(summary))
            with self.assertRaisesRegex(ValueError,'Arm source/model'):compare(normal,stress)

    def test_source_labels_and_per_row_repetitions_cannot_be_invented(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);normal=self.fixture(root,'none');stress=self.fixture(root,'peer_false_negative')
            path=stress/'cyclic/0000.json';row=json.loads(path.read_text())
            row['domain_ground_truth']={'ip':False};path.write_text(json.dumps(row))
            with self.assertRaisesRegex(ValueError,'source-domain truth'):compare(normal,stress)
            del row['domain_ground_truth'];row['repetition']=2;path.write_text(json.dumps(row))
            with self.assertRaisesRegex(ValueError,'another repetition'):compare(normal,stress)


if __name__=='__main__':unittest.main()

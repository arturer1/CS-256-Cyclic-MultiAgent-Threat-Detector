import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.evaluation_plan import runtime_comparison_binding
from tools.study import freeze,validate_lock,content_hash


class ComparisonDesignBindingTests(unittest.TestCase):
    def setUp(self):
        self.plan=json.loads(Path('docs/EVALUATION_PLAN.json').read_text())

    def test_current_design_names_the_actual_control_and_communication(self):
        binding=runtime_comparison_binding(self.plan)
        self.assertEqual('one_source_review_v2',binding['revision_policy'])
        self.assertEqual({'baseline':4,'baseline_revise':7,'cyclic':7},binding['logical_calls_three_available_sources'])

    def test_wrong_policy_arms_budget_or_protocol_is_rejected(self):
        changes=[('policy','one_source_review_v1'),('arms',['baseline','cyclic']),
                 ('reviews_per_available_specialist',2),('reviews_per_available_specialist',True),
                 ('logical_calls_three_available_sources',{'baseline':4,'baseline_revise':4,'cyclic':7})]
        for key,value in changes:
            with self.subTest(key=key,value=value):
                plan=copy.deepcopy(self.plan);plan['revision_control_profile'][key]=value
                with self.assertRaisesRegex(ValueError,'profile mismatch'):runtime_comparison_binding(plan)
        self.plan['communication_protocol']['version']='frozen_entity_observation_v1'
        with self.assertRaisesRegex(ValueError,'profile mismatch'):runtime_comparison_binding(self.plan)

    def test_freeze_rejects_stale_design_before_preparing_sources_or_models(self):
        self.plan['revision_control_profile']['policy']='one_source_review_v1'
        with patch.object(Path,'read_bytes',return_value=json.dumps(self.plan).encode()), \
             patch('tools.benchmark.run_evaluation',side_effect=AssertionError('No preparation or models')):
            with self.assertRaisesRegex(ValueError,'profile mismatch'):
                freeze('reports/nonexistent_invalid_design_lock_086.json')

    def test_check_rejects_missing_tampered_binding_or_foreign_preflight_policy(self):
        binding=runtime_comparison_binding(self.plan)
        original={'version':'frozen_study_v1','comparison_design_binding':binding,
                  'preflight_identity':{'comparison_profile':binding['revision_policy']}}
        for alteration in ('missing','tampered','foreign_preflight'):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as directory:
                plan=copy.deepcopy(original)
                if alteration=='missing':plan.pop('comparison_design_binding')
                elif alteration=='tampered':plan['comparison_design_binding']['revision_policy']='one_source_review_v1'
                else:plan['preflight_identity']['comparison_profile']='one_source_review_v1'
                plan['lock_sha256']=content_hash(plan)
                path=Path(directory)/'lock.json';path.write_text(json.dumps(plan))
                with self.assertRaisesRegex(ValueError,'comparison design binding'):
                    validate_lock(path)

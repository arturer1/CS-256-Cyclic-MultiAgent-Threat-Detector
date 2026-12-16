import copy
import json
import random
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch
from tools.configuration_dataset import SHAPES, sources
from tools.generalization_dataset import observed_targets,source_case,decode_native,validate_dataset,email_request
from tools.generalization_semantics import source_targets,check_dataset
from tools.audit import audit_sink
from tools.workflow import build_investigation_graph
from tools.benchmark import assemble_inputs
from test_context_capacity import BoundedModel

PATH=Path('data/architecture_configuration_v2/tasks.json')


class ConfigurationDatasetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases=json.loads(PATH.read_text());cls.bundles=validate_dataset(cls.cases,PATH)

    def test_complete_crossing_and_balanced_sources_without_claiming_sample_independence(self):
        self.assertEqual(len(self.cases),864)
        self.assertEqual(Counter(c['ground_truth_correlated'] for c in self.cases),{True:432,False:432})
        self.assertEqual(Counter(c['split'] for c in self.cases),dict.fromkeys(('development','validation','test'),288))
        cells=Counter(c['generalization_groups']['configuration_cell'][0] for c in self.cases)
        self.assertEqual(len(cells),36);self.assertEqual(set(cells.values()),{24})
        for split in ('development','validation','test'):
            per_split=Counter(c['generalization_groups']['configuration_cell'][0] for c in self.cases if c['split']==split)
            self.assertEqual(per_split,dict.fromkeys(cells,8))
        with patch('tools.generalization_dataset.observed_targets',side_effect=AssertionError('Shared annotation oracle')):
            report=check_dataset(PATH)
        self.assertTrue(report['passed'],report['issues'])
        for values in report['source_subset_ceiling_percent'].values():self.assertEqual(set(values.values()),{50.0})

    def test_every_structure_has_source_based_positive_negative_and_reordered_consistency(self):
        for i,shape in enumerate(SHAPES):
            for m in (0,1):
                email,logs,net,receipt=sources(shape,'json_array',8,i,0,0,m)
                actual=observed_targets(email,logs,net,receipt)
                independent=source_targets(email,logs,net,receipt)
                self.assertEqual(actual['associated'],not bool(m))
                self.assertEqual(actual['associated'],independent['associated'])
                random.Random(4).shuffle(net);random.Random(7).shuffle(logs)
                self.assertEqual(source_targets(email,logs,net,receipt)['associated'],actual['associated'])

    def test_missing_required_alias_or_translation_never_becomes_known_negative(self):
        for shape in ('deep_alias','alias_translation'):
            email,logs,net,receipt=sources(shape,'json_array',1,0,0,0,0)
            first=next(row for row in net if row['record_type']=='alias' and row['dns_name']==email_request(email)[0])
            net.remove(first)
            self.assertIsNone(source_targets(email,logs,net,receipt)['associated'])
            self.assertIsNone(observed_targets(email,logs,net,receipt)['associated'])

    def test_largest_example_of_each_structure_fits_common_budget_with_all_sources(self):
        for shape in SHAPES:
            case=max((c for c in self.cases if c['generalization_groups']['identity_structure']==[shape]),
                     key=lambda c:(PATH.parent/c['frozen_inputs']['file']).stat().st_size)
            original=copy.deepcopy(self.bundles[case['scenario_id']])
            for arm in ('baseline','baseline_revise','cyclic'):
                calls=[];token=audit_sink.set(calls.append)
                try:
                    with patch('tools.structured_llm.get_llm',return_value=BoundedModel()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('Live collection')):
                        state=build_investigation_graph(arm=='cyclic',revision_control=arm!='baseline').invoke({
                            'raw_inputs':assemble_inputs(case),'prepared_inputs':copy.deepcopy(original),
                            'assessment_context':original['email']['structured_data']['assessment_context'],
                            'structured_interactions':True,'association_uncertainty':True,
                            'require_complete_evidence':True,'iteration_count':0,'max_iterations':12},config={'recursion_limit':32})
                    self.assertEqual(len(calls),4 if arm=='baseline' else 7)
                    self.assertTrue(all(c['estimated_prompt_tokens']<=c['prompt_budget'] for c in calls))
                    self.assertFalse(state['omitted_evidence_ids'])
                    self.assertEqual(self.bundles[case['scenario_id']],original)
                finally:audit_sink.reset(token)


if __name__=='__main__':unittest.main()

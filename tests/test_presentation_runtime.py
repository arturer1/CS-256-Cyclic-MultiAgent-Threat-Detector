import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import tiktoken

from tools.presentation_dataset import validate_dataset,VIEWS
from tools.benchmark import run_evaluation,assemble_inputs
from tools.workflow import build_investigation_graph
from tools.audit import audit_sink
from test_native_capacity import FullNativeModel
from test_native_integration import incident


class PresentationRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path=Path('data/architecture_presentation_v2/tasks.json');cls.cases=json.loads(cls.path.read_text())
        cls.bundles=validate_dataset(cls.cases,cls.path)

    def test_mock_three_arm_pipeline_exports_joint_paired_comparison_without_private_model_inputs(self):
        test=self
        class Graph:
            def invoke(self,state,config):
                test.assertTrue(state['association_uncertainty']);test.assertTrue(state['structured_interactions'])
                test.assertNotIn('presentation',state);test.assertNotIn('evaluation_labels',state)
                output=copy.deepcopy(state);ids=[e['evidence_id'] for part in state['prepared_inputs'].values() for e in part['evidence']]
                output.update(incident=incident(ids=ids),output_contract='evidence_aware_incident_v1',threat_narrative='Offline mock, not empirical architecture performance.')
                for domain,part in state['prepared_inputs'].items():
                    finding={k:v for k,v in incident(ids=ids).items() if k in ('status','verdict','severity','confidence','summary','evidence_ids','recommendations')}
                    finding['evidence_ids']=[e['evidence_id'] for e in part['evidence']]
                    output[domain+'_reports']=[{**part,'finding':finding,'raw_analysis':'Offline mock'}]
                return output
        root=Path('reports').resolve()
        with tempfile.TemporaryDirectory(prefix='presentation-runtime-',dir=root) as tmp,contextlib.redirect_stdout(io.StringIO()),patch('tools.benchmark.build_investigation_graph',return_value=Graph()):
            assert Path(tmp).resolve().is_relative_to(root)
            reports=run_evaluation(('baseline','baseline_revise','cyclic'),self.path,tmp,revision_control=True)
            folder=next(Path(tmp).iterdir());comparison=json.loads((folder/'presentation_comparison.json').read_text())
            self.assertEqual('binding_all_views_joint_correctness',comparison['primary_endpoint'])
            self.assertFalse((folder/'architecture_comparison.json').exists())
        for report in reports.values():
            self.assertEqual(18,report['presentation']['base_parents'])
            self.assertEqual(50,report['presentation']['primary_binding_joint_all_views']['balanced_joint_correct_percent'])
            self.assertEqual(100,report['presentation']['by_view']['field_order']['agreement_all_planned_pairs_percent'])

    def test_largest_view_sources_fit_all_arms_with_full_output_allowances(self):
        encoder=tiktoken.get_encoding('cl100k_base')
        selected=[max((c for c in self.cases if c['presentation']['view']==view),key=lambda c:len(encoder.encode(json.dumps(self.bundles[c['scenario_id']])))) for view in VIEWS]
        for case in selected:
            bundle=self.bundles[case['scenario_id']]
            for arm in ('baseline','baseline_revise','cyclic'):
                with self.subTest(view=case['presentation']['view'],arm=arm):
                    calls=[];token=audit_sink.set(calls.append)
                    try:
                        with patch('tools.structured_llm.get_llm',return_value=FullNativeModel()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')):
                            state=build_investigation_graph(arm=='cyclic',revision_control=arm!='baseline').invoke({
                                'raw_inputs':assemble_inputs(case),'prepared_inputs':copy.deepcopy(bundle),
                                'assessment_context':bundle['email']['structured_data']['assessment_context'],
                                'structured_interactions':True,'association_uncertainty':True,'iteration_count':0,'max_iterations':12},config={'recursion_limit':32})
                        self.assertEqual('complete',state['incident']['status'])
                        self.assertEqual(4 if arm=='baseline' else 7,len(calls))
                        self.assertFalse(state['omitted_evidence_ids']);self.assertFalse(state['investigation_limits'])
                        self.assertTrue(all(c['estimated_prompt_tokens']<=c['prompt_budget'] for c in calls))
                    finally:audit_sink.reset(token)


if __name__=='__main__':unittest.main()

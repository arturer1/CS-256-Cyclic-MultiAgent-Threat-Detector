import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.audit import record_call
from tools.evidence_policy import selection,witness
from tools.benchmark import run_evaluation
from test_native_integration import incident


class EvidenceAccessPipelineTests(unittest.TestCase):
    def test_changed_source_requests_cannot_score_correct_even_with_valid_incident_output(self):
        class Graph:
            def invoke(self,state,config):
                records=[e for part in state['prepared_inputs'].values() for e in part['evidence']]
                chosen=selection(copy.deepcopy(records));chosen['records'][0]['raw_entry']='Wrong source facts'
                answer=incident(ids=[e['evidence_id'] for e in records])
                record_call({'call_id':'offline-tamper','attempt':1,'role':'synthesis','status':'success',
                    'messages':[['system','Offline fixture'],['human',json.dumps({'evidence':chosen})]],
                    'evidence_selection':witness(chosen),'response':json.dumps(answer),
                    'estimated_prompt_tokens':100,'prompt_budget':16000})
                return {**state,'incident':answer,'output_contract':'evidence_aware_incident_v1'}
        root=Path('reports').resolve()
        with tempfile.TemporaryDirectory(prefix='evidence-pipeline-',dir=root) as tmp,contextlib.redirect_stdout(io.StringIO()),patch('tools.benchmark.build_investigation_graph',return_value=Graph()):
            assert Path(tmp).resolve().is_relative_to(root)
            results=run_evaluation(('baseline','baseline_revise','cyclic'),'data/architecture_renderer_v1/tasks.json',tmp,revision_control=True)
        for summary in results.values():
            self.assertEqual(48,summary['evidence_access']['invalid_source_access_cases'])
            self.assertEqual(0,summary['primary_metrics']['correlation']['correct'])
            self.assertEqual(0,summary['interaction_scoring']['metrics']['grounded_exact_link_set_accuracy_all_attempts_percent'])


if __name__=='__main__':unittest.main()

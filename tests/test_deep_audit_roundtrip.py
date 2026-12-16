"""Whole frozen pipeline using an explicitly marked offline model fixture."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.study import freeze,run,sha
from tools.study_results import read_study
from tools.reporting import ScenarioRecorder
from tools.development_readiness import assess
from analyze_study import analyze,markdown
from test_backend_study import WireFixture

PROOF={}


class FixtureRecorder(ScenarioRecorder):
    def __init__(self,directory,index,row,*args,**kwargs):
        row['offline_fixture']=True
        super().__init__(directory,index,row,*args,**kwargs)


class DeepRoundTripTests(unittest.TestCase):
    def test_freeze_execute_one_schema_repair_resume_reload_score_analyze_and_readiness_without_network(self):
        class Wire(WireFixture):
            first=True
            def invoke(self,messages):
                response=super().invoke(messages)
                if self.first:
                    self.first=False;value=json.loads(response.content)
                    value['evidence_ids']=['not-a-public-source-id'];response.content=json.dumps(value)
                return response
        with tempfile.TemporaryDirectory(prefix='deep-roundtrip-',dir='reports') as tmp,contextlib.redirect_stdout(io.StringIO()):
            root=Path(tmp);lock=root/'pilot.json';out=root/'output'
            plan=freeze(lock,dataset='data/architecture_configuration_v2/tasks.json')
            with patch('tools.structured_llm.get_llm',return_value=Wire()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No collection')),patch('tools.benchmark.ScenarioRecorder',FixtureRecorder):
                ledger=run(lock,out)
            self.assertEqual(24,len(ledger['attempts']))
            self.assertTrue(all(u['state']=='completed' for u in ledger['attempts']))
            original={u['row_path']:sha(u['row_path']) for u in ledger['attempts']}
            with patch('tools.structured_llm.get_llm',side_effect=AssertionError('Completed work must not reissue inference')),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No collection')):
                run(lock,out)
            self.assertEqual(original,{p:sha(p) for p in original})
            declared,cases,rows,coverage=read_study(lock,out)
            self.assertTrue(coverage['all_planned_units_terminal'])
            self.assertEqual(24,coverage['offline_fixture_rows'])
            self.assertEqual(1,sum(c.get('is_repair',False) for rs in rows[1].values() for r in rs for c in r['calls']))
            result=analyze(lock,out)
            self.assertEqual('offline_fixture',result['empirical_inference_status'])
            self.assertFalse(result['scientific_claim_authorized'])
            if plan.get('workflow_scope_binding'):
                self.assertEqual(plan['workflow_scope_binding'],result['workflow_scope_binding'])
                self.assertIn('every planned mistake, abstention and execution failure remains included',markdown(result))
            readiness=assess(declared,cases,rows,coverage)
            for arm,data in readiness['arms'].items():
                self.assertTrue(data['checks']['canonical_policy_clauses_delivered'])
                self.assertTrue(data['checks']['declared_schedule_completed'])
                self.assertTrue(data['checks']['declared_queries_completed'])
                self.assertTrue(data['checks']['final_validity_target'])
                self.assertFalse(data['checks']['resource_coverage'])  # Unknown fixture cost remains unknown.
            self.assertFalse(readiness['engineering_targets_met'])
            summaries=[json.loads((out/'repetition_001'/arm/'summary.json').read_text()) for arm in plan['arms']]
            self.assertEqual(1,len({s['analysis_code_hash'] for s in summaries}))
            self.assertEqual(1,len({s['composed_prompt_hash'] for s in summaries}))
            self.assertTrue(all(s['analysis_hash_policy']=='runtime_python_tree_v1' for s in summaries))
            PROOF.update(planned_attempts=24,marked_offline_fixture_rows=24,schema_repairs=1,
                resume_reissued_inference=False,persisted_rows_unchanged_on_resume=True,
                analysis_classification=result['empirical_inference_status'],
                workflow_scope_bound=bool(result.get('workflow_scope_binding')),
                policy_delivery_and_work_completion=True,unknown_cost_preserved=True,
                real_model_calls=0,live_tool_calls=0)


if __name__=='__main__':unittest.main()

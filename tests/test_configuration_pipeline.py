import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.study import freeze,run,configuration_selection,validate_lock,content_hash
from tools.study_results import read_study
from tools.development_readiness import assess
from test_backend_study import WireFixture

PROBE={}
DATA='data/architecture_configuration_v2/tasks.json'


class ConfigurationPipelineTests(unittest.TestCase):
    def test_complete_final_grid_is_required_and_pilot_is_explicitly_one_cell(self):
        cases=json.loads(Path(DATA).read_text())
        ids=[c['scenario_id'] for c in cases if c['split']=='test']
        plan={'dataset':DATA,'stage':'final','split':'test','case_ids':ids}
        result=configuration_selection(plan)
        self.assertEqual(result['selected_condition_cells'],36)
        self.assertTrue(result['full_grid_required'])
        for bad_ids in (ids[:-1],ids[:8]):
            bad={**plan,'case_ids':bad_ids}
            with self.assertRaisesRegex(ValueError,'complete 36-cell'):configuration_selection(bad)

    def test_frozen_three_arm_mocked_pipeline_keeps_sources_contracts_and_unknown_cost(self):
        with tempfile.TemporaryDirectory(dir='reports') as temp,contextlib.redirect_stdout(io.StringIO()):
            root=Path(temp);path=root/'pilot.json';out=root/'outputs'
            plan=freeze(path,dataset=DATA)
            self.assertEqual(plan['study_role'],'supporting_finite_configuration_grid')
            self.assertEqual(plan['configuration_selection_policy']['selected_cases'],8)
            self.assertFalse(plan['configuration_selection_policy']['full_grid_required'])
            forged=copy.deepcopy(plan);forged['generalization']['cohort']='renderer'
            forged['lock_sha256']=content_hash({k:v for k,v in forged.items() if k!='lock_sha256'})
            path.write_text(json.dumps(forged))
            with self.assertRaisesRegex(ValueError,'cohort must match'):validate_lock(path)
            path.write_text(json.dumps(plan))
            with patch('tools.structured_llm.get_llm',return_value=WireFixture()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')),patch('tools.association_policy.association_answer',side_effect=AssertionError('No reference answers in agents')):
                ledger=run(path,out)
            locked,cases,rows,coverage=read_study(path,out)
            report=assess(locked,cases,rows,coverage)
            self.assertEqual(len(ledger['attempts']),24)
            self.assertTrue(coverage['all_planned_units_terminal'])
            self.assertTrue(report['request_invariants']['passed'],report['request_invariants'])
            for arm,values in rows[1].items():
                self.assertTrue(all(r['evidence_access']['passed'] for r in values))
                self.assertTrue(all(not r['errors'] for r in values))
                self.assertEqual(sum(len(r['calls']) for r in values),32 if arm=='baseline' else 56)
                self.assertTrue(all(r['result']['synthesis_wire_contract']=='association_assessment_v2' for r in values))
                self.assertFalse(report['arms'][arm]['checks']['resource_coverage'])
            self.assertFalse(report['engineering_targets_met'])  # Fixture has no real billing telemetry.
            self.assertFalse(report['scientific_claim_authorized'])
            PROBE.update({'passed':True,'ledger_units':24,'request_invariants':report['request_invariants'],
                'unknown_cost_correctly_blocks_readiness':True,'real_model_calls':0,'live_tool_calls':0})


if __name__=='__main__':unittest.main()

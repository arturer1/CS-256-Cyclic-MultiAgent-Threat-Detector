import copy
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tools.audit import audit_sink
from tools.evidence import record
from tools.workflow import build_investigation_graph
from tools.revision_control import ARMS, diagnostics, comparison_checks


class Model:
    model_name = 'mock-shared-model'
    temperature = .1
    extra_body = {'provider': {'only':['mock']}}

    def __init__(self, repair=False):
        self.messages = []
        self.repair = repair
        self.failed = False

    def invoke(self, messages):
        self.messages.append(copy.deepcopy(messages))
        context = json.loads(messages[1][1])
        ids = [e['evidence_id'] for e in context['evidence']['records']]
        value = {'status':'complete','verdict':'benign','severity':'low','confidence':.8,
                 'summary':'Source assessment.', 'evidence_ids':ids, 'recommendations':[]}
        if 'relationships' in context:
            value.update(correlated=False, correlation_confidence=.2, relationship_ids=[], hypotheses=[])
        elif self.repair and 'revision' in context and not self.failed:
            self.failed = True
            value['evidence_ids'] = ['invalid-citation']
        return SimpleNamespace(content=json.dumps(value),
            usage_metadata={'input_tokens':len(json.dumps(context)), 'output_tokens':1,'total_tokens':len(json.dumps(context))+1},
            response_metadata={'provider':'mock'})


class RevisionControlTests(unittest.TestCase):
    def fixture(self, entities=True):
        raw = {'email':'From: notices@example.org\nSubject: Document\nEmail source.', 'log':'local.json','ip':'192.0.2.1'}
        prepared = {d:{'structured_data':{'status':'complete'}, 'evidence':[
            record(d, d, (f'192.0.2.1 {d.upper()}_ONLY' if entities else f'{d.upper()}_ONLY'))]}
                    for d in raw}
        return raw, prepared

    def run_graph(self, arm, raw, prepared, **extra):
        events = []
        token = audit_sink.set(events.append)
        try:
            model = Model(repair=extra.pop('repair',False))
            with patch('tools.structured_llm.get_llm', return_value=model), patch('tools.analysis_engine.prepare', side_effect=AssertionError('Live preparation')):
                result = build_investigation_graph(arm == 'cyclic', revision_control=arm != 'baseline').invoke({
                    'raw_inputs':raw, 'prepared_inputs':copy.deepcopy(prepared),
                    'iteration_count':0, 'max_iterations':12, **extra}, config={'recursion_limit':32})
        finally:
            audit_sink.reset(token)
        row = {'scenario_id':'case','source_status':{d:p['structured_data']['status'] for d,p in prepared.items()},
               'calls':events, 'result':result, 'token_usage':result.get('token_usage',{})}
        row['revision_control'] = diagnostics(row)
        return result, events, row

    def test_three_arms_share_primaries_review_instructions_and_synthesis_evidence(self):
        raw, prepared = self.fixture()
        original = copy.deepcopy(prepared)
        rows, calls = {}, {}
        for arm in ARMS:
            result, events, row = self.run_graph(arm, raw, prepared)
            rows[arm] = [row]; calls[arm] = events
            self.assertEqual(len(events), 4 if arm == 'baseline' else 7)
            if arm != 'baseline':
                self.assertEqual(result['revision_completion'], dict.fromkeys(raw,'completed'))
                self.assertEqual(len(result['specialist_passes']),6)
            for domain in raw:
                primary = next(e for e in events if e['role'] == domain)
                self.assertNotIn('revision',json.loads(primary['messages'][1][1]))
        self.assertEqual(prepared,original)
        for domain in raw:
            first = [next(e for e in calls[arm] if e['role']==domain)['messages'] for arm in ARMS]
            self.assertTrue(all(p==first[0] for p in first))
            reviews = [next(e for e in calls[arm] if e['role']==domain and 'revision' in json.loads(e['messages'][1][1])) for arm in ('baseline_revise','cyclic')]
            self.assertEqual(reviews[0]['messages'][0],reviews[1]['messages'][0])
            for review in reviews:
                self.assertTrue(json.loads(review['messages'][1][1])['revision']['previous_finding'])
            own = json.loads(reviews[0]['messages'][1][1])
            self.assertEqual(own['peer_answers'],[])
            self.assertEqual({e['domain'] for e in own['evidence']['records']},{domain})
            self.assertTrue(json.loads(reviews[1]['messages'][1][1])['peer_answers'])
        for arm in ARMS:
            synth=json.loads(calls[arm][-1]['messages'][1][1])
            self.assertEqual(synth['inquiries'],[])
        checks = comparison_checks(rows)
        self.assertEqual(checks['matched_opportunities_verified'],1)
        self.assertFalse(checks['physical_compute_equal'])

    def test_no_entities_still_get_exactly_one_review_without_peer_answers(self):
        raw, prepared = self.fixture(entities=False)
        for arm in ('baseline_revise','cyclic'):
            result, events, _ = self.run_graph(arm,raw,prepared)
            self.assertEqual(len(events),7)
            self.assertEqual(result['inquiries'],[])
            self.assertTrue(all(not json.loads(e['messages'][1][1]).get('peer_answers') for e in events))

    def test_unavailable_sources_do_not_get_model_calls_and_skips_are_explicit(self):
        raw, prepared = self.fixture()
        prepared['ip']={'structured_data':{'status':'unavailable','error':'No observations'},'evidence':[]}
        for arm in ('baseline_revise','cyclic'):
            result, events, _ = self.run_graph(arm,raw,prepared)
            self.assertEqual(len(events),5)
            self.assertFalse(any(e['role']=='ip' for e in events))
            self.assertEqual(result['revision_completion']['ip'],'skipped_source_unavailable')

    def test_low_iteration_budget_is_disclosed_instead_of_silently_matched(self):
        raw, prepared = self.fixture()
        rows={}
        for arm in ARMS:
            result, _, row = self.run_graph(arm,raw,prepared,max_iterations=3)
            rows[arm]=[row]
            if arm!='baseline':
                self.assertTrue(any('scheduled review not completed' in item for item in result['investigation_limits']))
        self.assertEqual(comparison_checks(rows)['not_verified'],1)

    def test_repairs_do_not_count_as_extra_scheduled_reviews(self):
        raw, prepared = self.fixture()
        _, events, row = self.run_graph('baseline_revise',raw,prepared,repair=True)
        self.assertEqual(len(events),8)
        self.assertEqual(row['revision_control']['repair_attempts'],1)
        self.assertEqual(row['revision_control']['logical_calls_and_attempts']['email:revision:logical_calls'],1)
        self.assertEqual(row['revision_control']['logical_calls_and_attempts']['email:revision:attempts'],2)

    def test_control_policy_cannot_be_overridden_or_seeded_with_peer_messages(self):
        raw, prepared = self.fixture()
        result, events, _ = self.run_graph('baseline_revise',raw,prepared,communication_enabled=True,
            revision_completion=dict.fromkeys(raw,'completed'), inquiries=[{'malicious_injected_peer':'OTHER_SOURCE'}])
        self.assertFalse(result['communication_enabled'])
        self.assertEqual(result['inquiries'],[])
        self.assertEqual(len(events),7)

    def test_control_checks_reject_leaked_peer_evidence_or_changed_sources(self):
        raw, prepared = self.fixture()
        rows={arm:[self.run_graph(arm,raw,prepared)[2]] for arm in ARMS}
        clean=copy.deepcopy(rows)
        review=next(c for c in rows['baseline_revise'][0]['calls'] if 'revision' in json.loads(c['messages'][1][1]))
        payload=json.loads(review['messages'][1][1]);payload['peer_answers']=[{'finding':'OTHER_SOURCE'}]
        review['messages'][1][1]=json.dumps(payload)
        rows['baseline_revise'][0]['revision_control']=diagnostics(rows['baseline_revise'][0])
        self.assertFalse(comparison_checks(rows)['cases'][0]['checks']['independent_reviews_are_source_local'])
        rows=clean
        rows['cyclic'][0]['revision_control']['specialist_passes'][-1]['source_payload_sha256']='changed'
        self.assertFalse(comparison_checks(rows)['cases'][0]['checks']['source_payloads_preserved_during_reviews'])

    def test_primary_controlled_metric_labels_the_correct_comparator(self):
        from tools.architecture_metrics import architecture_comparison
        results={name:[] for name in ARMS}
        for name in ARMS:
            for i, truth in enumerate((True,False,True,False)):
                results[name].append({'scenario_id':str(i),'correlated':not truth if name=='baseline_revise' else truth,
                    'final_detected':True,'ground_truth_malicious':True,'ground_truth_correlated':truth,
                    'dataset_annotations':{'scenario_type':'binding','family_id':str(i//2)}})
        report=architecture_comparison(results,comparator='baseline_revise')
        self.assertEqual(report['primary_contrast'],'cyclic_minus_baseline_revise')
        primary=report['endpoints']['primary_binding_correlation']
        self.assertEqual(primary['cyclic_minus_baseline_revise_balanced_accuracy_points'],100)
        self.assertEqual(primary['baseline_revise']['correct'],0)
        original=architecture_comparison(results)['endpoints']['primary_binding_correlation']
        self.assertEqual(original['cyclic_minus_baseline_balanced_accuracy_points'],0)

    def test_control_checks_compare_request_policy_per_role_and_phase(self):
        raw, prepared = self.fixture()
        rows={arm:[self.run_graph(arm,raw,prepared)[2]] for arm in ARMS}
        rows['cyclic'][0]['revision_control']['request_policy_by_role_phase']['email:revision']='different-ceiling'
        checks=comparison_checks(rows)
        self.assertEqual(checks['cases'][0]['request_policy_check'],'failed')
        self.assertEqual(checks['matched_opportunities_verified'],0)
        rows['cyclic'][0]['revision_control']['logical_calls_and_attempts']['email:primary:logical_calls']=2
        self.assertFalse(comparison_checks(rows)['cases'][0]['checks']['one_primary_per_available_source'])

    def test_cli_control_preflight_defaults_to_the_controlled_dataset_without_spending(self):
        from tools.benchmark import evaluation_cli
        with patch('sys.argv',['evaluate_comparison.py','--revision-control','--dry-run','--judge']), patch('tools.benchmark.build_investigation_graph') as graph, patch('tools.benchmark.prepare') as prepare, patch('judge.config.JudgeConfig.from_env') as judge, patch('builtins.print'):
            preview=evaluation_cli(('baseline','cyclic'))
        self.assertEqual(preview['architectures'],list(ARMS))
        from tools.evaluation_suites import resolve_dataset
        source=json.loads(resolve_dataset().read_text())
        self.assertEqual(preview['scenarios'],sum(c['split']=='development' for c in source))
        self.assertEqual(preview['evaluation_identity']['component_id'],'DS_CONTROLLED')
        self.assertEqual(preview['evaluation_identity']['output_contract'],'evidence_aware_incident_v1')
        self.assertEqual(preview['revision_control']['primary_contrast'],'cyclic_minus_baseline_revise')
        graph.assert_not_called();prepare.assert_not_called();judge.assert_not_called()

    def test_three_arm_runner_and_judge_discovery_include_the_control(self):
        from tools.benchmark import run_evaluation
        from judge.runner import judge_saved_run
        raw, prepared = self.fixture()
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); path=root/'cases.json'
            cases=[{'scenario_id':f'case{i}', 'ground_truth_malicious':False,'ground_truth_correlated':False,
                    'events':[{'task_type':d+'_analysis','input_data':v,'is_malicious':False} for d,v in raw.items()]} for i in range(6)]
            path.write_text(json.dumps(cases))
            def prep(domain,value):return prepared[domain]['structured_data'], prepared[domain]['evidence']
            with patch('tools.structured_llm.get_llm',return_value=Model()), patch('tools.benchmark.validate_holdout'), patch('tools.benchmark.prepare',side_effect=prep), patch('builtins.print'):
                summaries=run_evaluation(ARMS,path,root/'out',root/'cache.json',revision_control=True)
                run=root/'out'/summaries['baseline']['run_id']
                judge_path=judge_saved_run(run,dry_run=True)
            checks=json.loads((run/'revision_control_checks.json').read_text())
            self.assertEqual(checks['matched_opportunities_verified'],6)
            self.assertEqual(len({tuple(json.loads((run/'baseline'/f'{i:04d}.json').read_text())['execution_order']) for i in range(6)}),6)
            self.assertTrue((run/'baseline_revise/summary.json').is_file())
            manifest=json.loads((judge_path/'manifest.json').read_text())
            self.assertEqual({c['architecture'] for c in manifest['candidates']},set(ARMS))
            self.assertEqual(len(manifest['candidates']),18)
            judge_summary=json.loads((judge_path/'summary.json').read_text())
            self.assertIn('baseline_revise',judge_summary['by_architecture'])
            self.assertIn('revision_control_paired_criteria',judge_summary)

import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from state.interactions import EvidenceAwareIncident
from state.label_ontology import EvaluationDecision
from tools.evaluation import parse_correlation_decision,parse_final_decision
from tools.decision_metrics import ontology_decision
from tools.link_evaluation import score_links,PARTIAL_VERSION
from tools.uncertainty_metrics import association_metrics,fit_state_majority,comparison


def incident(answer='insufficient_evidence',verdict='malicious'):
    return {'status':'complete','verdict':verdict,'severity':'low','confidence':.5,
        'summary':'Mock output, not empirical model evidence','evidence_ids':['e'],'recommendations':[],
        'correlated':False,'correlation_confidence':.5,'relationship_ids':[],'hypotheses':[],
        'interactions':[],'association_answer':answer,'association_reason':'Necessary evidence cannot establish the requested link.'}


def result(answer='insufficient_evidence',verdict='malicious'):
    return {'output_contract':'evidence_aware_incident_v1','incident':incident(answer,verdict)}


class UncertaintyContractTests(unittest.TestCase):
    def test_association_uncertainty_does_not_cancel_known_activity_or_become_false(self):
        state=result()
        self.assertIsNone(parse_correlation_decision(state));self.assertTrue(parse_final_decision(state))
        decision=ontology_decision({'result':state,'correlated':None},'correlated')
        self.assertEqual((decision.prediction,decision.execution),('insufficient_evidence','complete'))
        negative=result('supported_negative','unknown')
        self.assertFalse(parse_correlation_decision(negative))
        with self.assertRaisesRegex(ValueError,'unknown activity'):parse_final_decision(negative)
        self.assertEqual(ontology_decision({'result':negative,'correlated':False},'correlated').prediction,'supported_negative')
        for field in ('association_answer','association_reason'):
            self.assertIn(field,EvidenceAwareIncident.model_json_schema()['required'])
        wrong=incident();wrong['correlated']=True
        with self.assertRaises(ValueError):EvidenceAwareIncident.model_validate(wrong)

    def test_unknown_empty_graph_is_not_known_negative_or_execution_failure(self):
        gold={'version':PARTIAL_VERSION,'cases':{'u':{'answerability':'unanswerable','links':[],'available_evidence_ids':['e']},
            'n':{'answerability':'answerable','links':[],'available_evidence_ids':['e']}}}
        rows=[{'scenario_id':'u','result':result()},{'scenario_id':'n','result':result()}]
        score=score_links(rows,gold,['u','n'])
        self.assertEqual(score['unknown_graph_truth_cases'],1)
        self.assertEqual(score['correct_explicit_uncertainty_cases'],1)
        self.assertEqual(score['negative_cases'],1)
        self.assertEqual(score['correct_rejection_all_negative_attempts_percent'],0)
        self.assertEqual(score['unanswered_negative_cases'],1)
        self.assertEqual(score['execution_states'],{'complete':2})
        wrong=score_links([{'scenario_id':'u','result':result('supported_negative')}],gold,['u'])
        self.assertEqual(wrong['unsupported_definite_graph_answers'],1)
        self.assertEqual(wrong['correct_explicit_uncertainty_cases'],0)
        self.assertIsNone(wrong['exact_link_set_accuracy_all_attempts_percent'])
        failed=score_links([{'scenario_id':'u','errors':['HTTP failure']}],gold,['u'])
        self.assertEqual(failed['correct_explicit_uncertainty_cases'],0)
        self.assertEqual(failed['failed_unknown_graph_cases'],1)


class UncertaintyDatasetTests(unittest.TestCase):
    source=Path('data/architecture_uncertainty_v1/tasks.json')

    @classmethod
    def setUpClass(cls):
        from tools.uncertainty_dataset import validate_dataset
        cls.cases=json.loads(cls.source.read_text());cls.bundles=validate_dataset(cls.cases,cls.source)

    def test_partial_labels_are_independently_checked_without_primary_imports(self):
        from tools.semantic_validation import check_dataset
        from collections import Counter
        with patch('tools.uncertainty_dataset.assess',side_effect=AssertionError('Shared oracle')), \
             patch('tools.uncertainty_dataset.prepare',side_effect=AssertionError('Shared preparation')):
            report=check_dataset(self.source)
        self.assertTrue(report['passed'],report['issues'][:3])
        self.assertEqual(Counter(c['ground_truth_correlated'] for c in self.cases),{True:72,False:144,None:648})
        self.assertEqual(len({c['family_id'] for c in self.cases}),18)
        for c in self.cases:
            if c['variant'].endswith(':missing_log'):
                self.assertNotIn('is_malicious',c['events'][1])
                self.assertEqual(c['evaluation_labels']['source_availability']['log'],'unavailable')
            if c['variant'].endswith(':receiver_clock_overlap') and c['ground_truth_correlated'] is False:
                self.assertEqual(c['evaluation_labels']['endpoints']['threat_association']['answerability'],'answerable')

    def test_rebuild_is_reproducible_and_private_view_names_cannot_override_source_shape(self):
        from tools.uncertainty_dataset import build_dataset,validate_dataset
        from tools.semantic_validation import check_dataset
        from tools.architecture_dataset import encoded,sha
        import shutil
        with tempfile.TemporaryDirectory() as tmp:
            rebuilt=build_dataset(output=Path(tmp)/'rebuilt/tasks.json')
            self.assertEqual(sha(rebuilt.read_bytes()),sha(self.source.read_bytes()))
            root=Path(tmp)/'mutant';shutil.copytree(self.source.parent,root)
            path=root/'tasks.json';cases=json.loads(path.read_text())
            c=next(c for c in cases if c['variant'].endswith(':missing_log'))
            # Swap two view labels so every variant still exists. The evidence
            # and truth annotations remain untouched; only the report strata lie.
            other=next(o for o in cases if o['family_id']==c['family_id'] and o['variant']==c['variant'].replace(':missing_log',':complete'))
            c['variant'],other['variant']=other['variant'],c['variant']
            path.write_bytes(encoded(cases));m=path.with_suffix('.manifest.json');manifest=json.loads(m.read_text())
            manifest['dataset_sha256']=sha(path.read_bytes());m.write_bytes(encoded(manifest))
            with self.assertRaisesRegex(ValueError,'view annotation'):validate_dataset(cases,path)
            self.assertFalse(check_dataset(path)['passed'])

    def test_state_metrics_do_not_reward_always_unknown_as_perfect_and_keep_failures_distinct(self):
        rows=[{'scenario_id':c['scenario_id'],'evaluation_labels':c['evaluation_labels'],
            'dataset_annotations':{'family_id':c['family_id'],'variant':c['variant']},'result':result(),'correlated':None} for c in self.cases]
        score=association_metrics(rows)
        self.assertEqual(score['overall']['operational_exact_state_accuracy_all_in_scope_percent'],75)
        self.assertAlmostEqual(score['family_weighted']['macro_state_accuracy_percent'],100/3)
        self.assertEqual(score['overall']['over_abstention_on_answerable_cases'],216)
        for row in rows:row.update(result={},errors=['Transport failure'])
        self.assertEqual(association_metrics(rows)['overall']['correct_insufficient_evidence_percent'],0)

    def test_preflight_and_references_are_free_and_use_separate_operational_metrics(self):
        from tools.benchmark import run_evaluation
        with tempfile.TemporaryDirectory() as tmp,patch('tools.benchmark.build_investigation_graph',side_effect=AssertionError('No model')),contextlib.redirect_stdout(io.StringIO()):
            preview=run_evaluation(('baseline','cyclic'),self.source,dry_run=True,link_truth_path=self.source.parent/'links_v2.json')
            summary=run_evaluation(('baseline','cyclic'),self.source,tmp,references_only=True,link_truth_path=self.source.parent/'links_v2.json')
        self.assertEqual(preview['evaluation_identity']['output_contract'],'evidence_aware_incident_v1')
        metrics=summary['association_uncertainty']['references']['always_insufficient']['overall']
        self.assertEqual(metrics['operational_exact_state_accuracy_all_in_scope_percent'],75)
        self.assertAlmostEqual(metrics['macro_state_accuracy_percent'],100/3)
        join=summary['association_uncertainty']['references']['public_join']['overall']
        self.assertEqual(join['macro_state_accuracy_percent'],100)
        self.assertEqual(summary['real_model_calls'],0)

    def test_real_graph_contract_preserves_known_activity_with_an_unavailable_peer(self):
        from tools.workflow import build_investigation_graph
        from tools.benchmark import assemble_inputs
        from tools.audit import audit_sink
        class Model:
            def invoke(inner,messages):
                context=json.loads(messages[1][1]);ids=[e['evidence_id'] for e in context['evidence']['records']]
                body={'status':'complete','verdict':'malicious' if context.get('domain')=='email' else 'benign',
                    'severity':'low','confidence':.5,'summary':'Mock finding','evidence_ids':ids[:1],'recommendations':[]}
                if 'association_contract' in context:body={**incident(), 'evidence_ids':ids[:1]}
                if context.get('association_contract','').startswith('association_assessment_v2'):
                    body.pop('correlated');body.pop('relationship_ids')
                return SimpleNamespace(content=json.dumps(body),usage_metadata={'input_tokens':1,'output_tokens':1,'total_tokens':2})
        c=next(c for c in self.cases if c['variant']=='b000:missing_log')
        for arm in ('baseline','baseline_revise','cyclic'):
            calls=[];token=audit_sink.set(calls.append)
            try:
                with patch('tools.structured_llm.get_llm',return_value=Model()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('Live source')):
                    state=build_investigation_graph(arm=='cyclic',revision_control=arm!='baseline').invoke({
                        'raw_inputs':assemble_inputs(c),'prepared_inputs':copy.deepcopy(self.bundles[c['scenario_id']]),
                        'assessment_context':self.bundles[c['scenario_id']]['email']['structured_data']['assessment_context'],
                        'structured_interactions':True,'association_uncertainty':True,'iteration_count':0,'max_iterations':12},config={'recursion_limit':32})
                self.assertTrue(parse_final_decision(state));self.assertIsNone(parse_correlation_decision(state))
                self.assertEqual(state['output_contract'],'evidence_aware_incident_v1')
                self.assertEqual(len(calls),3 if arm=='baseline' else 5)
            finally:audit_sink.reset(token)

    def test_same_aware_contract_reaches_every_pipeline_arm_and_unknowns_stay_scorable(self):
        from tools.benchmark import run_evaluation
        class Graph:
            def invoke(inner,state,config):
                self.assertTrue(state['association_uncertainty']);self.assertTrue(state['structured_interactions'])
                self.assertNotIn('evaluation_labels',state);self.assertNotIn('link_truth',state)
                data=copy.deepcopy(state);records=[e for part in state['prepared_inputs'].values() for e in part['evidence']]
                final=incident();final['evidence_ids']=[e['evidence_id'] for e in records]
                data.update(incident=final,output_contract='evidence_aware_incident_v1',threat_narrative='Mock explicit uncertainty; no empirical model result.')
                for domain,part in state['prepared_inputs'].items():
                    finding={k:v for k,v in final.items() if k not in ('correlated','correlation_confidence','relationship_ids','hypotheses','interactions','association_answer','association_reason')}
                    if part['structured_data']['status']=='unavailable':finding.update(status='unavailable',verdict='unknown',evidence_ids=[])
                    data[domain+'_reports']=[{**part,'finding':finding,'raw_analysis':'Mock output'}]
                return data
        with tempfile.TemporaryDirectory() as tmp,patch('tools.benchmark.build_investigation_graph',return_value=Graph()),contextlib.redirect_stdout(io.StringIO()):
            summaries=run_evaluation(('baseline','baseline_revise','cyclic'),self.source,tmp,revision_control=True,link_truth_path=self.source.parent/'links_v2.json')
            root=next(Path(tmp).iterdir())
            self.assertTrue((root/'uncertainty_comparison.json').is_file())
            self.assertFalse((root/'architecture_comparison.json').exists())
        for summary in summaries.values():
            self.assertEqual(summary['primary_metrics']['correlation']['decision_states'],{'abstention_unknown':144})
            self.assertEqual(summary['association_uncertainty']['overall']['correct_insufficient_evidence_percent'],100)
            links=summary['interaction_scoring']['metrics']
            self.assertEqual((links['known_graph_truth_cases'],links['unknown_graph_truth_cases']),(36,108))
            self.assertEqual(links['grounded_exact_link_set_accuracy_all_attempts_percent'],0)


if __name__=='__main__':unittest.main()

import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.generalization_dataset import validate_dataset
from tools.link_evaluation import load_link_truth, score_links
from tools.native_interactions import validate as validate_native
from tools.reference_baselines import public_observations, join_prediction
from tools.benchmark import assemble_inputs


def incident(answer='supported_negative',links=(),ids=('placeholder',)):
    return {'status':'complete','verdict':'malicious','severity':'low','confidence':.5,
        'summary':'Offline synthetic contract fixture, not detector performance','evidence_ids':list(ids),'recommendations':[],
        'correlated':answer=='supported_positive','correlation_confidence':.5,'relationship_ids':[],'hypotheses':[],
        'interactions':copy.deepcopy(list(links)),'association_answer':answer,'association_reason':'Offline contract fixture.'}


class NativeIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data={}
        for kind in ('mechanism','renderer'):
            path=Path(f'data/architecture_{kind}_v1/tasks.json');cases=json.loads(path.read_text())
            bundles=validate_dataset(cases,path)
            truth=load_link_truth(path.parent/'links_v3.json',path,cases,bundles)
            cls.data[kind]=(path,cases,bundles,truth)

    def test_public_reference_uses_only_native_observations_and_no_label_oracle(self):
        with patch('tools.generalization_dataset.observed_targets',side_effect=AssertionError('No oracle')),patch(
            'tools.generalization_semantics.source_targets',side_effect=AssertionError('No semantic label checker')
        ):
            for path,cases,bundles,truth in self.data.values():
                for c in cases:
                    public=public_observations(assemble_inputs(c),bundles[c['scenario_id']])
                    self.assertNotIn('ground_truth',json.dumps(public))
                    self.assertNotIn('generalization_groups',json.dumps(public))
                    prediction=join_prediction(public)
                    self.assertIs(c['ground_truth_correlated'],prediction['prediction'])
        path,cases,bundles,truth=self.data['mechanism']
        positive=next(c for c in cases if c['split']=='test' and c['ground_truth_correlated'])
        public=public_observations(assemble_inputs(positive),bundles[positive['scenario_id']])
        row=json.loads(public['sources']['log']['evidence'][0]['raw_entry'])
        row['destination_port']=9443 if row['destination_port']==8443 else 8443
        public['sources']['log']['evidence'][0]['raw_entry']=json.dumps(row)
        self.assertFalse(join_prediction(public)['prediction'])
        public['receiver_observation']['message_handle']='not-the-message'
        self.assertFalse(join_prediction(public)['prediction'])

    def test_exact_graph_requires_full_alias_chain_and_rejects_wrong_translation_port(self):
        path,cases,bundles,truth=self.data['mechanism']
        alias=next(c for c in cases if c['split']=='validation' and c['ground_truth_correlated'])
        bad=copy.deepcopy(truth)
        link=bad['cases'][alias['scenario_id']]['links'][0]
        ip_ids={e['evidence_id'] for e in bundles[alias['scenario_id']]['ip']['evidence']}
        self.assertEqual(2,len(ip_ids & set(link['evidence_ids'])))
        link['evidence_ids'].remove(next(iter(ip_ids & set(link['evidence_ids']))))
        with self.assertRaisesRegex(ValueError,'complete alias/translation support'):
            validate_native(bad,path,cases,bundles)
        positive=next(c for c in cases if c['split']=='test' and c['variant']=='b000')
        negative=next(c for c in cases if c['family_id']==positive['family_id'] and c['variant']=='b010')
        bad=copy.deepcopy(truth);forged=copy.deepcopy(truth['cases'][positive['scenario_id']]['links'][0])
        old=forged['log_evidence_id'];new=bundles[negative['scenario_id']]['log']['evidence'][0]['evidence_id']
        forged['log_evidence_id']=new;forged['evidence_ids']=[new if e==old else e for e in forged['evidence_ids']]
        bad['cases'][negative['scenario_id']]['links']=[forged]
        with self.assertRaisesRegex(ValueError,'separate source truth'):
            validate_native(bad,path,cases,bundles)
        row={'scenario_id':negative['scenario_id'],'result':{'output_contract':'evidence_aware_incident_v1',
             'incident':incident('supported_positive',[forged],truth['cases'][negative['scenario_id']]['available_evidence_ids'])}}
        scores=score_links([row],truth,[negative['scenario_id']])
        self.assertEqual(1,scores['fp_links']);self.assertEqual(100,scores['false_link_case_rate_all_negatives_percent'])

    def test_canonical_fixture_scores_every_event_and_uncertainty_never_gets_negative_credit(self):
        for path,cases,bundles,truth in self.data.values():
            rows=[]
            for c in cases:
                gold=truth['cases'][c['scenario_id']]
                rows.append({'scenario_id':c['scenario_id'],'result':{'output_contract':'evidence_aware_incident_v1',
                    'incident':incident(gold['association_target'],gold['links'],gold['available_evidence_ids'])}})
            score=score_links(rows,truth,[c['scenario_id'] for c in cases])
            self.assertEqual(100,score['grounded_exact_link_set_accuracy_all_attempts_percent'])
            self.assertEqual(72,score['tp_links'])
            for row in rows:row['result']['incident']=incident('insufficient_evidence',(),truth['cases'][row['scenario_id']]['available_evidence_ids'])
            score=score_links(rows,truth,[c['scenario_id'] for c in cases])
            self.assertEqual(0,score['grounded_exact_link_set_accuracy_all_attempts_percent'])
            self.assertEqual(0,score['correct_rejection_all_negative_attempts_percent'])

    def test_full_mock_pipeline_keeps_native_evidence_common_and_supporting_results_separate(self):
        from tools.benchmark import run_evaluation
        test=self
        class Graph:
            def invoke(self,state,config):
                test.assertTrue(state['association_uncertainty']);test.assertTrue(state['structured_interactions'])
                test.assertNotIn('evaluation_labels',state);test.assertNotIn('link_truth',state)
                result=copy.deepcopy(state)
                ids=[e['evidence_id'] for part in state['prepared_inputs'].values() for e in part['evidence']]
                result.update(incident=incident(ids=ids),output_contract='evidence_aware_incident_v1',threat_narrative='Offline mock; no model performance.')
                for d,part in state['prepared_inputs'].items():
                    finding={k:v for k,v in incident(ids=ids).items() if k in ('status','verdict','severity','confidence','summary','evidence_ids','recommendations')}
                    finding['evidence_ids']=[e['evidence_id'] for e in part['evidence']]
                    result[d+'_reports']=[{**part,'finding':finding,'raw_analysis':'Offline mock'}]
                return result
        root=Path('reports').resolve()
        for kind,(path,cases,bundles,truth) in self.data.items():
            with tempfile.TemporaryDirectory(prefix='native-pipeline-',dir=root) as tmp,patch('tools.benchmark.build_investigation_graph',return_value=Graph()),contextlib.redirect_stdout(io.StringIO()):
                assert Path(tmp).resolve().is_relative_to(root)
                summaries=run_evaluation(('baseline','baseline_revise','cyclic'),path,tmp,split='test',revision_control=True)
                outputs=next(Path(tmp).iterdir())
                comparison=json.loads((outputs/'architecture_comparison.json').read_text())
                self.assertEqual('supporting_exploratory_generalization',comparison['study_role'])
                self.assertIn(comparison['primary_endpoint'],comparison['endpoints'])
                self.assertFalse((outputs/'uncertainty_comparison.json').exists())
            for arm,summary in summaries.items():
                self.assertEqual(50,summary['primary_metrics']['correlation']['balanced_accuracy_all_attempts_percent'])
                self.assertEqual(50,summary['interaction_scoring']['metrics']['grounded_exact_link_set_accuracy_all_attempts_percent'])
                self.assertEqual(48,summary['generalization']['cases'])
                self.assertEqual('evidence_aware_incident_v1',summary['evaluation_identity']['output_contract'])


if __name__=='__main__':unittest.main()

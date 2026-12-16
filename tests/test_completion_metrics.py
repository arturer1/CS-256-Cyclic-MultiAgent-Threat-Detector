import copy
import unittest
from tools.completion_metrics import classify,summarize,comparison
from tools.investigation_budget import VERSION


def row(sid='one',partial=False):
    finding={'status':'partial' if partial else 'complete','verdict':'benign','severity':'low','confidence':.7,'summary':'Offline completion fixture.',
             'evidence_ids':['x'],'recommendations':[],'correlated':False,'correlation_confidence':.7,'relationship_ids':[],'hypotheses':[]}
    return {'scenario_id':sid,'ground_truth_malicious':False,'ground_truth_correlated':False,'final_detected':False,'correlated':False,
        'source_status':dict.fromkeys(('email','log','ip'),'complete'),'errors':[],
        'result':{'incident':finding,'investigation_completion':{'version':VERSION,'scheduled_work_completed':True,'communication_enabled':False,
            'all_candidate_queries_issued':True,'stop_reasons':[]}}}


class CompletionTests(unittest.TestCase):
    def test_same_correct_prediction_retained_across_complete_and_partial_groups(self):
        a=row();b=row('partial',True);b['result']['investigation_completion'].update(scheduled_work_completed=False,stop_reasons=['iteration_limit'])
        d=summarize([a,b]);self.assertEqual(2,d['planned_cases'])
        self.assertEqual(100,d['all_planned']['all_attempt_association']['accuracy_all_attempts_percent'])
        for group in ('complete','partial'):
            self.assertEqual(1,d['by_completion_dimension']['overall'][group]['cases'])
            self.assertEqual(100,d['by_completion_dimension']['overall'][group]['all_attempt_association']['accuracy_all_attempts_percent'])
        self.assertEqual({'iteration_limit':1},d['stop_reason_cases'])
        self.assertEqual(1,d['by_completion_dimension']['budget']['limited']['cases'])

    def test_source_availability_is_not_schedule_completion_or_negative_truth(self):
        r=row();r['source_status']['ip']='unavailable'
        t=classify(r);self.assertEqual('complete',t['scheduled_work']);self.assertEqual('has_unavailable',t['source_availability']);self.assertEqual('partial',t['overall'])
        r['result'].pop('investigation_completion');self.assertEqual('unverified',classify(r)['scheduled_work'])
        r['source_status']={};self.assertEqual('unknown',classify(r)['source_availability'])

    def test_missing_output_interruption_and_invalid_source_remain_all_attempt_failures(self):
        a=row();b=row('missing');b.update(result={},correlated=None,final_detected=None)
        c=row('interrupted');c.update(attempt_state='interrupted',correlated=None,final_detected=None)
        e=row('source');e['evidence_access']={'passed':False}
        d=summarize([a,b,c,e]);self.assertEqual(4,d['all_planned']['all_attempt_association']['attempted'])
        self.assertEqual(25,d['all_planned']['all_attempt_association']['accuracy_all_attempts_percent'])
        self.assertEqual({'complete','unavailable_or_invalid_output','interrupted','invalid_source_access'},set(d['by_completion_dimension']['overall']))
        self.assertEqual(4,sum(v['cases'] for v in d['by_completion_dimension']['overall'].values()))

    def test_partial_insufficiency_can_be_correct_for_observable_target(self):
        r=row(partial=True);r['ground_truth_correlated']=None
        incident=r['result']['incident'];incident.update(verdict='unknown',interactions=[],association_answer='insufficient_evidence',association_reason='Missing binding observations.')
        r['result']['output_contract']='evidence_aware_incident_v1'
        label=lambda truth,answerability:dict(truth=truth,answerability=answerability,reason='Fixture scope.',policy='fixture')
        r['evaluation_labels']={'version':'evidence_targets_v1','source_availability':dict.fromkeys(('email','log','ip'),'complete'),
            'endpoints':{'threat_activity':label('supported_negative','answerable'),'threat_association':label('supported_positive','unanswerable'),
                         'causation':label('out_of_scope','out_of_scope'),'vulnerability_applicability':label('out_of_scope','out_of_scope')}}
        d=summarize([r])['by_completion_dimension']['overall']['partial']
        self.assertEqual(0,d['all_attempt_association']['known_truth'])
        self.assertEqual(100,d['observable_endpoint_metrics']['threat_association']['operational_exact_state_accuracy_all_in_scope_percent'])

    def test_cohorts_preserve_pairs_and_reject_truth_id_mismatch(self):
        a=row();b=row(partial=True)
        d=comparison({'baseline':[a],'baseline_revise':[a],'cyclic':[b]})
        self.assertEqual(1,d['paired_completion_cohorts']['cyclic_vs_baseline_revise']['complete|partial']['cases'])
        self.assertEqual(1,d['arms']['cyclic']['planned_cases'])
        b['ground_truth_correlated']=True
        with self.assertRaisesRegex(ValueError,'truth differs'):comparison({'baseline':[a],'cyclic':[b]})
        with self.assertRaisesRegex(ValueError,'unique'):comparison({'baseline':[a,a],'cyclic':[b]})


if __name__=='__main__':unittest.main()

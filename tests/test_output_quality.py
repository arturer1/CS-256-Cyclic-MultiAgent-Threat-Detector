import copy
import json
import unittest
from types import SimpleNamespace
from tools.output_quality import trace,summarize,comparison
from tools.communication_protocol import CONTROLLED_REVIEW_VERSION


def finding(verdict='benign',synthesis=False):
    value={'status':'complete','verdict':verdict,'severity':'low','confidence':.7,'summary':'Offline fixture.','evidence_ids':['x'],'recommendations':[]}
    if synthesis:value.update(correlated=False,correlation_confidence=.7,relationship_ids=[],hypotheses=[])
    return value


def call(role='synthesis',phase='synthesis',attempt=1,status='success',key='one',value=None):
    event={'call_id':key+'-'+str(attempt),'invocation_id':key,'role':role,'logical_phase':phase,'attempt':attempt,'status':status,
           'validation':{'valid':status=='success','parse_mode':'strict_object'}}
    if status=='success':event['parsed_finding']=value or finding(synthesis=role=='synthesis')
    return event


def row(sid='one'):
    return {'scenario_id':sid,'ground_truth_malicious':False,'ground_truth_correlated':False,
            'source_status':{'email':'complete','log':'complete','ip':'complete'},'domain_ground_truth':{'email':False},
            'evaluation_identity':{'comparison_profile':CONTROLLED_REVIEW_VERSION,'output_contract':'incident_v1'},
            'calls':[],'http_events':[]}


class OutputQualityTests(unittest.TestCase):
    def test_legacy_multiple_reviews_remain_observed_conditional_diagnostics(self):
        r=row();r['evaluation_identity']={}
        r['calls']=[call('email','revision',key='one'),call('email','revision',key='two')]
        d=summarize([r],'cyclic')
        self.assertEqual(0,d['cases_with_known_planned_slots'])
        self.assertEqual(2,d['by_role_phase']['email:revision']['first_pass_valid'])
        r['calls']=[{'role':None,'attempt':1,'status':'request_error'}]
        self.assertEqual(1,summarize([r])['schema_attempts_without_wire_capture'])

    def test_missing_work_failure_and_repaired_correctness_keep_planned_denominators(self):
        repaired=row();repaired['calls']=[call(status='validation_error'),call(attempt=2)]
        failed=row('failed')
        d=summarize([repaired,failed],'baseline_revise')
        self.assertEqual(2,d['planned_cases'])
        self.assertEqual(13,d['missing_planned_slots'])
        s=d['by_role_phase']['synthesis:synthesis']
        self.assertEqual((2,0,1,1),(s['invocations_including_missing_planned'],s['first_pass_valid'],s['final_schema_valid'],s['repair_recovered_validity']))
        c=s['correctness']['threat_association']
        self.assertEqual((0,1,0,50),(c['first_pass_correct'],c['repaired_correct'],c['first_pass_accuracy_all_planned_labelled_percent'],c['after_schema_accuracy_all_planned_labelled_percent']))
        self.assertEqual(2,d['by_role_phase']['ip:primary']['correctness']['source_verdict']['unknown_or_unscored_labels'])

    def test_source_revision_is_distinct_from_schema_repair(self):
        r=row();r['domain_ground_truth']['email']=True
        r['calls']=[call('email','primary',key='primary',value=finding()),
                    call('email','revision',key='revision',value=finding('malicious'))]
        d=summarize([r],'cyclic')['by_role_phase']
        self.assertEqual(0,d['email:primary']['correctness']['source_verdict']['first_pass_accuracy_all_planned_labelled_percent'])
        self.assertEqual(100,d['email:revision']['correctness']['source_verdict']['first_pass_accuracy_all_planned_labelled_percent'])
        self.assertEqual(0,sum(v['repair_attempted'] for v in d.values()))

    def test_wire_retry_does_not_become_schema_repair(self):
        r=row();r['calls']=[call()]
        r['http_events']=[{'event':'http_request','http_id':h,'call_id':'one-1'} for h in ('h1','h2')]
        t=trace(r,'baseline');s=next(i for i in t['invocations'] if i['role']=='synthesis')
        self.assertEqual(1,t['wire_retries_observed'])
        self.assertFalse(s['repair_attempted']);self.assertTrue(s['first_pass_valid'])

    def test_invalid_duplicate_orphan_and_interrupted_outputs_cannot_earn_credit(self):
        for events in ([call(attempt=2)], [call(key='a'),call(key='b')], [call(status='validation_error'),call(attempt=2,status='request_error')]):
            r=row();r['calls']=events
            s=summarize([r],'baseline')['by_role_phase']['synthesis:synthesis']
            self.assertEqual(0,s['correctness']['threat_association']['final_schema_correct'])
        r=row();r['active_call']={'call_id':'active','invocation_id':'inv','role':'synthesis','logical_phase':'synthesis','attempt':1}
        t=trace(r,'baseline');s=next(i for i in t['invocations'] if i['role']=='synthesis')
        self.assertTrue(s['started']);self.assertFalse(s['first_pass_valid'])
        self.assertEqual(['interrupted'],s['attempt_statuses'])

    def test_private_source_failure_prevents_correctness_but_not_validity(self):
        r=row();r['calls']=[call()];r['evidence_access']={'passed':False}
        s=summarize([r],'baseline')['by_role_phase']['synthesis:synthesis']
        self.assertEqual(1,s['first_pass_valid'])
        self.assertEqual(0,s['correctness']['threat_association']['first_pass_correct'])

    def test_insufficiency_is_scored_as_a_state_and_out_of_scope_excluded(self):
        from state.interactions import EvidenceAwareIncident
        r=row();f=finding('unknown',True)
        f.update(status='partial',interactions=[],association_answer='insufficient_evidence',association_reason='Observations missing.')
        EvidenceAwareIncident.model_validate(f)
        r['evaluation_identity']['output_contract']='evidence_aware_incident_v1'
        r['evaluation_labels']={'endpoints':{'threat_association':{'truth':'supported_positive','answerability':'unanswerable','reason':'Missing observations.','policy':'fixture'},
                                            'threat_activity':{'truth':'out_of_scope','answerability':'out_of_scope','reason':'Not assessed.','policy':'fixture'}}}
        r['calls']=[call(value=f)]
        c=summarize([r],'baseline')['by_role_phase']['synthesis:synthesis']['correctness']
        self.assertEqual(1,c['threat_association']['first_pass_correct'])
        self.assertEqual(0,c['threat_activity']['known_label_invocations'])

    def test_paired_stage_table_includes_missing_cases_and_rejects_mismatches(self):
        a=row();a['calls']=[call()];b=copy.deepcopy(a);b['calls']=[]
        d=comparison({'baseline':[a],'baseline_revise':[a],'cyclic':[b]})
        c=d['paired_synthesis_output_quality']['cyclic_minus_baseline_revise']['threat_association:first_pass_correct']
        self.assertEqual((1,1,-100),(c['planned_pairs'],c['comparator_only_correct'],c['cyclic_minus_comparator_case_accuracy_points']))
        b['ground_truth_correlated']=True
        with self.assertRaisesRegex(ValueError,'target differs'):comparison({'baseline':[a],'cyclic':[b]})
        with self.assertRaisesRegex(ValueError,'unique'):comparison({'baseline':[a,a],'cyclic':[b]})

    def test_runtime_repair_has_shared_invocation_id_and_distinct_attempt_ids(self):
        from tools.structured_llm import invoke_validated
        from tools.audit import audit_sink
        from state.findings import Finding
        replies=iter(['{',json.dumps(finding())]);events=[];token=audit_sink.set(events.append)
        try:invoke_validated(Finding,{'revision':{}},['x'],llm=SimpleNamespace(invoke=lambda messages:SimpleNamespace(content=next(replies))),role='email')
        finally:audit_sink.reset(token)
        self.assertEqual(2,len(events));self.assertEqual(events[0]['invocation_id'],events[1]['invocation_id'])
        self.assertNotEqual(events[0]['call_id'],events[1]['call_id'])
        self.assertTrue(all(e['logical_phase']=='revision' for e in events))
        self.assertNotIn('invocation_id',json.dumps(events[0]['messages']))


if __name__=='__main__':unittest.main()

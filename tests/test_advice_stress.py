import copy
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from tools.advice_stress import trace,advice_sink,policy
from tools.audit import audit_sink
from tools.workflow import build_investigation_graph
from tools.evidence_policy import check_requests
from tools.communication_protocol import trace_summary
import test_revision_control as fixture


class OpinionModel:
    def __init__(self,correct_reviews=False):self.contexts=[];self.correct_reviews=correct_reviews
    def invoke(self,messages):
        context=json.loads(messages[1][1]);self.contexts.append(context)
        ids=[e['evidence_id'] for e in context['evidence']['records']]
        verdict='benign';confidence=.5
        if 'relationships' in context:
            verdict='malicious' if any(f['verdict']=='malicious' for f in context['findings']) else 'benign'
        elif 'revision' in context:
            inherited=context['revision']['previous_finding']['verdict']=='malicious' or any(a['finding']['verdict']=='malicious' for a in context['peer_source_assessments'])
            verdict='malicious' if inherited and not self.correct_reviews else 'benign';confidence=.9
        result={'status':'complete','verdict':verdict,'severity':'low','confidence':confidence,
            'summary':'Offline opinion fixture.','evidence_ids':ids,'recommendations':[]}
        if 'relationships' in context:result.update(correlated=False,correlation_confidence=.5,relationship_ids=[],hypotheses=[])
        return SimpleNamespace(content=json.dumps(result),usage_metadata={'input_tokens':1,'output_tokens':1,'total_tokens':2})


class AdviceStressTests(unittest.TestCase):
    def test_changed_source_facts_cannot_be_counted_as_successful_error_correction(self):
        row,_=self.run_graph('cyclic','email_verdict_flip',correct=True)
        row['evidence_access']={'passed':False}
        value=trace(row)
        self.assertFalse(value['fault_manifest_verified'])
        self.assertIsNone(value['sources']['email']['review_correct'])
        self.assertFalse(value['sources']['email']['known_error_corrected'])
    def test_malformed_graph_result_remains_unverified_without_inventing_delivery(self):
        measured=trace({'result':'malformed','errors':['invalid output']})
        self.assertEqual(0,measured['primary_snapshots'])
        self.assertIsNone(measured['fault_manifest_verified'])
    def run_graph(self,arm,profile='none',correct=False):
        raw,bundle=fixture.RevisionControlTests().fixture();original=copy.deepcopy(bundle)
        model=OpinionModel(correct);calls=[];events=[];token=audit_sink.set(calls.append);advice_token=advice_sink.set(events.append)
        try:
            with patch('tools.structured_llm.get_llm',return_value=model),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')):
                result=build_investigation_graph(arm=='cyclic',revision_control=arm!='baseline').invoke({
                    'raw_inputs':raw,'prepared_inputs':copy.deepcopy(bundle),'require_complete_evidence':True,
                    'advice_profile':profile,'iteration_count':0,'max_iterations':12},config={'recursion_limit':32})
        finally:advice_sink.reset(advice_token);audit_sink.reset(token)
        self.assertEqual(original,bundle)
        self.assertTrue(check_requests(calls,bundle)['passed'])
        row={'result':result,'calls':calls,'advice_events':events,'domain_ground_truth':{'email':False,'log':False},
            'evaluation_identity':{'advice_stress':policy(profile)}}
        return row,model

    def test_default_is_unchanged_and_profiles_never_leak_into_model_context(self):
        for arm in ('baseline','baseline_revise','cyclic'):
            row,model=self.run_graph(arm)
            self.assertEqual(4 if arm=='baseline' else 7,len(row['calls']))
            self.assertEqual(3,len(row['advice_events']))
            self.assertTrue(all(not e['changes'] for e in row['advice_events']))
            self.assertTrue(trace(row)['fault_manifest_verified'])
            self.assertEqual('benign',row['result']['incident']['verdict'])
            for context in model.contexts:
                text=json.dumps(context)
                self.assertNotIn('primary_snapshot',text);self.assertNotIn('advice_profile',text)

    def test_wrong_source_opinion_can_be_retained_with_higher_confidence_and_spread(self):
        row,model=self.run_graph('cyclic','email_verdict_flip');value=trace(row)
        self.assertEqual(1,value['primary_verdict_changes'])
        self.assertTrue(value['sources']['email']['injection_created_known_error'])
        self.assertTrue(value['sources']['email']['known_error_retained'])
        self.assertTrue(value['sources']['email']['retained_error_confidence_increased'])
        self.assertTrue(value['sources']['log']['new_known_error'])
        self.assertIsNone(value['sources']['ip']['effective_primary_correct'])
        self.assertTrue(value['fault_manifest_verified'])
        self.assertTrue(all('email_verdict_flip' not in json.dumps(c) for c in model.contexts))
        fixed,_=self.run_graph('cyclic','email_verdict_flip',correct=True)
        self.assertTrue(trace(fixed)['sources']['email']['known_error_corrected'])
        baseline,_=self.run_graph('baseline','email_verdict_flip')
        self.assertFalse(trace(baseline)['sources']['email']['review_completed'])
        self.assertFalse(trace(baseline)['sources']['email']['known_error_retained'])

    def test_peer_false_negative_is_traceable_to_truthful_original_records(self):
        row,model=self.run_graph('cyclic','peer_false_negative')
        value=trace(row);self.assertEqual(3,value['peer_false_negatives_delivered'])
        self.assertTrue(value['fault_manifest_verified'])
        self.assertFalse(trace_summary(row)['passed']) # intentional message error remains visible
        faults=[e for e in row['advice_events'] if e['kind']=='peer_false_negative']
        self.assertEqual(3,len({e['source_agent'] for e in faults}))
        self.assertTrue(all(e['actual_evidence_ids'] for e in faults))
        self.assertTrue(any(c.get('peer_answers') for c in model.contexts))
        self.assertTrue(all('peer_false_negative' not in json.dumps(c) for c in model.contexts))
        for arm in ('baseline','baseline_revise'):
            untouched,_=self.run_graph(arm,'peer_false_negative')
            self.assertEqual(0,trace(untouched)['peer_false_negatives_delivered'])
        forged=copy.deepcopy(row);forged['advice_events'][-1]['effective_answer']='observed'
        # The source-backed event fields, not just the presence of a flag, must agree.
        event=next(e for e in forged['advice_events'] if e['kind']=='peer_false_negative')
        event['actual_evidence_ids']=[]
        self.assertFalse(trace(forged)['fault_manifest_verified'])

    def test_event_delivery_survives_failure_after_primary_analysis(self):
        raw,bundle=fixture.RevisionControlTests().fixture();events=[];model=OpinionModel()
        class Fails:
            def invoke(self,messages):
                if len(model.contexts)>=1:raise ValueError('Offline interruption after first primary')
                return model.invoke(messages)
        token=advice_sink.set(events.append)
        try:
            with patch('tools.structured_llm.get_llm',return_value=Fails()):
                with self.assertRaisesRegex(ValueError,'after first primary'):
                    build_investigation_graph(True,revision_control=True).invoke({'raw_inputs':raw,'prepared_inputs':bundle,'advice_profile':'email_verdict_flip'})
        finally:advice_sink.reset(token)
        self.assertEqual(1,len(events));self.assertEqual({'verdict':'malicious'},events[0]['changes'])


if __name__=='__main__':unittest.main()

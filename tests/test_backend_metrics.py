import copy
import json
import unittest
from tools.backend_metrics import trace,summarize,comparison


def row(provider='Parasail',sid='one',prediction=True):
    return {'scenario_id':sid,'ground_truth_correlated':True,'correlated':prediction,
        'calls':[{'call_id':'c1','role':'email','attempt':1,'status':'success'}],
        'http_events':[{'event':'http_request','call_id':'c1','http_id':'h1','body':{'provider':{'only':['parasail/fp8']}}},
                       {'event':'http_response','call_id':'c1','http_id':'h1','status_code':200,
                        'body':{'provider':provider,'model':'model-reported','system_fingerprint':'fp-test'}}]}


class BackendTests(unittest.TestCase):
    def test_reported_route_is_distinct_from_requested_variant(self):
        t=trace(row(),{'only':['parasail/fp8']})
        self.assertEqual('single_reported_provider',t['status'])
        self.assertEqual(['Parasail'],t['reported_providers'])
        self.assertTrue(t['complete_wire_identity_coverage'])
        self.assertTrue(t['observed_request_routing_matches_declared'])
        self.assertFalse(t['exact_endpoint_variant_verified'])
        self.assertEqual(['model-reported'],t['reported_models'])
        self.assertFalse(trace(row(),{'only':['coreweave/fp16']})['observed_request_routing_matches_declared'])

    def test_retry_and_repair_routes_are_not_collapsed(self):
        r=row();extra=copy.deepcopy(r['http_events'])
        for e in extra:e['http_id']='h2'
        extra[-1]['body']['provider']='CoreWeave'
        r['http_events']+=extra
        t=trace(r,{'only':['parasail/fp8']})
        self.assertEqual('multiple_reported_providers',t['status'])
        self.assertEqual(2,t['logical_identities'][0]['wire_attempts'])
        self.assertTrue(t['complete_wire_identity_coverage'])
        self.assertEqual({'Parasail':1,'CoreWeave':1},summarize([r])['wire_response_providers'])

    def test_error_missing_streaming_metadata_only_and_conflict(self):
        for body in ({'model':'same-name'},'[Streaming response]',{'error':{'metadata':{'provider_name':'FailedProvider'}}}):
            r=row();r['http_events'][-1]['body']=body
            t=trace(r)
            self.assertFalse(t['complete_wire_identity_coverage'])
            self.assertEqual([],t['reported_providers'])
            self.assertEqual({'[unknown]':1},summarize([r])['wire_response_providers'])
        r=row();r['http_events']=r['http_events'][:1]
        self.assertEqual(1,trace(r)['wire_attempts_without_provider_identity'])
        r=row();r['http_events']=[];r['calls'][0]['response_metadata']={'provider':'Parasail'}
        self.assertEqual('incomplete_identity',trace(r)['status'])
        r=row();r['calls'][0]['response_metadata']={'provider':'CoreWeave'}
        self.assertEqual('invalid_trace',trace(r)['status'])
        r=row();r['http_events']+=copy.deepcopy(r['http_events'])
        self.assertEqual('invalid_trace',trace(r)['status'])

    def test_postroute_cohorts_retain_all_failures_and_unknown_identities(self):
        a=[row(sid='same'),row(sid='different'),row(sid='missing')]
        b=copy.deepcopy(a);b[1]['http_events'][-1]['body']['provider']='CoreWeave'
        b[2]['http_events']=[];b[2]['correlated']=None
        d=comparison({'baseline':a,'baseline_revise':a,'cyclic':b})
        self.assertEqual(3,d['planned_cases_per_arm'])
        self.assertEqual([1,1,1],[c['cases'] for c in d['cohorts'].values()])
        missing=d['cohorts']['incomplete_or_unobserved_identity']['all_attempt_association']['cyclic']
        self.assertEqual(1,missing['attempted'])
        self.assertEqual(0,missing['accuracy_all_attempts_percent'])
        self.assertEqual(1,missing['unanswered'])
        with self.assertRaises(ValueError):comparison({'baseline':a,'cyclic':b[:-1]})
        b[0]['ground_truth_correlated']=False
        with self.assertRaisesRegex(ValueError,'truth differs'):comparison({'baseline':a,'cyclic':b})

    def test_real_client_raw_wire_provider_survives_sdk_field_normalization(self):
        import httpx
        from langchain_openai import ChatOpenAI
        from state.findings import Finding
        from tools.audit import audit_sink,transport_sink,http_request_hook,http_response_hook
        from tools.structured_llm import invoke_validated
        value={'status':'complete','verdict':'benign','severity':'low','confidence':.8,'summary':'Observed','evidence_ids':['x'],'recommendations':[]}
        def handler(request):
            return httpx.Response(200,json={'id':'test','object':'chat.completion','created':1,'model':'model-reported','provider':'Parasail',
                'choices':[{'index':0,'message':{'role':'assistant','content':json.dumps(value)},'finish_reason':'stop'}]})
        with httpx.Client(transport=httpx.MockTransport(handler),event_hooks={'request':[http_request_hook],'response':[http_response_hook]}) as client:
            model=ChatOpenAI(model='model-requested',api_key='offline-test',base_url='https://unit.invalid/v1',http_client=client,max_retries=0,extra_body={'provider':{'only':['parasail/fp8']}})
            r={'calls':[],'http_events':[]};a=audit_sink.set(r['calls'].append);w=transport_sink.set(r['http_events'].append)
            try:invoke_validated(Finding,{},['x'],llm=model,role='email')
            finally:audit_sink.reset(a);transport_sink.reset(w)
        t=trace(r,{'only':['parasail/fp8']})
        self.assertTrue(t['complete_wire_identity_coverage'])
        self.assertEqual(['Parasail'],t['reported_providers'])


if __name__=='__main__':unittest.main()

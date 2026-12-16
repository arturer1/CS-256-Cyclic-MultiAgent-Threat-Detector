import copy
import unittest
from types import SimpleNamespace
from tools.token_tracker import extract_token_usage,normalize_usage,aggregate_token_usage
from tools.resource_usage import trace,summarize,comparison


def usage(i,o,cost=None):
    d={'prompt_tokens':i,'completion_tokens':o,'total_tokens':i+o}
    if cost is not None:d['cost']=cost
    return d


def base():
    first=usage(10,3,.05);repair=usage(4,1,.07)
    calls=[{'call_id':'c1','attempt':1,'status':'success','token_usage':normalize_usage(first),'response_metadata':{'token_usage':first}},
           {'call_id':'c2','attempt':2,'is_repair':True,'status':'success','token_usage':normalize_usage(repair),'response_metadata':{'token_usage':repair}}]
    events=[]
    for cid,hid,raw,status in [('c1','h1',usage(2,1,.02),500),('c1','h2',first,200),('c2','h3',repair,200)]:
        events += [{'event':'http_request','call_id':cid,'http_id':hid},
                   {'event':'http_response','call_id':cid,'http_id':hid,'status_code':status,'body':{'usage':copy.deepcopy(raw)}}]
    return {'calls':calls,'http_events':events}


class ResourceTests(unittest.TestCase):
    def test_paired_differences_require_complete_coverage_and_unique_cases(self):
        a=base();b=base();a['scenario_id']=b['scenario_id']='one'
        d=comparison({'baseline':[a],'baseline_revise':[a],'cyclic':[b]},'openrouter')
        self.assertEqual(0,d['contrasts']['cyclic_minus_baseline_revise']['complete_reported_cost_difference'])
        b['http_events'][-1]['body']['usage'].pop('cost')
        d=comparison({'baseline':[a],'cyclic':[b]},'openrouter')
        self.assertIsNone(d['contrasts']['cyclic_minus_baseline']['complete_reported_cost_difference'])
        with self.assertRaises(ValueError):comparison({'baseline':[a,a],'cyclic':[b]},'openrouter')

    def test_partial_provider_fields_override_sdk_filled_zeros(self):
        response=SimpleNamespace(response_metadata={'token_usage':{'prompt_tokens':10}},usage_metadata={'input_tokens':10,'output_tokens':0,'total_tokens':10})
        self.assertEqual({'input_tokens':10},extract_token_usage(response))
        self.assertEqual({'input_tokens':10,'output_tokens':3,'total_tokens':13},normalize_usage({'input_tokens':10,'output_tokens':3}))
        for bad in (True,-1,'20',float('nan'),float('inf')):
            self.assertNotIn('input_tokens',normalize_usage({'input_tokens':bad}))
        self.assertNotIn('total_tokens',normalize_usage({'input_tokens':10,'output_tokens':3,'total_tokens':0}))
        self.assertEqual({'total_tokens':2,'input_tokens':1},aggregate_token_usage({'total_tokens':2},{'input_tokens':1}))

    def test_wire_retry_repair_and_sdk_cost_are_not_double_counted(self):
        t=trace(base(),'openrouter')
        self.assertAlmostEqual(.14,t['known_reported_cost'])
        self.assertEqual('openrouter_credits',t['cost_unit'])
        self.assertTrue(t['reported_cost_coverage_complete'])
        self.assertTrue(t['wire_token_coverage_complete'])
        self.assertEqual(18,t['logical_schema_attempts']['known_token_totals']['total_tokens'])
        self.assertEqual(21,t['wire_attempts']['known_token_totals']['total_tokens'])
        self.assertEqual(13,t['transport_retry_attempts']['known_token_totals']['total_tokens'])
        self.assertEqual(5,t['schema_repair_attempts']['known_token_totals']['total_tokens'])
        self.assertAlmostEqual(.07,t['wire_schema_repair_attempts']['known_reported_cost'])
        r=base()
        for c in r['calls']:c['response_metadata']={}
        self.assertAlmostEqual(.07,trace(r)['wire_schema_repair_attempts']['known_reported_cost'])
        self.assertEqual(3,len(t['cost_observations']))

    def test_missing_failed_interrupted_and_local_rejection_usage(self):
        r=base();r['http_events'][1]['body']={'error':'failure'}
        t=trace(r,'openrouter')
        self.assertAlmostEqual(.12,t['known_reported_cost'])
        self.assertFalse(t['reported_cost_coverage_complete']);self.assertFalse(t['wire_token_coverage_complete'])
        self.assertEqual(1,t['wire_attempts']['attempts_missing_token_fields']['total_tokens'])
        r['active_call']={'call_id':'unfinished'}
        self.assertTrue(trace(r)['active_unfinished_call'])
        r={'calls':[{'call_id':'local','status':'local_rejection'}],'http_events':[]}
        t=trace(r);self.assertIsNone(t['known_reported_cost'])
        self.assertEqual(0,t['logical_schema_attempts']['attempts'])
        self.assertEqual(1,t['local_rejections_without_model_dispatch'])
        r={'calls':[{'call_id':'error','status':'request_error'}],'http_events':[]}
        self.assertEqual(1,trace(r)['schema_attempts_without_wire_capture'])

    def test_last_response_metadata_fallback_preserves_known_charge_without_hiding_gaps(self):
        r=base();r['http_events'][-1]['body']['usage'].pop('cost')
        t=trace(r,'openrouter');self.assertAlmostEqual(.14,t['known_reported_cost'])
        self.assertFalse(t['reported_cost_coverage_complete'])
        self.assertEqual('logical_metadata.cost',t['cost_observations'][-1]['cost_origin'])
        r=base();r['calls'][-1]['response_metadata']['token_usage']['cost']=99
        t=trace(r);self.assertAlmostEqual(.14,t['known_reported_cost'])
        self.assertEqual(1,t['metadata_wire_cost_conflicts']);self.assertFalse(t['reported_cost_coverage_complete'])

    def test_explicit_zero_is_known_but_upstream_cost_and_missing_fields_are_not(self):
        r=base()
        for e in r['http_events']:
            if e['event']=='http_response':e['body']['usage']=usage(0,0,0)
        for c in r['calls']:c['response_metadata']['token_usage']=usage(0,0,0)
        t=trace(r,'openrouter');self.assertEqual(0,t['known_reported_cost']);self.assertTrue(t['reported_cost_coverage_complete'])
        for e in r['http_events']:
            if e['event']=='http_response':e['body']['usage']={'cost_details':{'upstream_inference_cost':999}}
        for c in r['calls']:c['response_metadata']['token_usage']={}
        self.assertIsNone(trace(r)['known_reported_cost'])

    def test_duplicates_do_not_double_count_and_units_are_not_silently_pooled(self):
        r=base();r['http_events']+=copy.deepcopy(r['http_events']);r['calls']+=copy.deepcopy(r['calls'])
        t=trace(r);self.assertAlmostEqual(.14,t['known_reported_cost']);self.assertFalse(t['reported_cost_coverage_complete'])
        a=base();b=base();a['provider']='openrouter';b['provider']='groq'
        d=summarize([a,b]);self.assertIsNone(d['known_reported_cost']);self.assertFalse(d['cost_units_pooled'])
        d=summarize([a,a],'openrouter');self.assertAlmostEqual(.28,d['known_reported_cost']);self.assertTrue(d['cost_total_is_complete'])


if __name__=='__main__':unittest.main()

import copy
import json
import random
import unittest
from unittest.mock import patch
from tools.evidence import record,select_records
from tools.evidence_policy import preflight,selection,witness,check_requests,summarize
from tools.workflow import build_investigation_graph
from tools.decision_metrics import binary_score
from tools.link_evaluation import score_links
import test_revision_control as fixture


class EvidencePolicyTests(unittest.TestCase):
    def sample(self):
        return fixture.RevisionControlTests().fixture()

    def call(self,bundle,role='synthesis'):
        records=[e for part in bundle.values() for e in part['evidence']]
        if role!='synthesis':records=bundle[role]['evidence']
        chosen=selection(records)
        return {'role':role,'messages':[['system','Fixture'],['human',json.dumps({'evidence':chosen})]],
            'evidence_selection':witness(chosen)}

    def test_oversized_controlled_sources_fail_before_factory_and_keep_exact_omitted_ids(self):
        raw,bundle=self.sample();huge=record('log','large',' unbounded '*10000)
        bundle['log']['evidence'].append(huge)
        with self.assertRaisesRegex(ValueError,huge['evidence_id']):preflight({'case':bundle})
        with patch('tools.structured_llm.get_llm',side_effect=AssertionError('No model')) as factory:
            with self.assertRaisesRegex(ValueError,'cannot omit'):
                build_investigation_graph(True,revision_control=True).invoke({
                    'raw_inputs':raw,'prepared_inputs':bundle,'require_complete_evidence':True})
            factory.assert_not_called()
        legacy=select_records([huge]);self.assertEqual([huge['evidence_id']],legacy['omitted_evidence_ids'])

    def test_conflicting_identities_are_rejected_and_order_cannot_change_full_selection_set(self):
        _,bundle=self.sample();expected=preflight({'case':bundle})
        records=[e for part in bundle.values() for e in part['evidence']]
        for seed in range(12):
            order=copy.deepcopy(records);random.Random(seed).shuffle(order)
            self.assertEqual({e['evidence_id'] for e in records},{e['evidence_id'] for e in selection(order,True)['records']})
        changed=copy.deepcopy(bundle)
        changed['email']['evidence'].append({**changed['log']['evidence'][0],'raw_entry':'forged content'})
        with self.assertRaisesRegex(ValueError,'Conflicting'):preflight({'case':changed})
        self.assertEqual(0,expected['record_omissions'])

    def test_altered_records_silent_omissions_and_forged_witnesses_are_invalid(self):
        _,bundle=self.sample();call=self.call(bundle)
        self.assertTrue(check_requests([call],bundle)['passed'])
        for mutation in ('alter','drop','witness'):
            changed=copy.deepcopy(call);context=json.loads(changed['messages'][1][1])
            if mutation=='alter':context['evidence']['records'][0]['raw_entry']='wrong victim'
            elif mutation=='drop':context['evidence']['records'].pop()
            else:changed['evidence_selection']['selected_records_sha256']='forged'
            changed['messages'][1][1]=json.dumps(context)
            self.assertFalse(check_requests([changed],bundle)['passed'])
        older=copy.deepcopy(call);del older['evidence_selection']
        self.assertIsNone(check_requests([older],bundle)['passed'])
        self.assertIsNone(check_requests([],bundle)['passed'])

    def test_source_invalidity_never_gets_binary_or_empty_negative_graph_credit(self):
        from test_native_integration import incident
        result={'incident':incident(ids=['source']),'output_contract':'evidence_aware_incident_v1',
            'evidence_access':{'passed':False}}
        row={'scenario_id':'case','correlated':False,'ground_truth_correlated':False,'result':result}
        self.assertEqual(0,binary_score([row],'correlated','ground_truth_correlated')['correct'])
        truth={'cases':{'case':{'links':[],'available_evidence_ids':['source']}}}
        self.assertEqual(0,score_links([row],truth,['case'])['grounded_exact_link_set_accuracy_all_attempts_percent'])
        report=summarize([{'evidence_access':{'passed':False},'calls':[]},{'calls':[]}])
        self.assertEqual(1,report['invalid_source_access_cases'])
        self.assertEqual(1,report['unverified_source_access_cases'])


if __name__=='__main__':unittest.main()

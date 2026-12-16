import copy
import unittest
from tools.evidence import record,relationships,entities
from tools.proposal_metrics import case_metrics,summarize


class ProposalMetricsTests(unittest.TestCase):
    def test_window_boundary_and_unknown_times_do_not_claim_authoritative_time(self):
        left=record('email','left','192.0.2.1','2026-01-01T00:00:00Z')
        at=record('log','at','192.0.2.1','2026-01-01T01:00:00Z')
        after=record('log','after','192.0.2.1','2026-01-01T01:00:01Z')
        self.assertEqual(1,len(relationships([left,at])))
        self.assertEqual([],relationships([left,after]))
        unknown=record('log','unknown','192.0.2.1')
        self.assertEqual('unknown',relationships([left,unknown])[0]['temporal_support'])

    def fixture(self,email_time='2026-01-01T00:00:00Z'):
        records=[record('email','mail','https://mail.example/x',email_time),
            record('ip','binding','https://mail.example 192.0.2.1','2026-01-01T00:01:00Z'),
            record('log','request','192.0.2.1 request /x','2026-01-01T00:02:00Z')]
        bundle={r['domain']:{'evidence':[r]} for r in records}
        annotation={'answerability':'answerable','available_evidence_ids':[r['evidence_id'] for r in records],
            'links':[{'hostname':'mail.example','log_evidence_id':records[-1]['evidence_id'],'evidence_ids':[r['evidence_id'] for r in records]}]}
        return bundle,annotation

    def test_candidate_event_coverage_and_canonical_path_are_distinct(self):
        bundle,gold=self.fixture();value=case_metrics(bundle,gold)
        self.assertEqual(1,value['covered_gold_log_events'])
        self.assertEqual(1,value['email_to_log_paths_within_canonical_support'])
        self.assertEqual(2,value['canonical_support_compatible_pairs'])
        bundle,gold=self.fixture('2026-01-03T00:00:00Z');value=case_metrics(bundle,gold)
        self.assertEqual(1,value['covered_gold_log_events'])
        self.assertEqual(0,value['email_to_log_paths_within_canonical_support'])

    def test_unknown_graphs_do_not_become_negatives_and_negative_candidates_are_not_link_truth(self):
        bundle,gold=self.fixture();positive=case_metrics(bundle,gold)
        negative=case_metrics(bundle,{**gold,'links':[]})
        unknown=case_metrics(bundle,{**gold,'links':[],'answerability':'unanswerable'})
        result=summarize([positive,negative,unknown])
        self.assertEqual(1,result['unknown_graph_cases'])
        self.assertEqual(1,result['known_negative_cases'])
        self.assertEqual(100,result['known_negative_candidate_case_rate_percent'])
        self.assertEqual(100,result['gold_log_event_candidate_recall_percent'])
        self.assertEqual(50,result['log_event_candidate_relevance_precision_percent'])
        self.assertIsNone(unknown['pairs_outside_canonical_support'])

    def test_supported_lexical_entities_and_missing_bare_host_anchors_are_explicit(self):
        self.assertEqual(['192.0.2.1','mail.example'],entities('alice bare.example 2001:db8::1 192.0.2.1 https://mail.example/x'))
        bundle,gold=self.fixture();replacement=record('email','mail','mail.example/x','2026-01-01T00:00:00Z')
        old=bundle['email']['evidence'][0]['evidence_id'];bundle['email']['evidence']=[replacement]
        gold['available_evidence_ids']=[replacement['evidence_id'] if i==old else i for i in gold['available_evidence_ids']]
        gold['links'][0]['evidence_ids']=list(gold['available_evidence_ids'])
        result=case_metrics(bundle,gold)
        self.assertEqual(1,result['gold_interactions_without_extracted_email_host_anchor'])
        self.assertEqual(0,result['email_to_log_paths_within_canonical_support'])


if __name__=='__main__':unittest.main()

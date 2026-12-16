import copy
import json
import unittest
from unittest.mock import patch

from tools.investigation_budget import policy, completion, summarize
from tools.workflow import build_investigation_graph
from tools.audit import audit_sink
import test_revision_control as fixture


class InvestigationBudgetTests(unittest.TestCase):
    def execute(self, arm, iterations=12, inquiries=24, unavailable=False):
        raw, prepared = fixture.RevisionControlTests().fixture()
        if unavailable:
            prepared['ip'] = {'structured_data': {'status': 'unavailable'}, 'evidence': []}
        events = []
        token = audit_sink.set(events.append)
        try:
            with patch('tools.structured_llm.get_llm', return_value=fixture.Model()), patch(
                'tools.analysis_engine.prepare', side_effect=AssertionError('No live sources')
            ):
                result = build_investigation_graph(arm == 'cyclic', revision_control=arm != 'baseline').invoke({
                    'raw_inputs': raw, 'prepared_inputs': copy.deepcopy(prepared), 'iteration_count': 0,
                    'max_iterations': iterations, 'max_inquiries': inquiries}, config={'recursion_limit': max(32, iterations+4) if type(iterations) is int else 32})
        finally:
            audit_sink.reset(token)
        return result, events

    def test_boundaries_preserve_all_skipped_pending_and_unconsumed_work(self):
        for iterations in (0, 3, 6, 9, 12, 18):
            for inquiries in (0, 1, 5, 6, 24, 96):
                with self.subTest(iterations=iterations, inquiries=inquiries):
                    result, events = self.execute('cyclic', iterations, inquiries)
                    info = result['investigation_completion']
                    self.assertEqual(policy(iterations, inquiries), result['investigation_budget'])
                    self.assertLessEqual(info['iterations_used'], iterations)
                    self.assertLessEqual(info['issued_inquiries'], inquiries)
                    self.assertTrue(info['candidate_enumeration_complete'])
                    self.assertEqual(6, info['known_candidate_inquiries'])
                    self.assertEqual(6, info['issued_inquiries'] + len(info['unissued_queries']))
                    if iterations == 0:
                        self.assertEqual(0, len(events))
                        self.assertEqual(['email', 'log', 'ip'], info['missing_primary_domains'])
                    if iterations == 3:
                        self.assertFalse(info['scheduled_work_completed'])
                        self.assertEqual(['email', 'log', 'ip'], info['missing_scheduled_review_domains'])
                    if iterations >= 9:
                        self.assertTrue(info['scheduled_work_completed'])
                        self.assertEqual(7, len(events))
                        self.assertEqual(inquiries >= 6, info['all_candidate_queries_issued'])
                    if inquiries < 6 and info['issued_inquiries'] == inquiries:
                        self.assertIn('inquiry_limit', info['stop_reasons'])
                    if inquiries >= 6 and iterations >= 9:
                        self.assertEqual([], info['stop_reasons'])

    def test_baseline_at_its_exact_iteration_boundary_is_complete_without_false_limit_stop(self):
        result, events = self.execute('baseline', 3, 0)
        info = result['investigation_completion']
        self.assertEqual(4, len(events))
        self.assertTrue(info['iteration_limit_reached'])
        self.assertTrue(info['scheduled_work_completed'])
        self.assertEqual([], info['stop_reasons'])
        self.assertEqual([], info['unissued_queries'])

    def test_unavailable_source_is_an_explicit_skip_and_not_a_missing_review(self):
        result, _ = self.execute('cyclic', unavailable=True)
        info = result['investigation_completion']
        self.assertEqual(['ip'], info['source_unavailable_domains'])
        self.assertEqual(['ip'], info['skipped_unavailable_review_domains'])
        self.assertEqual([], info['missing_scheduled_review_domains'])
        self.assertTrue(info['scheduled_work_completed'])

    def test_unprepared_unanalyzed_sources_do_not_claim_full_candidate_coverage(self):
        result = completion({'raw_inputs': {'email': 'unprepared'}, 'communication_enabled': True})
        self.assertFalse(result['candidate_enumeration_complete'])
        self.assertIsNone(result['all_candidate_queries_issued'])
        self.assertFalse(result['scheduled_work_completed'])

    def test_invalid_limits_fail_before_model_construction(self):
        raw,prepared=fixture.RevisionControlTests().fixture()
        for value in (-1, 1.5, True, None):
            with self.subTest(value=value), patch('tools.structured_llm.get_llm',side_effect=AssertionError('No model allowed')) as model:
                with self.assertRaises(ValueError):
                    build_investigation_graph(True,revision_control=True).invoke({
                        'raw_inputs':raw,'prepared_inputs':prepared,'max_iterations':value})
                model.assert_not_called()

    def test_missing_failed_and_interrupted_rows_remain_in_budget_denominators(self):
        result, _ = self.execute('cyclic')
        rows = [{'result': result, 'correlated': False, 'ground_truth_correlated': False},
                {'errors': ['failure'], 'correlated': None, 'ground_truth_correlated': False},
                {'attempt_state': 'interrupted', 'correlated': None, 'ground_truth_correlated': True}]
        info = summarize(rows)
        self.assertEqual(3, info['planned_attempts'])
        self.assertEqual(2, info['missing_completion_telemetry_cases'])
        self.assertEqual(1, info['scheduled_work_completed_cases'])
        self.assertEqual(1, info['all_attempt_association']['correct'])
        self.assertEqual(2, info['all_attempt_association']['unanswered'])


if __name__ == '__main__': unittest.main()

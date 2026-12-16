import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from tools.runtime_timing import attempt,distribution,summarize,comparison
from tools.reporting import ScenarioRecorder


class Clock:
    def __init__(self):self.value=0.
    def __call__(self):return self.value
    def advance(self,value):self.value+=value


class TimingTests(unittest.TestCase):
    def test_setup_abort_preserves_incomplete_session_without_model_calls(self):
        from tools.benchmark import run_evaluation
        with tempfile.TemporaryDirectory(dir='reports') as temp,contextlib.redirect_stdout(io.StringIO()):
            with patch('tools.benchmark.build_investigation_graph',side_effect=RuntimeError('setup failed')),patch('tools.structured_llm.get_llm',side_effect=AssertionError('No models')):
                with self.assertRaisesRegex(RuntimeError,'setup failed'):
                    run_evaluation(('baseline','baseline_revise','cyclic'),json_path='data/architecture_renderer_v1/tasks.json',output_dir=Path(temp)/'out',revision_control=True)
            files=list((Path(temp)/'out').glob('*/runtime_timing.json'))
            self.assertEqual(1,len(files));session=json.loads(files[0].read_text())
            self.assertEqual('initialized',session['status'])
            self.assertEqual(0,session['new_attempts'])
            self.assertNotIn('case_loop_seconds',session)

    def test_known_boundaries_and_nested_client_recording_union(self):
        r={'calls':[{'call_id':'c1','status':'success','elapsed_seconds':40}]}
        recorder=SimpleNamespace(clock=lambda:100,logging_seconds=20,transport_logging_by_call={'c1':5})
        t=attempt(r,recorder,0,10,60,3,18)
        self.assertEqual((100,10,60,30),(t['attempt_wall_seconds'],t['before_graph_seconds'],t['graph_and_decisions_seconds'],t['after_graph_diagnostics_export_seconds']))
        self.assertEqual(10,t['orchestration_validation_residual_seconds'])
        self.assertTrue(t['serial_partition_consistent'])
        r['calls'][0].pop('elapsed_seconds')
        missing=attempt(r,recorder,0,10,60,3,18)
        self.assertIsNone(missing['orchestration_validation_residual_seconds'])
        self.assertIsNone(missing['client_invoke_known_seconds'])
        self.assertFalse(missing['client_elapsed_coverage_complete'])

    def test_recording_callbacks_do_not_double_count_nested_checkpoint_time(self):
        clock=Clock();r={'scenario_id':'fixture','calls':[],'http_events':[],'errors':[]}
        with tempfile.TemporaryDirectory(dir='reports') as temp:
            recorder=ScenarioRecorder(temp,0,r,checkpoint=False,clock=clock,timing_start=0)
            with patch('tools.reporting.write_json',side_effect=lambda *args:clock.advance(2)),patch.object(recorder,'write_text',side_effect=lambda:clock.advance(3)):
                recorder.start({'call_id':'c','role':'email','attempt':1})
                self.assertEqual(4,recorder.logging_seconds)
                recorder.transport({'event':'http_request','call_id':'c','http_id':'h'})
                self.assertEqual(2,recorder.transport_logging_by_call['c'])
                recorder.complete({'call_id':'c','role':'email','attempt':1,'status':'success'})
                self.assertEqual(13,recorder.logging_seconds)
                self.assertEqual(13,sum(recorder.logging_by_method.values()))
                self.assertNotIn('active_call',r)
                self.assertGreater(r['timing_progress']['observed_wall_seconds'],0)

    def test_errors_and_unknown_interrupted_times_keep_explicit_denominators(self):
        rows=[{'scenario_id':'good','runtime_timing':{'attempt_wall_seconds':2},'errors':[]},
              {'scenario_id':'failed','runtime_timing':{'attempt_wall_seconds':10},'errors':['timeout']},
              {'scenario_id':'interrupted','attempt_state':'interrupted','timing_progress':{'observed_wall_seconds':7},'errors':['interrupted']},
              {'scenario_id':'missing','errors':[]}]
        s=summarize(rows)
        d=s['metrics']['attempt_wall_seconds']
        self.assertEqual((4,2,2,6,10),(d['planned'],d['known'],d['missing'],d['mean_seconds'],d['p95_seconds']))
        self.assertEqual(10,s['by_recorded_error']['recorded_error']['mean_seconds'])
        self.assertEqual(7,s['interrupted_observed_progress_seconds']['mean_seconds'])
        self.assertIsNone(distribution([None,float('nan'),-1,True])['mean_seconds'])
        self.assertEqual(0,distribution([0])['mean_seconds'])

    def test_complete_paired_contrast_and_conditional_missing_sensitivity(self):
        a={'scenario_id':'one','runtime_timing':{'attempt_wall_seconds':4}}
        b={'scenario_id':'one','runtime_timing':{'attempt_wall_seconds':3}}
        d=comparison({'baseline':[a],'cyclic':[b]})['contrasts']['cyclic_minus_baseline']
        self.assertEqual(-1,d['mean_attempt_wall_difference_seconds'])
        b['attempt_state']='interrupted'
        d=comparison({'baseline':[a],'cyclic':[b]})['contrasts']['cyclic_minus_baseline']
        self.assertIsNone(d['mean_attempt_wall_difference_seconds']);self.assertEqual(1,d['missing_or_interrupted_pairs'])
        with self.assertRaises(ValueError):comparison({'baseline':[a,a],'cyclic':[b]})

    def test_preparation_cache_and_failure_delay_are_not_model_time(self):
        from tools.benchmark import observations
        clock=Clock();cache={};timings=[]
        def prepared(domain,value):clock.advance(5);return {'status':'complete'},[]
        with patch('tools.benchmark.time.perf_counter',side_effect=clock),patch('tools.benchmark.prepare',side_effect=prepared):
            first=observations({'email':'source'},cache,'sig',timings)
            second=observations({'email':'source'},cache,'sig',timings)
        self.assertEqual(first,second)
        self.assertEqual(5,timings[0]['elapsed_seconds']);self.assertEqual(0,timings[1]['elapsed_seconds'])
        self.assertEqual('cached_observation_lookup',timings[1]['mode'])
        self.assertNotIn('elapsed_seconds',str(first))
        def failed(domain,value):clock.advance(3);raise ValueError('source failed')
        with patch('tools.benchmark.time.perf_counter',side_effect=clock),patch('tools.benchmark.prepare',side_effect=failed):
            with self.assertRaises(ValueError):observations({'email':'other'},cache,'sig',timings)
        self.assertEqual(3,timings[-1]['elapsed_seconds']);self.assertFalse(timings[-1]['completed'])


if __name__=='__main__':unittest.main()

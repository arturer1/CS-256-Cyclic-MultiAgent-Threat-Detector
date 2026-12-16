import contextlib,io,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from tools.study import freeze,run,sha
from analyze_study import analyze
from test_backend_study import WireFixture

PROBE={}


class OrderStudyTests(unittest.TestCase):
    def test_locked_offline_provider_run_analysis_and_resume_keep_order_history(self):
        with tempfile.TemporaryDirectory(dir='reports') as temp,contextlib.redirect_stdout(io.StringIO()):
            path=Path(temp)/'pilot.json';root=Path(temp)/'out'
            plan=freeze(path,dataset='data/architecture_renderer_v1/tasks.json')
            real_replace=Path.replace;injected=[]
            def replace(source,target):
                target=Path(target)
                if target.parent.name=='baseline' and target.name=='0000.json' and target.exists() and len(injected)<2:
                    injected.append(str(target));error=PermissionError('Offline simulated Windows checkpoint lock');error.winerror=5;raise error
                return real_replace(source,target)
            with patch('tools.structured_llm.get_llm',return_value=WireFixture()),patch('tools.analysis_engine.prepare',side_effect=AssertionError('No live sources')),patch.object(Path,'replace',replace):
                run(path,root)
            self.assertEqual(2,len(injected))
            report=analyze(path,root);PROBE.update(report)
            PROBE['offline_verification_scope']='Local deterministic provider fixture only; not empirical model results.'
            PROBE['trace_rows']=[{'arm':p.parent.name,'scenario_id':r['scenario_id'],'errors':r.get('errors',[]),
                'error_details':r.get('error_details',[]),'source_access':r.get('evidence_access'),
                'call_errors':[c for c in r.get('calls',[]) if c.get('status')=='error' or c.get('error')],
                'call_count':len(r.get('calls',[]))}
                for p in root.glob('repetition_*/*/[0-9]*.json') if p.stem.isdecimal() for r in [json.loads(p.read_text(encoding='utf-8'))]]
            self.assertTrue(all(not r['errors'] for r in PROBE['trace_rows']),[(r['arm'],r['scenario_id'],r['errors']) for r in PROBE['trace_rows'] if r['errors']])
            self.assertTrue(all(r['source_access']['passed'] for r in PROBE['trace_rows']))
            self.assertTrue(all(r['call_count']==(4 if r['arm']=='baseline' else 7) for r in PROBE['trace_rows']))
            diagnostics=report['execution_order_diagnostics']
            self.assertEqual(0,diagnostics['missing_start_timestamps']);self.assertEqual(0,diagnostics['missing_session_ids'])
            self.assertEqual([],diagnostics['observed_order_reversals']);self.assertEqual(1,len(diagnostics['runtime_session_ids']))
            self.assertEqual(24,sum(c['planned_units'] for c in diagnostics['scheduled_position_block_cells']))
            self.assertEqual({'completed':24},report['execution_coverage']['ledger_state_counts'])
            self.assertEqual('descriptive_pilot',report['empirical_inference_status'])
            rows=[p for p in root.glob('repetition_*/*/[0-9]*.json') if p.stem.isdecimal()];before={str(p):sha(p) for p in rows}
            with patch('tools.structured_llm.get_llm',side_effect=AssertionError('No model on resume')):run(path,root)
            self.assertEqual(before,{str(p):sha(p) for p in rows})
            self.assertEqual(diagnostics,analyze(path,root)['execution_order_diagnostics'])


if __name__=='__main__':unittest.main()

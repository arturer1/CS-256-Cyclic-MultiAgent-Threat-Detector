import contextlib
import copy
import io
import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from tools.study import freeze,atomic_json,sha,ARMS
from tools.benchmark import digest
from tools.study_results import read_study
from analyze_study import analyze,main

PROBE={}


class StudyResultsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(dir='reports');cls.base=Path(cls.temp.name).resolve()
        cls.planfile=cls.base/'final.json';cls.output=cls.base/'out';cls.output.mkdir()
        # This mock needs an eligible, fully balanced final binding panel.
        with contextlib.redirect_stdout(io.StringIO()):
            cls.plan = freeze(cls.planfile, dataset='data/architecture_configuration_v2/tasks.json',
                              stage='final', acknowledge_inspected=True)
        source=json.loads(Path(cls.plan['dataset']).read_text());cls.index={c['scenario_id']:c for c in source}
        units=[]
        for rep,schedule in cls.plan['schedule'].items():
            r=int(rep);directory=cls.output/('repetition_'+rep.zfill(3))
            selected=[cls.index[x['scenario_id']] for x in schedule]
            identity=copy.deepcopy(cls.plan['preflight_identity'])
            identity.update(study_lock_sha256=cls.plan['lock_sha256'],repetition=r,architectures=list(ARMS),execution_mode='agents',
                source_file_sha256=cls.plan['dataset_files'][cls.plan['dataset']],selected_records_sha256=digest(selected),selected_ids_sha256=digest(sorted(cls.plan['case_ids'])))
            atomic_json(directory/'evaluation_identity.json',identity)
            for i,item in enumerate(schedule):
                c=cls.index[item['scenario_id']]
                for arm in item['arms']:
                    path=directory/arm/(str(i).zfill(4)+'.json')
                    finding={'status':'complete','verdict':'benign','severity':'low','confidence':.5,'summary':'Offline expected-score fixture.',
                        'evidence_ids':[],'recommendations':[],'correlated':False,'correlation_confidence':.5,'relationship_ids':[],'hypotheses':[],
                        'interactions':[],'association_answer':'supported_negative','association_reason':'Offline expected-score fixture.'}
                    row={'scenario_id':c['scenario_id'],'study_lock_sha256':cls.plan['lock_sha256'],'repetition':r,'evaluation_identity':identity,
                        'offline_fixture':True,'attempt_state':'completed','ground_truth_malicious':c['ground_truth_malicious'],
                        'ground_truth_correlated':c['ground_truth_correlated'],'evaluation_labels':c['evaluation_labels'],
                        'dataset_annotations':{k:c[k] for k in ('family_id','scenario_type','split','variant')},
                        'correlated':False if arm!='cyclic' else None,'final_detected':False,'calls':[],'http_events':[],
                        'errors':[] if arm!='cyclic' else ['Offline simulated missing output.'],
                        'result':{'incident':finding,'output_contract':'evidence_aware_incident_v1'} if arm!='cyclic' else {}}
                    atomic_json(path,row)
                    units.append({'id':f'{r}:{c["scenario_id"]}:{arm}','repetition':r,'scenario_id':c['scenario_id'],'arm':arm,'state':'completed','row_path':str(path),'row_sha256':sha(path)})
        cls.ledger={'version':'planned_attempts_v1','lock_sha256':cls.plan['lock_sha256'],'attempts':units}
        atomic_json(cls.output/'attempts.json',cls.ledger)

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def test_full_read_only_aggregate_keeps_failed_outputs_and_pairing(self):
        paths=[self.output/'attempts.json']+[Path(u['row_path']) for u in self.ledger['attempts']]
        before={p:sha(p) for p in paths}
        report=analyze(self.planfile,self.output);PROBE.update(report)
        d=report['endpoint_results']['primary']['contrasts']['cyclic_minus_baseline_revise']
        self.assertEqual(-50,d['cyclic_minus_comparator_points'])
        self.assertEqual((3,36),(d['runs'],d['family_groups']))
        self.assertEqual('offline_fixture',report['empirical_inference_status'])
        self.assertEqual(2592,report['execution_coverage']['planned_units'])
        self.assertFalse(report['scientific_claim_authorized'])
        self.assertEqual(before,{p:sha(p) for p in paths})

    def test_unfinished_and_interrupted_units_are_materialized_without_credit(self):
        path=self.output/'attempts.json';original=path.read_bytes();ledger=copy.deepcopy(self.ledger)
        u=ledger['attempts'][0];rowpath=Path(u['row_path']);rowbytes=rowpath.read_bytes()
        try:
            row=json.loads(rowbytes);row.update(attempt_state='interrupted');row.pop('evaluation_identity')
            atomic_json(rowpath,row);u.update(state='interrupted',row_sha256=sha(rowpath))
            atomic_json(path,ledger)
            plan,cases,rows,coverage=read_study(self.planfile,self.output)
            found=next(r for r in rows[u['repetition']][u['arm']] if r['scenario_id']==u['scenario_id'])
            self.assertIsNone(found['correlated']);self.assertNotIn('result',found)
            self.assertEqual(1,coverage['ledger_state_counts']['interrupted'])
        finally:rowpath.write_bytes(rowbytes);path.write_bytes(original)

    def test_cli_exports_immutable_json_and_markdown_without_models(self):
        target=self.base/'analysis.json';report=self.base/'analysis.md'
        argv=['analyze_study.py',str(self.planfile),'--run-dir',str(self.output),'--output',str(target),'--report',str(report)]
        with patch('sys.argv',argv), contextlib.redirect_stdout(io.StringIO()):main()
        self.assertEqual('offline_fixture',json.loads(target.read_text())['empirical_inference_status'])
        self.assertIn('Nominal crossed',report.read_text())
        self.assertIn('cyclic_minus_baseline_revise',report.read_text())
        before=(sha(target),sha(report))
        with patch('sys.argv',argv),self.assertRaisesRegex(ValueError,'immutable'):main()
        self.assertEqual(before,(sha(target),sha(report)))

    def test_hash_truth_repetition_and_missing_units_are_rejected(self):
        ledgerpath=self.output/'attempts.json';ledgerbytes=ledgerpath.read_bytes();u=self.ledger['attempts'][0]
        path=Path(u['row_path']);raw=path.read_bytes()
        try:
            path.write_text('{}')
            with self.assertRaisesRegex(ValueError,'changed'):read_study(self.planfile,self.output)
            for field,value in [('ground_truth_correlated',not json.loads(raw)['ground_truth_correlated']),('repetition',99)]:
                row=json.loads(raw);row[field]=value;atomic_json(path,row)
                ledger=copy.deepcopy(self.ledger);ledger['attempts'][0]['row_sha256']=sha(path);atomic_json(ledgerpath,ledger)
                with self.assertRaises(ValueError):read_study(self.planfile,self.output)
            path.write_bytes(raw);ledger=copy.deepcopy(self.ledger);ledger['attempts'].pop();atomic_json(ledgerpath,ledger)
            with self.assertRaisesRegex(ValueError,'planned units'):read_study(self.planfile,self.output)
        finally:path.write_bytes(raw);ledgerpath.write_bytes(ledgerbytes)


if __name__=='__main__':unittest.main()

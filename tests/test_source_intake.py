import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.source_intake import VERSION, inspect_manifest, policy, validate_extension_plan


class SourceIntakeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.doc={'version':VERSION,'sampling_frame':{k:'Declared fixture, not independent evidence.' for k in
            ('unit','frame','selection_rule','exclusion_rule','group_definition','independence_justification')},
            'sources':[{'source_id':'fixture','name':'Fixture source','version':'1','origin_reference':'fixture-only',
                'label_endpoint':'spam_ham','documentation':self.artifact('documentation','Fixture source labels.'),
                'license':self.artifact('license','Fixture only.')}], 'records':[]}

    def artifact(self,name,text,kind=None):
        p=self.root/(name+'.txt');p.write_text(text,encoding='utf-8')
        return {'path':p.name,'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),**({'kind':kind} if kind else {})}

    def row(self,rid='one',split='development',group='a',text='Original record A'):
        return {'record_id':rid,'source_id':'fixture','source_group':group,'ancestor_groups':[group],
            'split':split,'origin':'external','source_label':'ham','evaluation_label':'ham',
            'evaluation_endpoint':'spam_ham','artifacts':[self.artifact(rid,text,'original_record')]}

    def check(self):
        p=self.root/'manifest.json';p.write_text(json.dumps(self.doc),encoding='utf-8')
        return inspect_manifest(p)

    def codes(self,report):return {p['code'] for p in report['problems']}

    def test_native_intake_does_not_claim_independence_expert_validation_or_scoring(self):
        self.doc['records']=[self.row()]
        r=self.check();self.assertTrue(r['mechanical_checks_passed'],r['problems'])
        self.assertEqual(r['candidate_connected_lineage_groups'],1)
        self.assertIsNone(r['independent_population_sample_size'])
        for k in ('independent_sampling_established','expert_validity_established','scoring_admission_authorized'):
            self.assertFalse(r[k])

    def test_missing_collection_and_sampling_frame_stay_blocked(self):
        self.doc['sources']=[];self.doc['sampling_frame']['frame']=None
        r=self.check();self.assertFalse(r['mechanical_checks_passed'])
        self.assertTrue({'uncollected_sources','uncollected_records','sampling_frame'}<=self.codes(r))

    def test_spam_flow_and_property_labels_cannot_become_threat_truth(self):
        for endpoint,label in [('spam_ham','spam'),('source_flow_class','Bot'),('anonymous_ftp_access','denied')]:
            self.doc['sources'][0]['label_endpoint']=endpoint
            row=self.row();row.update(source_label=label,evaluation_label=label,evaluation_endpoint='threat_activity')
            self.doc['records']=[row]
            self.assertIn('endpoint_mapping',self.codes(self.check()))
        self.doc['sources'][0]['label_endpoint']='spam_ham'
        self.doc['records']=[self.row()];self.doc['records'][0]['evaluation_label']='malicious'
        self.assertIn('label_changed',self.codes(self.check()))

    def test_connected_ancestry_prevents_indirect_split_leakage(self):
        a=self.row();b=self.row('two',group='b',text='Record B');c=self.row('three','test','c','Record C')
        a['ancestor_groups']=['x'];b['ancestor_groups']=['x','y'];c['ancestor_groups']=['y']
        self.doc['records']=[a,b,c]
        r=self.check();self.assertIn('lineage_split_leakage',self.codes(r))
        self.assertEqual(r['candidate_connected_lineage_groups'],1)

    def test_renaming_exact_or_whitespace_duplicate_records_does_not_make_new_groups(self):
        for other in ('Original record A','  ORIGINAL  record\n A '):
            self.doc['records']=[self.row(),self.row('two','test','b',other)]
            self.assertIn('lineage_split_leakage',self.codes(self.check()))

    def test_cross_manifest_duplicates_are_checked(self):
        self.doc['records']=[self.row()];self.check();baseline=self.root/'baseline.json'
        baseline.write_text(json.dumps(self.doc))
        self.doc['records']=[self.row('new','test','other','Original record A')];self.check()
        r=inspect_manifest(self.root/'manifest.json',[baseline])
        self.assertIn('lineage_split_leakage',self.codes(r));self.assertEqual(r['candidate_records'],1)

    def test_modified_missing_and_escaping_artifacts_fail(self):
        self.doc['records']=[self.row()]
        (self.root/'one.txt').write_text('modified')
        self.assertIn('artifact_changed',self.codes(self.check()))
        self.doc['records'][0]['artifacts'][0]['path']='absent.txt'
        self.assertIn('artifact_missing',self.codes(self.check()))
        self.doc['records'][0]['artifacts'][0]['path']='../escape.txt'
        self.assertIn('artifact_escape',self.codes(self.check()))

    def test_derived_records_need_traceable_existing_parents(self):
        row=self.row();row.update(origin='derived',parent_record_ids=['missing'])
        self.doc['records']=[row]
        self.assertTrue({'transformation','parent_missing'}<=self.codes(self.check()))

    def test_plan_binds_preparation_and_cannot_claim_it_is_completed_independent_data(self):
        packet=self.root/'packet.json';packet.write_text('{}')
        plan={'source_extension_intake_policy':policy(),'source_extension_packet':{
            'path':'packet.json','sha256':hashlib.sha256(packet.read_bytes()).hexdigest(),
            'status':'uncollected_preparation','independent_coverage_established':False},'datasets':[]}
        validate_extension_plan(plan,self.root)
        bad=copy.deepcopy(plan);bad['source_extension_packet']['independent_coverage_established']=True
        with self.assertRaisesRegex(ValueError,'not independent'):validate_extension_plan(bad,self.root)
        packet.write_text('{"changed":true}')
        with self.assertRaisesRegex(ValueError,'missing or changed'):validate_extension_plan(plan,self.root)

    def test_promoting_an_external_candidate_cannot_bypass_intake_or_bind_different_data(self):
        self.doc['records']=[self.row()];self.check()
        manifest=self.root/'manifest.json'
        intake={'path':'manifest.json','sha256':hashlib.sha256(manifest.read_bytes()).hexdigest()}
        plan={'source_extension_intake_policy':policy(),'source_extension_packet':{
            **intake,'status':'uncollected_preparation','independent_coverage_established':False},
            'datasets':[{'id':'DS_EXTERNAL_EMAIL','availability':'candidate','path':'prepared.json','sha256':'not-the-data'}]}
        with self.assertRaisesRegex(ValueError,'source-bound intake'):validate_extension_plan(plan,self.root)
        plan['datasets'][0]['source_intake']=intake
        with self.assertRaisesRegex(ValueError,'exact prepared'):validate_extension_plan(plan,self.root)

    def test_runtime_suite_lookup_rejects_missing_intake_before_selecting_data(self):
        from tools import evaluation_suites
        p=self.root/'plan.json';p.write_text(json.dumps({'plan_version':'2.41.0',
            'source_extension_intake_policy':policy(),'source_extension_packet':{}}))
        with patch.object(evaluation_suites,'ROOT',self.root),patch.object(evaluation_suites,'PLAN',p):
            with self.assertRaisesRegex(ValueError,'packet is missing'):
                evaluation_suites.resolve_dataset()


if __name__=='__main__':unittest.main()

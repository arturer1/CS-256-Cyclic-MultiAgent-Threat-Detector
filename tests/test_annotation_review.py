import csv
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from state.label_ontology import ENDPOINTS
from tools.annotation_review import build_packet,assess,FIELDS
from tools.architecture_dataset import NARRATIVES,build_dataset as build_original
from tools.controlled_dataset import build_dataset


class AnnotationReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.root=Path(cls.temp.name)
        with patch('tools.architecture_dataset.NARRATIVES',NARRATIVES[:8]):
            source=build_original(cls.root/'original/tasks.json')
        cls.dataset=build_dataset(source,cls.root/'revised/tasks.json')
        cls.packet=cls.root/'packet';cls.manifest=build_packet(cls.dataset,cls.packet)

    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def test_blinded_packet_is_development_only_and_preserves_all_variant_types(self):
        key=json.loads((self.packet/'maintainer/expected.json').read_text())
        original={c['scenario_id']:c for c in json.loads(self.dataset.read_text())}
        self.assertEqual(len(key),26)
        self.assertTrue(all(original[k['scenario_id']]['split']=='development' for k in key))
        public=(self.packet/'reviewer/cases.jsonl').read_text()
        for secret in ('scenario_id','family_id','evaluation_labels','security_outcomes','variant','expected_result'):
            self.assertNotIn('"'+secret+'"',public)
        with zipfile.ZipFile(self.packet/'reviewer_packet.zip') as z:
            self.assertEqual(set(z.namelist()),{'cases.jsonl','responses.csv','reviewer_declaration.template.json','INSTRUCTIONS.md'})
        with self.assertRaisesRegex(ValueError,'immutable'):build_packet(self.dataset,self.packet)

    def test_blank_or_non_independent_review_cannot_be_scored(self):
        declaration=self.root/'unit_test_declaration.json'
        declaration.write_text(json.dumps({'review_method':'human_independent','independent_of_generation':True,
            'reviewer_id':'Synthetic unit-test fixture, not an actual reviewer','review_date':'2026-01-01','policy_position':'accepted'}))
        with self.assertRaisesRegex(ValueError,'Incomplete/invalid'):
            assess(self.packet,self.packet/'reviewer/responses.csv',declaration,self.root/'should_not_exist.json')
        declaration.write_text(json.dumps({'review_method':'llm','independent_of_generation':True}))
        with self.assertRaisesRegex(ValueError,'Independent human'):
            assess(self.packet,self.packet/'reviewer/responses.csv',declaration,self.root/'should_not_exist.json')
        self.assertFalse((self.root/'should_not_exist.json').exists())

    def test_disagreements_survive_and_never_auto_close_issues(self):
        key=json.loads((self.packet/'maintainer/expected.json').read_text());rows=[]
        for k in key:
            row={'review_id':k['review_id'],'notes':'Synthetic response for parser testing only.',
                 'outcome_types':';'.join(sorted({o['kind'] for o in k['security_outcomes']['outcomes']}))}
            for endpoint in ENDPOINTS:
                for field in ('truth','answerability'):
                    row[endpoint+'_'+field]=k['evaluation_labels']['endpoints'][endpoint][field]
            rows.append(row)
        rows[0]['threat_activity_truth']='supported_negative' if rows[0]['threat_activity_truth']=='supported_positive' else 'supported_positive'
        response=self.root/'synthetic_responses.csv'
        with response.open('w',newline='') as f:
            writer=csv.DictWriter(f,fieldnames=FIELDS);writer.writeheader();writer.writerows(rows)
        declaration=self.root/'synthetic_declaration.json'
        declaration.write_text(json.dumps({'review_method':'human_independent','independent_of_generation':True,
            'reviewer_id':'Unit-test fixture only','review_date':'2026-01-01','policy_position':'conditional','notes':'Example policy objection.'}))
        result=assess(self.packet,response,declaration,self.root/'synthetic_assessment.json')
        self.assertEqual(len(result['disagreements']),1)
        self.assertFalse(result['automatic_issue_closure'])
        self.assertFalse(result['declaration_identity_independently_verified'])
        self.assertEqual(result['status'],'review_recorded_adjudication_pending')
        rows.pop()
        with response.open('w',newline='') as f:
            writer=csv.DictWriter(f,fieldnames=FIELDS);writer.writeheader();writer.writerows(rows)
        with self.assertRaisesRegex(ValueError,'Every selected unique'):
            assess(self.packet,response,declaration,self.root/'missing_case.json')

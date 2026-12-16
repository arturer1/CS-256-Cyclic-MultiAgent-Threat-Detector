import copy
import json
import unittest
from types import SimpleNamespace
from pydantic import ValidationError
from state.assessment import AssociationAssessment, VERSION, policy, to_incident
from state.interactions import EvidenceAwareIncident, validate_interactions
from tools.audit import audit_sink
from tools.evaluation import parse_correlation_decision
from tools.structured_llm import invoke_validated


RECORDS = [{'evidence_id': i, 'domain': d} for i, d in
           [('e','email'), ('receipt','email'), ('l','log'), ('l2','log'), ('i','ip'), ('unused','ip')]]


def answer(decision='supported_positive', verdict='malicious'):
    link = dict(hostname='example.test', destination_ip='192.0.2.1', user_id='u', path='/submit',
                email_evidence_ids=['e','receipt'], log_evidence_ids=['l','l2'], ip_evidence_ids=['i'])
    return dict(status='complete', verdict=verdict, severity='low', confidence=.5,
                summary='Fixture only.', evidence_ids=['e'], recommendations=[],
                association_answer=decision, association_reason='Fixture reason.',
                correlation_confidence=.5, hypotheses=[],
                interactions=[link] if decision=='supported_positive' else [])


class AssessmentContractTests(unittest.TestCase):
    def test_projection_preserves_explicit_decisions_entities_and_only_cited_records(self):
        value=answer();original=copy.deepcopy(value)
        result=to_incident(AssociationAssessment.model_validate(value), RECORDS)
        self.assertEqual(value,original)
        validate_interactions(result,RECORDS)
        self.assertEqual(result.evidence_ids,['e','i','l','l2','receipt'])
        self.assertNotIn('unused',result.evidence_ids)
        self.assertEqual(result.interactions[0].log_evidence_id,'l')
        self.assertEqual(result.interactions[0].user_id,'u')
        self.assertEqual(result.association_reason,value['association_reason'])
        self.assertEqual(result.relationship_ids,[])

    def test_each_answer_remains_independent_of_activity_and_insufficient_stays_null(self):
        for decision in ('supported_positive','supported_negative','insufficient_evidence'):
            for verdict in ('unknown','benign','malicious'):
                with self.subTest(decision=decision,verdict=verdict):
                    incident=to_incident(AssociationAssessment.model_validate(answer(decision,verdict)),RECORDS)
                    self.assertEqual(incident.verdict,verdict)
                    result=parse_correlation_decision({'output_contract':'evidence_aware_incident_v1','incident':incident.model_dump()})
                    self.assertIs(result,None if decision=='insufficient_evidence' else decision=='supported_positive')

    def test_rejects_conflicting_answer_links_without_coercion(self):
        for decision,links in [('supported_positive',[]),('supported_negative',answer()['interactions']),
                               ('insufficient_evidence',answer()['interactions'])]:
            value=answer(decision);value['interactions']=links
            with self.assertRaises(ValidationError):AssociationAssessment.model_validate(value)

    def test_rejects_missing_unknown_duplicate_wrong_domain_and_invalid_address(self):
        for field,replacement in [('email_evidence_ids',[]),('log_evidence_ids',[]),('ip_evidence_ids',[]),
            ('email_evidence_ids',['invented']),('log_evidence_ids',['e']),('ip_evidence_ids',['l']),
            ('email_evidence_ids',['e','e']),('destination_ip','not an address')]:
            value=answer();value['interactions'][0][field]=replacement
            with self.subTest(field=field,replacement=replacement),self.assertRaises(ValueError):
                to_incident(AssociationAssessment.model_validate(value),RECORDS)
        value=answer();value['evidence_ids']=['e','e']
        with self.assertRaises(ValueError):to_incident(AssociationAssessment.model_validate(value),RECORDS)

    def test_wire_schema_omits_redundant_flags_and_rejects_legacy_wire_objects(self):
        properties=AssociationAssessment.model_json_schema()['properties']
        self.assertNotIn('correlated',properties);self.assertNotIn('relationship_ids',properties)
        value=answer();value['correlated']=True
        with self.assertRaises(ValidationError):AssociationAssessment.model_validate(value)
        self.assertIn('correlated',EvidenceAwareIncident.model_json_schema()['required'])

    def test_one_repair_records_original_assessment_projection_and_canonical_output(self):
        class Model:
            def __init__(self):self.calls=0
            def invoke(self,messages):
                self.calls+=1;value=answer()
                if self.calls==1:value['interactions'][0]['ip_evidence_ids']=['l']
                return SimpleNamespace(content=json.dumps(value),response_metadata={})
        events=[];token=audit_sink.set(events.append);model=Model()
        context={'evidence':{'records':copy.deepcopy(RECORDS),'omitted_evidence_ids':[]}}
        original=copy.deepcopy(context)
        try:
            value,_=invoke_validated(AssociationAssessment,context,[r['evidence_id'] for r in RECORDS],
                llm=model,role='synthesis',output_validator=lambda v:validate_interactions(v,RECORDS))
        finally:audit_sink.reset(token)
        self.assertEqual(model.calls,2);self.assertEqual(context,original)
        self.assertEqual([e['status'] for e in events],['validation_error','success'])
        self.assertEqual(events[-1]['wire_finding'],answer())
        self.assertEqual(events[-1]['output_projection'],policy())
        self.assertEqual(events[-1]['task_interface']['synthesis_wire_contract'],VERSION)
        self.assertEqual(events[-1]['parsed_finding'],value)
        self.assertNotIn('also occur in incident',events[0]['repair_feedback'])


if __name__=='__main__':unittest.main()

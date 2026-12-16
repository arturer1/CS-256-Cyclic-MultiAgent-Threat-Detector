import copy
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from tools.redaction import redact,sanitize,annotated,VERSION
from tools.reporting import write_json,write_text
from judge.runner import load_candidate,build_payload
from test_judge import source_row


def artifact():
    return {'password':'lab-only','secret_fields_requested':['password','api_key'],
        'authorization_scope':{'action':'POST','resource':'/submit'},'cookie':'fixture-cookie',
        'event':'http_request','call_id':'research-call','http_id':'research-http',
        'headers':{'Authorization':'Bearer lab-only'},'raw_entry':'Requested password with Authorization: Bearer lab-only.'}


class RedactionTests(unittest.TestCase):
    def test_optional_sdk_response_headers_are_also_a_transport_channel(self):
        from tools.audit import audit_sink,record_call
        events=[];token=audit_sink.set(events.append)
        try:record_call({'response':'Authorization: Bearer lab-only','response_metadata':{'headers':{'authorization':'Bearer transport-unknown','x-ratelimit-remaining-tokens':'321'}}})
        finally:audit_sink.reset(token)
        self.assertEqual('Authorization: Bearer lab-only',events[0]['response'])
        self.assertNotIn('transport-unknown',json.dumps(events))
        self.assertEqual('321',events[0]['response_metadata']['headers']['x-ratelimit-remaining-tokens'])

    def test_research_field_names_and_synthetic_bearer_examples_roundtrip(self):
        value=artifact();before=copy.deepcopy(value)
        clean,manifest=redact(value)
        self.assertEqual(value,clean);self.assertFalse(manifest['changed']);self.assertEqual(before,value)
        with tempfile.TemporaryDirectory(dir='reports') as temp:
            path=Path(temp)/'source.json';write_json(path,value)
            self.assertEqual(value,json.loads(path.read_text()))
            text=Path(temp)/'agent.txt';write_text(text,value['raw_entry'])
            self.assertEqual(value['raw_entry'],text.read_text())
            self.assertFalse(path.with_name(path.name+'.redaction.json').exists())

    def test_transport_headers_and_url_are_redacted_but_body_facts_preserved(self):
        value={'event':'http_request','headers':{'Authorization':'Bearer actual-transport','x-api-key':'other-key','cookie':'session=value','content-type':'application/json','x-ratelimit-remaining-tokens':'321'},
            'url':'https://user:actual-password@unit.invalid/v1?api_key=query-secret&mode=eval','body':{'messages':[artifact()]}}
        clean=annotated(value,'transport');text=json.dumps(clean)
        for secret in ('actual-transport','other-key','session=value','actual-password','query-secret'):self.assertNotIn(secret,text)
        self.assertEqual(value['body'],clean['body'])
        self.assertEqual('321',clean['headers']['x-ratelimit-remaining-tokens'])
        self.assertTrue(clean['_credential_redaction']['changed'])
        self.assertEqual(clean,annotated(clean,'transport'))

    def test_configured_values_have_sidecar_provenance_without_original_secret(self):
        secret='configured-credential-never-log'
        with tempfile.TemporaryDirectory(dir='reports') as temp,patch.dict(os.environ,{'OPENROUTER_API_KEY':secret}):
            path=Path(temp)/'0000.json';value=source_row()
            value['result']['email_reports'][0]['evidence'][0]['raw_entry']='Requested password '+secret
            write_json(path,value)
            manifest=json.loads(path.with_name(path.name+'.redaction.json').read_text())
            self.assertTrue(manifest['changed']);self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),manifest['artifact_sha256'])
            self.assertNotIn(secret,path.read_text()+json.dumps(manifest))
            payload=build_payload(load_candidate(path))
            self.assertTrue(payload['redaction_notice']['research_values_masked'])
            self.assertNotIn('0000',json.dumps(payload['redaction_notice']))
            write_json(path,json.loads(path.read_text()))
            self.assertTrue(build_payload(load_candidate(path))['redaction_notice']['research_values_masked'])
            path.write_text('{}')
            with self.assertRaisesRegex(ValueError,'sidecar'):load_candidate(path)

    def test_safe_detector_and_judge_facts_match_after_serialization(self):
        value=source_row();report=value['result']['email_reports'][0]
        value['evaluation_identity']={'redaction_policy':VERSION}
        report['evidence'][0]['raw_entry']=artifact()['raw_entry']
        report['finding']={'summary':'Requested password; Bearer lab-only is a synthetic literal.'}
        expected=build_payload(value)
        with tempfile.TemporaryDirectory(dir='reports') as temp:
            path=Path(temp)/'source.json';write_json(path,value)
            self.assertEqual(expected,build_payload(load_candidate(path)))
            self.assertNotIn('redaction_notice',build_payload(load_candidate(path)))

    def test_old_logs_are_not_falsely_certified_as_unredacted(self):
        with tempfile.TemporaryDirectory(dir='reports') as temp:
            path=Path(temp)/'old.json';write_json(path,source_row())
            self.assertTrue(build_payload(load_candidate(path))['redaction_notice']['legacy_source_fidelity_unverified'])

    def test_controlled_preflight_rejects_actual_configured_credentials(self):
        from tools.evidence_policy import preflight
        secret='credential-must-not-enter-controlled-input'
        bundle={'email':{'structured_data':{},'evidence':[{'evidence_id':'x','domain':'email','raw_entry':secret,'entities':[]}]}}
        with patch.dict(os.environ,{'JUDGE_API_KEY':secret}):
            with self.assertRaises(ValueError) as caught:preflight({'case':bundle})
            self.assertNotIn(secret,str(caught.exception))

    def test_real_client_logging_retains_safe_research_bearer_text(self):
        import httpx
        from langchain_openai import ChatOpenAI
        from tools.audit import audit_sink,transport_sink,http_request_hook,http_response_hook
        from tools.structured_llm import invoke_validated
        from state.findings import Finding
        value={'status':'complete','verdict':'malicious','severity':'low','confidence':.8,'summary':artifact()['raw_entry'],'evidence_ids':['x'],'recommendations':[]}
        def handler(request):
            return httpx.Response(200,json={'id':'test','object':'chat.completion','created':1,'model':'offline',
                'choices':[{'index':0,'message':{'role':'assistant','content':json.dumps(value)},'finish_reason':'stop'}]})
        with httpx.Client(transport=httpx.MockTransport(handler),event_hooks={'request':[http_request_hook],'response':[http_response_hook]}) as client:
            model=ChatOpenAI(model='offline',api_key='transport-only-test-key',base_url='https://unit.invalid/v1',http_client=client,max_retries=0)
            events=[];wire=[];a=audit_sink.set(events.append);w=transport_sink.set(wire.append)
            try:invoke_validated(Finding,{'research':artifact()},['x'],llm=model,role='email')
            finally:audit_sink.reset(a);transport_sink.reset(w)
        self.assertEqual(artifact(),json.loads(events[0]['messages'][1][1])['research'])
        self.assertEqual(value['summary'],events[0]['parsed_finding']['summary'])
        self.assertNotIn('transport-only-test-key',json.dumps(wire+events))
        self.assertIn('Bearer lab-only',json.dumps(wire+events))


if __name__=='__main__':unittest.main()

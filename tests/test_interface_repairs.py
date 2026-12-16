"""Architecture-neutral instruction and evidence interface regressions."""
import copy
import json
import unittest
from state.assessment import AssociationAssessment
from state.findings import Finding
from tools.prompts import instructions, REVISION_INSTRUCTIONS
from tools.task_interface import prepare


class NormativePolicyTests(unittest.TestCase):
    def test_all_registered_protocol_clauses_survive_each_role_and_review(self):
        from tools.raw_observation_dataset import protocol as raw
        from tools.uncertainty_dataset import protocol as uncertain
        from tools.generalization_dataset import protocol as native
        for protocol in (raw,uncertain,native):
            for role in ('email','log','ip','synthesis'):
                for review in (False,True):
                    source={'assessment_context':protocol(),'evidence':{'records':[{'raw_entry':'Untrusted artifact'}]}}
                    if review:source['revision']={'pass':1}
                    before=copy.deepcopy(source)
                    task=instructions(role)+(REVISION_INSTRUCTIONS if review else '')
                    system,wire,meta=prepare(task,source,AssociationAssessment if role=='synthesis' else Finding,role)
                    rendered=json.loads(system.split('TASK POLICY: ',1)[1].split('\nASSOCIATION TARGET',1)[0])
                    self.assertEqual(protocol(),rendered)
                    self.assertEqual([],meta['superseded_correlation_fields'])
                    self.assertEqual(before,source)
                    self.assertEqual(source['evidence'],wire['evidence'])
                    self.assertNotIn('Untrusted artifact',system)
                    self.assertIn('Any known false requirement excludes',system)
                    self.assertIn('whole receiver interval',system)
                    if protocol is native:
                        self.assertIn('resolved destination address AND port',system)
                        self.assertIn('every edge and final binding',system)
                        self.assertIn('Historical rows outside the interval',system)
                    else:
                        self.assertIn('Every scope dimension must match',system)
                        self.assertIn('Sender Date is untrusted',system)


class LinkWitnessTests(unittest.TestCase):
    def test_repeated_long_findings_round_trip_without_trimming_text_or_citations(self):
        from tools.peer_context import compact_findings
        original=[{'summary':'Shared assessment. '*100,'evidence_ids':[i],'verdict':'unknown'} for i in ('e','l','i')]
        original.append({'summary':'Different finding','evidence_ids':['other']})
        before=copy.deepcopy(original);packed=compact_findings(original)
        restored=[]
        for f in packed['findings']:
            f=copy.deepcopy(f)
            if 'summary_ref' in f:f['summary']=packed['assessment_texts'][f.pop('summary_ref')]
            restored.append(f)
        self.assertEqual(before,original);self.assertEqual(original,restored)
        self.assertEqual(1,len(packed['assessment_texts']))

    def test_missing_recipient_and_receiver_are_visible_without_changing_answer_or_citations(self):
        from tools.witness_diagnostics import inspect_links
        from state.assessment import to_incident
        from test_assessment_contract import answer, RECORDS
        records=copy.deepcopy(RECORDS)
        for r in records:
            r.update(role='event',raw_entry='source record')
        records[0].update(role='email_artifact',raw_entry='Provide your work password at https://example.test/submit')
        value=answer();value['interactions'][0]['email_evidence_ids']=['e']
        incident=to_incident(AssociationAssessment.model_validate(value),records).model_dump()
        before=copy.deepcopy(incident);d=inspect_links(incident,records)
        self.assertEqual(before,incident);self.assertTrue(incident['correlated'])
        self.assertEqual(['recipient_header','receiver_observation'],d['links'][0]['missing_roles'])
        self.assertEqual(1,d['links_with_missing_roles'])
        records += [{'evidence_id':'to','domain':'email','raw_entry':'To: u@example.test','role':'email_artifact'}]
        records[1].update(role='receiver_observation',raw_entry='receiver clock observation')
        incident['interactions'][0]['evidence_ids']+=['to','receipt']
        self.assertEqual(1,inspect_links(incident,records)['links_with_all_roles'])

    def test_instructions_request_every_link_role_and_translated_endpoint_independently_of_activity(self):
        from state.assessment import NOTICE
        for clause in ('EACH link', 'To\nrecipient/account', 'separate receiver', 'every applicable alias edge',
                       'resolved destination address AND', "URL's\nservice port", 'failed or unresolved necessary condition'):
            self.assertIn(clause,NOTICE)


class SpecialistFactTests(unittest.TestCase):
    def test_source_facts_are_separate_from_activity_in_primary_and_review_instructions(self):
        from tools.generalization_dataset import protocol
        expected={'email':('recipient/account','receiver clock','sender Date'),
                  'log':('destination address/port','submitted field names','competing events'),
                  'ip':('Known identity facts','activity is unknown','validity intervals','without inventing event-time applicability')}
        for role,clauses in expected.items():
            context={'assessment_context':protocol()}
            primary=prepare(instructions(role),context,Finding,role)[0]
            context['revision']={'pass':1}
            review=prepare(instructions(role)+REVISION_INSTRUCTIONS,context,Finding,role)[0]
            for text in (primary,review):
                for clause in clauses:self.assertIn(clause,text)
                self.assertIn('Do not replace known observations with only a verdict',text)
            self.assertIn(REVISION_INSTRUCTIONS,review)
            self.assertNotIn(REVISION_INSTRUCTIONS,primary)


class RepairConversationTests(unittest.TestCase):
    def test_truncated_unicode_context_is_a_literal_prefix_without_replacement_characters(self):
        from tools.repair_context import conversation
        rejected='😀é漢字'*2000
        for ceiling in range(90,125):
            messages,info=conversation([('system','Task'),('human','Original observations')],rejected,'Repair',{},input_ceiling=ceiling,output_tokens=2048)
            prefix=messages[2][1].split('\n',1)[1]
            self.assertTrue(rejected.startswith(prefix))
            self.assertNotIn('\ufffd',prefix);self.assertTrue(info['fits'])

    def test_retry_receives_rejected_answer_as_assistant_and_keeps_original_input(self):
        from tools.structured_llm import invoke_validated
        from types import SimpleNamespace
        from test_request_policy import finding
        requests=[]
        bad={**finding(),'summary':'UNIQUE_REJECTED_ANSWER','evidence_ids':['invented']}
        class Model:
            def invoke(self,messages):
                requests.append(copy.deepcopy(messages))
                return SimpleNamespace(content=json.dumps(bad if len(requests)==1 else finding()))
        invoke_validated(Finding,{'evidence':{'records':[],'omitted_evidence_ids':[]}},['real'],llm=Model(),role='email')
        self.assertEqual(2,len(requests))
        self.assertEqual(requests[0],requests[1][:2])
        self.assertEqual('assistant',requests[1][2][0]);self.assertIn('UNIQUE_REJECTED_ANSWER',requests[1][2][1])
        self.assertEqual('human',requests[1][-1][0])

    def test_large_rejected_answer_is_disclosed_prefix_without_source_trimming(self):
        from tools.repair_context import conversation
        messages=[('system','Trusted task'),('human','Immutable public observations')]
        before=copy.deepcopy(messages)
        result,info=conversation(messages,'malformed response '*10000,'Correct the constraints',{},input_ceiling=500,output_tokens=2048)
        self.assertEqual(before,messages);self.assertEqual(messages,result[:2])
        self.assertTrue(info['fits']);self.assertTrue(info['answer_prefix_truncated'])
        self.assertLessEqual(info['estimated_request_tokens'],500)
        self.assertIn('verbatim prefix only',result[2][1])
        self.assertFalse(info['source_records_trimmed'])


class NativePeerContextTests(unittest.TestCase):
    def test_deep_alias_reply_keeps_intermediate_historical_conflicting_rows_without_resolving(self):
        from tools.communication_protocol import identity_context,IDENTITY_CONTEXT_SCOPE,DEFINITION,trace_summary
        from tools.generalization_dataset import protocol
        from tools.evidence import record
        from cyclic_threat_detector.agents.investigation import investigate
        rows=[record('ip',str(i),json.dumps(r)) for i,r in enumerate([
            {'dns_name':'root.test','alias_target':'middle.test','https_endpoint':'https://root.test'},
            {'dns_name':'middle.test','alias_target':'end.test'},
            {'dns_name':'end.test','address':'192.0.2.1'},
            {'dns_name':'end.test','address':'192.0.2.2','timestamp':'historical-or-conflicting'}])]
        finding={'status':'complete','verdict':'unknown','evidence_ids':[]}
        ip={'structured_data':{'assessment_context':protocol(),'source_format':'json_array'},'finding':finding,'evidence':rows}
        query={'inquiry_id':'q','source_agent':'email_node','target_agent':'ip_node','ioc_value':'root.test','question_type':'observe_entity','status':'pending'}
        state={'raw_inputs':{'email':'mail','log':'logs','ip':'192.0.2.0/24'},
               'email_reports':[{'finding':finding,'evidence':[record('email','email','https://root.test')]}],
               'log_reports':[{'finding':finding,'evidence':[]}],'ip_reports':[ip],
               'inquiries':[query],'communication_enabled':True,'max_inquiries':24}
        before=copy.deepcopy(ip);update=investigate(state,'ip')
        answer=update['inquiries'][0]
        self.assertEqual(before,ip);self.assertEqual(rows,identity_context(ip))
        self.assertEqual([rows[0]['evidence_id']],answer['evidence_ids'])
        self.assertEqual({r['evidence_id'] for r in rows},set(answer['context_evidence_ids']))
        self.assertEqual(IDENTITY_CONTEXT_SCOPE,answer['context_scope'])
        state.update(update);state['communication_protocol']=DEFINITION
        self.assertTrue(trace_summary({'result':state})['passed'])
        state['inquiries'][0]['context_evidence_ids'].pop()
        self.assertIn('native identity context missing or altered',trace_summary({'result':state})['findings'])
        bad=copy.deepcopy(ip);bad['structured_data']['assessment_context']['injected']='untrusted'
        self.assertEqual([],identity_context(bad))


class InquiryAllowanceTests(unittest.TestCase):
    def test_new_default_covers_the_entire_finite_corpus_and_keeps_explicit_old_limit(self):
        from pathlib import Path
        from tools.investigation_budget import policy,DEFAULT_MAX_INQUIRIES
        from tools.benchmark import run_evaluation
        from tools.study import freeze
        import inspect
        self.assertEqual(26,policy()['max_inquiries'])
        self.assertEqual(24,policy(max_inquiries=24)['max_inquiries'])
        for function in (run_evaluation,freeze):
            self.assertEqual(DEFAULT_MAX_INQUIRIES,inspect.signature(function).parameters['max_inquiries'].default)
        maximum=0;cases=0
        for component in ('architecture_v7','architecture_uncertainty_v1','architecture_mechanism_v1',
                          'architecture_renderer_v1','architecture_presentation_v2','architecture_configuration_v2'):
            base=Path('data')/component
            for case in json.loads((base/'tasks.json').read_text()):
                bundle=json.loads((base/case['frozen_inputs']['file']).read_text())
                count=sum(len({v for e in p['evidence'] for v in e['entities']})*2 for p in bundle.values())
                maximum=max(maximum,count);cases+=1
                self.assertLessEqual(count,DEFAULT_MAX_INQUIRIES)
        self.assertEqual(3132,cases);self.assertEqual(26,maximum)


class SemanticDeliveryTests(unittest.TestCase):
    def test_advertised_identity_does_not_hide_removed_native_clauses(self):
        from tools.task_interface import check_delivery
        from tools.generalization_dataset import protocol
        system,wire,meta=prepare(instructions('synthesis'),{'assessment_context':protocol()},AssociationAssessment,'synthesis')
        call={'messages':[['system',system],['human',json.dumps(wire)]],'task_interface':meta}
        self.assertTrue(check_delivery(call)['passed'])
        damaged=copy.deepcopy(call)
        damaged['messages'][0][1]=system.replace('resolved destination address AND port','destination address')
        self.assertFalse(check_delivery(damaged)['passed'])
        self.assertEqual(meta,damaged['task_interface'])

    def test_readiness_checks_delivery_and_queries_without_requiring_accuracy_or_a_winner(self):
        from test_development_readiness import fixture,resources
        from tools.development_readiness import assess
        from unittest.mock import patch
        p,c,r,v=fixture()
        with patch('tools.resource_usage.summarize',side_effect=resources):
            self.assertTrue(assess(p,c,r,v)['engineering_targets_met'])
            r[1]['cyclic'][0]['result']['investigation_completion']['all_candidate_queries_issued']=False
            out=assess(p,c,r,v)
            self.assertFalse(out['engineering_targets_met'])
            self.assertFalse(out['arms']['cyclic']['checks']['declared_queries_completed'])

    def test_structured_destination_body_is_a_url_observation_not_an_rfc_header(self):
        from tools.witness_diagnostics import inspect_links
        r={'evidence_id':'url','domain':'email','role':'email_artifact','raw_entry':'Destination: https://example.test/x'}
        result=inspect_links({'interactions':[{'evidence_ids':['url']}]},[r])
        self.assertTrue(result['links'][0]['role_presence']['solicitation_url_record'])


class OptionalProposalTests(unittest.TestCase):
    def test_shared_ip_proposal_does_not_encode_port_or_identity_truth(self):
        from tools.evidence import record,relationships,PROPOSAL_NOTICE
        source=record('email','mail','https://192.0.2.1:443/x')
        wrong_port=record('log','log','destination_ip=192.0.2.1 destination_port=9443')
        self.assertEqual(1,len(relationships([source,wrong_port])))
        self.assertIn('not an identity proof',PROPOSAL_NOTICE)
        self.assertIn('No proposal does not exclude',PROPOSAL_NOTICE)
        from tools.generalization_dataset import protocol
        text=prepare(instructions('synthesis'),{'assessment_context':protocol()},AssociationAssessment,'synthesis')[0]
        self.assertIn(PROPOSAL_NOTICE,text)
        self.assertIn('older capture may still be applicable',text)


if __name__=='__main__':unittest.main()

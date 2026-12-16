import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from state.ip_properties import PROPERTY_ID, PropertyFinding, validate_property_output, evidence_scope
from tools.evidence import record
from tools.ip_library import parse_scan
from tools.ip_property_dataset import build_dataset, load_dataset, json_bytes
from tools.ip_property_evaluation import property_metrics, run_property_evaluation
from tools.ip_property_reference import reference_assessment

XML=b'<nmaprun args="nmap -sT -sV -p 21 192.168.56.101"><host><status state="up" reason="user-set"/><address addr="192.168.56.101" addrtype="ipv4"/><ports><port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsftpd" version="2.3.4"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>'
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def source_cases(root):
    cases=[]
    for i,allowed in enumerate((True,False)):
        obs=root/f'observation-{i}';obs.mkdir(parents=True)
        probe={'target':'192.168.56.101','port':21,'observed_at':'2026-11-08T00:00:01Z',
               'operation':'single_anonymous_authentication','status':'complete',
               'anonymous_login_allowed':allowed,'banner':'220 FTP',
               'response':'230 Login successful' if allowed else '530 Login incorrect'}
        observation=parse_scan(XML,'192.168.56.101','2026-11-08T00:00:00Z')
        observation['data']['protocol_observations']=[probe]
        observation['evidence'].append(record('ip','192.168.56.101:21:anonymous-authentication',json.dumps(probe),probe['observed_at'],role='protocol_observation'))
        for name,raw in {'scan.xml':XML,'scanner.txt':b'Nmap output','ftp-probe.json':json_bytes(probe),
                         'observation.json':json_bytes(observation)}.items():(obs/name).write_bytes(raw)
        manifest={'target':'192.168.56.101/32','observed_at':'2026-11-08T00:00:00Z',
                  'observation_id':f'obs-{i}','split_group':'test-image-family',
                  'artifacts':{name:sha((obs/name).read_bytes()) for name in ('scan.xml','scanner.txt','ftp-probe.json','observation.json')}}
        (obs/'manifest.json').write_bytes(json_bytes(manifest))
        verification=root/f'private-config-{i}.txt';verification.write_text('PRIVATE_CONFIG_DO_NOT_SEND')
        review={'review_status':'automatically_verified_property','tested_property':PROPERTY_ID,
                'expected_property_value':allowed,'expected_host_verdict':None,'observation_id':f'obs-{i}',
                'observation_manifest_sha256':sha((obs/'manifest.json').read_bytes()),
                'split_group':'test-image-family','verification_method':'Test fixture configuration and protocol',
                'verification_artifacts':{verification.name:sha(verification.read_bytes())}}
        review_path=root/f'PRIVATE_LABEL_{i}.json';review_path.write_bytes(json_bytes(review))
        cases.append({'case_id':f'PRIVATE_LABEL_{i}','observation_dir':str(obs),'review_file':str(review_path),
                      'expected_property_value':allowed,'expected_host_verdict':None,'split_group':'test-image-family'})
    index=root/'case-set.json';index.write_bytes(json_bytes({'tested_property':PROPERTY_ID,'cases':cases}))
    return index


def finding(ids):
    # Deliberately malicious in BOTH property states: these scores must be separate.
    return {'status':'complete','verdict':'malicious','severity':'high','confidence':.8,
            'summary':'Other host risks remain.','evidence_ids':ids,'recommendations':[]}


class Model:
    def __init__(self):self.messages=[]
    def invoke(self,messages):
        self.messages.append(messages)
        context=json.loads(messages[1][1]);ids=[e['evidence_id'] for e in context['evidence']['records']]
        value=finding(ids)
        if 'relationships' in context:
            value.update(correlated=False,correlation_confidence=0,relationship_ids=[],hypotheses=[])
        elif context['tool_metadata'].get('property_requests'):
            value['property_assessments']=[reference_assessment(context['tool_metadata']['property_requests'][0],context['evidence']['records'])]
        return SimpleNamespace(content=json.dumps(value),usage_metadata={'input_tokens':2,'output_tokens':1,'total_tokens':3})


class IPPropertyTests(unittest.TestCase):
    def test_unavailable_peer_preserves_scoped_unknown_property(self):
        from cyclic_threat_detector.agents.investigation import investigate
        request={'property_id':PROPERTY_ID,'target':'192.168.56.101','port':21,'transport':'tcp','policy':'Require authentication'}
        assessment={k:request[k] for k in ('property_id','target','port','transport')}
        assessment.update(result='unknown',explanation='Unavailable observations',evidence_ids=[])
        own={'finding':{**finding([]),'status':'unavailable','verdict':'unknown'},'evidence':[],
             'property_assessments':[assessment],'consumed_inquiries':[]}
        state={'raw_inputs':{'email':'mail','ip':'192.168.56.101/32'},'communication_enabled':True,
               'ip_reports':[own],'email_reports':[{'finding':finding([])}],
               'inquiries':[{'inquiry_id':'q','source_agent':'email_node','target_agent':'ip_node',
                             'ioc_value':'192.168.56.101','status':'pending'}]}
        result=investigate(state,'ip');reply=result['inquiries'][0]
        self.assertEqual(reply['status'],'unavailable')
        self.assertEqual(reply['property_assessments'][0]['result'],'unknown')
        self.assertEqual(reply['property_assessments'][0]['target'],'192.168.56.101')

    def test_stress_cases_and_rules_ignore_wrong_scope_and_detect_conflict(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);index=source_cases(root/'source')
            path=build_dataset([index],root/'bundle/dataset.json')
            data,inputs=load_dataset(path)
            self.assertEqual(len(data['cases']),9)
            kinds={c['sample_kind'] for c in data['cases']}
            self.assertTrue({'other_host_probe','other_port_probe','protocol_timeout','closed_port','filtered_port','conflicting_authentication'}<=kinds)
            for case in data['cases']:
                payload=inputs[case['case_id']];request=payload['structured_data']['property_requests'][0]
                assessment=reference_assessment(request,payload['evidence'])
                self.assertEqual(assessment['result'],case['expected_result'])
                self.assertEqual(assessment['target'],request['target'])
                validate_property_output(SimpleNamespace(property_assessments=[PropertyFinding(**finding([]),property_assessments=[assessment]).property_assessments[0]]),[request],payload['evidence'])

    def test_relevant_citations_do_not_force_model_to_agree_with_answer(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);index=source_cases(root/'source');path=build_dataset([index],root/'bundle/dataset.json',include_stress=False)
            data,inputs=load_dataset(path);case=next(c for c in data['cases'] if c['expected_result']=='denied')
            payload=inputs[case['case_id']];request=payload['structured_data']['property_requests'][0]
            assessment=reference_assessment(request,payload['evidence']);assessment['result']='allowed'
            value=PropertyFinding(**finding([]),property_assessments=[assessment])
            # A misinterpretation with genuinely relevant citations remains a scored error.
            validate_property_output(value,[request],payload['evidence'])
            host=next(e for e in payload['evidence'] if e['role']=='scanned_host')
            value.property_assessments[0].evidence_ids=[host['evidence_id']]
            with self.assertRaisesRegex(ValueError,'relevant authentication'):
                validate_property_output(value,[request],payload['evidence'])
            value.property_assessments[0].evidence_ids=[assessment['evidence_ids'][0]]
            value.property_assessments[0].port=22
            with self.assertRaisesRegex(ValueError,'host/service scope'):
                validate_property_output(value,[request],payload['evidence'])

    def test_wrong_host_and_port_citations_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);path=build_dataset([source_cases(root/'source')],root/'bundle/dataset.json')
            data,inputs=load_dataset(path)
            for case in data['cases']:
                if case['sample_kind'] not in ('other_host_probe','other_port_probe'):continue
                payload=inputs[case['case_id']];request=payload['structured_data']['property_requests'][0]
                wrong=next(e for e in payload['evidence'] if e['role']=='protocol_observation')
                assessment=reference_assessment(request,payload['evidence'])
                assessment.update(result='allowed',evidence_ids=[wrong['evidence_id']])
                value=PropertyFinding(**finding([]),property_assessments=[assessment])
                with self.assertRaisesRegex(ValueError,'does not match'):
                    validate_property_output(value,[request],payload['evidence'])

    def test_reference_only_never_creates_graph_or_model(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);path=build_dataset([source_cases(root/'source')],root/'bundle/dataset.json')
            with patch('tools.ip_property_evaluation.build_investigation_graph') as graph,patch('tools.structured_llm.get_llm') as model:
                result=run_property_evaluation(path,root/'reports',reference_only=True)
                graph.assert_not_called();model.assert_not_called()
            self.assertFalse(result['uses_model'])
            self.assertEqual(result['property_metrics']['attempted'],9)

    def test_typed_properties_survive_shared_synthesis_and_cyclic_peer_answers(self):
        from tools.workflow import build_investigation_graph
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);path=build_dataset([source_cases(root/'source')],root/'bundle/dataset.json',include_stress=False)
            data,inputs=load_dataset(path);payload=inputs[data['cases'][0]['case_id']]
            mail='From: ops@example.org\nSubject: Maintenance\nScheduled maintenance on 192.168.56.101.'
            state={'raw_inputs':{'ip':payload['target'],'email':mail},'prepared_inputs':{
                'ip':{'structured_data':payload['structured_data'],'evidence':payload['evidence']},
                'email':{'structured_data':{'status':'complete'},'evidence':[record('email','mail',mail)]}},
                'inquiries':[],'swarm_trace':[],'iteration_count':0,'max_iterations':12}
            for cyclic in (False,True):
                model=Model()
                with patch('tools.structured_llm.get_llm',return_value=model),patch('tools.analysis_engine.prepare') as prepare:
                    result=build_investigation_graph(cyclic).invoke(state,config={'recursion_limit':32})
                    prepare.assert_not_called()
                self.assertEqual(result['property_assessments'][0]['target'],'192.168.56.101')
                self.assertIn('SCOPED PROPERTY ASSESSMENTS',result['threat_narrative'])
                self.assertEqual(result['incident']['verdict'],'malicious')
                synthesis=next(json.loads(m[1][1]) for m in model.messages if 'relationships' in json.loads(m[1][1]))
                self.assertIn('do not replace independent threat findings',synthesis['property_scope_notice'])
                self.assertEqual(synthesis['property_assessments'],result['property_assessments'])
                if cyclic:
                    replies=[q for q in result['inquiries'] if q['target_agent']=='ip_node' and q['status']=='resolved']
                    self.assertTrue(replies)
                    self.assertEqual(replies[0]['property_assessments'][0]['port'],21)

    def test_unavailable_source_yields_unknown_property_without_model_call(self):
        from tools.analysis_engine import analyze
        previous={'structured_data':{'status':'unavailable','error':'timeout',
                   'property_requests':[{'property_id':PROPERTY_ID,'target':'192.168.56.101','port':21,'transport':'tcp','policy':'Require authentication'}]},'evidence':[]}
        with patch('tools.analysis_engine.invoke_validated') as model:
            report=analyze('ip','192.168.56.101/32',previous=previous)
            model.assert_not_called()
        self.assertEqual(report['property_assessments'][0]['result'],'unknown')
        self.assertEqual(report['finding']['verdict'],'unknown')

    def test_rehashed_label_change_still_fails_source_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);index=source_cases(root/'source');path=build_dataset([index],root/'bundle/dataset.json',include_stress=False)
            dataset=json.loads(path.read_text());dataset['cases'][0]['expected_result']='denied'
            path.write_bytes(json_bytes(dataset))
            manifest_path=path.with_suffix('.manifest.json');manifest=json.loads(manifest_path.read_text())
            manifest['dataset_sha256']=sha(path.read_bytes());manifest_path.write_bytes(json_bytes(manifest))
            with self.assertRaisesRegex(ValueError,'disagrees with verified source'):
                load_dataset(path)

    def test_bundle_is_frozen_self_contained_and_masks_only_auth_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);index=source_cases(root/'source')
            path=build_dataset([index],root/'bundle/dataset.json',include_stress=False)
            data,inputs=load_dataset(path)
            self.assertEqual(sorted(c['expected_result'] for c in data['cases']),['allowed','denied','unknown'])
            self.assertEqual({c['split'] for c in data['cases']},{'development'})
            for case in data['cases']:
                payload=inputs[case['case_id']]
                self.assertNotIn('PRIVATE_',json.dumps(payload))
                self.assertNotIn('expected_result',json.dumps(payload))
                if case['expected_result']=='unknown':
                    self.assertNotIn('protocol_observations',payload['structured_data'])
                    self.assertTrue(all(e['role']!='protocol_observation' for e in payload['evidence']))
            # Original source reviews can disappear; bundled preflight remains valid.
            (root/'source/PRIVATE_LABEL_0.json').rename(root/'source/moved-review.json')
            load_dataset(path)
            with self.assertRaisesRegex(ValueError,'already exists'):
                build_dataset([index],path,include_stress=False)

    def test_unverified_and_split_leaking_sources_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);index=source_cases(root/'source')
            cases=json.loads(index.read_text())
            cases['cases'][0]['split']='development';cases['cases'][1]['split']='heldout'
            index.write_bytes(json_bytes(cases))
            with self.assertRaisesRegex(ValueError,'image family'):
                build_dataset([index],root/'bundle/dataset.json',include_stress=False)
            cases['cases'][1]['split']='development';index.write_bytes(json_bytes(cases))
            review_path=Path(cases['cases'][0]['review_file']);review=json.loads(review_path.read_text())
            review['review_status']='unreviewed';review_path.write_bytes(json_bytes(review))
            with self.assertRaisesRegex(ValueError,'verified, scoped'):
                build_dataset([index],root/'bundle/dataset.json',include_stress=False)

    def test_tampering_fails_before_any_graph_or_model_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);index=source_cases(root/'source');path=build_dataset([index],root/'bundle/dataset.json',include_stress=False)
            data,inputs=load_dataset(path)
            input_path=path.parent/data['cases'][0]['input_file']
            input_path.write_text('{}')
            with patch('tools.ip_property_evaluation.build_investigation_graph') as graph,patch('tools.structured_llm.get_llm') as model:
                with self.assertRaisesRegex(ValueError,'artifact changed'):
                    run_property_evaluation(path)
                graph.assert_not_called();model.assert_not_called()

    def test_dry_run_has_no_model_or_graph_calls(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);index=source_cases(root/'source');path=build_dataset([index],root/'bundle/dataset.json',include_stress=False)
            with patch('tools.ip_property_evaluation.build_investigation_graph') as graph,patch('tools.structured_llm.get_llm') as model:
                preview=run_property_evaluation(path,dry_run=True)
                graph.assert_not_called();model.assert_not_called()
            self.assertEqual(preview['cases'],3)
            self.assertEqual(preview['image_families'],1)
            self.assertFalse(preview['communication_opportunities'])

    def test_paired_graphs_use_identical_property_prompts_without_labels_or_live_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);index=source_cases(root/'source');path=build_dataset([index],root/'bundle/dataset.json',include_stress=False)
            model=Model()
            with patch('tools.structured_llm.get_llm',return_value=model),patch('tools.analysis_engine.prepare') as prepare:
                result=run_property_evaluation(path,root/'reports')
                prepare.assert_not_called()
            for summary in result.values():
                self.assertEqual(summary['property_metrics']['three_way_accuracy_percent'],100)
                self.assertEqual(summary['property_metrics']['correct_unknown_predictions'],1)
                self.assertNotIn('final_classification',summary)
                self.assertEqual(summary['total_tokens_including_failures'],18)
            primary=[m for m in model.messages if 'relationships' not in json.loads(m[1][1])]
            self.assertEqual(len(primary),6)
            for i in range(0,6,2):self.assertEqual(primary[i],primary[i+1])
            for messages in model.messages:
                text=json.dumps(messages)
                self.assertNotIn('PRIVATE_',text)
                self.assertNotIn('expected_result',text)
                self.assertNotIn('review_status',text)

    def test_unknown_is_a_class_but_execution_failure_is_not(self):
        rows=[{'expected_result':'allowed','prediction':'unknown'},
              {'expected_result':'denied','prediction':None},
              {'expected_result':'unknown','prediction':'allowed'},
              {'expected_result':'unknown','prediction':'unknown'}]
        metrics=property_metrics(rows)
        self.assertEqual(metrics['scored'],3)
        self.assertEqual(metrics['failed_or_unscorable'],1)
        self.assertEqual(metrics['unknown_predictions_on_known_cases'],1)
        self.assertEqual(metrics['unsupported_definite_predictions_on_missing_evidence'],1)
        self.assertEqual(metrics['confusion_matrix']['denied']['unknown'],0)

    def test_property_citations_and_required_assessments_are_validated(self):
        scope={'property_id':PROPERTY_ID,'target':'192.168.56.101','port':21,'transport':'tcp'}
        request={**scope,'policy':'Require authentication'}
        value=PropertyFinding(**finding(['known']),property_assessments=[{'property_id':PROPERTY_ID,
            **scope,'result':'allowed','explanation':'Test','evidence_ids':['fabricated']}])
        with self.assertRaisesRegex(ValueError,'Unknown property evidence'):
            validate_property_output(value,[request],[{'evidence_id':'known'}])
        value.property_assessments=[]
        with self.assertRaisesRegex(ValueError,'exactly one'):
            validate_property_output(value,[request],[{'evidence_id':'known'}])

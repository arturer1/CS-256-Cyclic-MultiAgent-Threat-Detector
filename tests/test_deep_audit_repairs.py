"""Named counterexamples from the joint dataset/implementation audit."""
import copy
import unittest
from tools.decision_metrics import decision
from tools.link_evaluation import score_links


def sample():
    link={'hostname':'portal.example','destination_ip':'192.0.2.1','user_id':'u','path':'/x',
          'log_evidence_id':'log','evidence_ids':['mail','to','receipt','log','network']}
    finding=dict(status='complete',verdict='malicious',severity='low',confidence=.8,summary='Offline fixture.',
        evidence_ids=link['evidence_ids'],recommendations=[],correlated=True,correlation_confidence=.8,
        relationship_ids=[],hypotheses=[],interactions=[link],association_answer='supported_positive',association_reason='Offline fixture.')
    row={'scenario_id':'p','correlated':True,'final_detected':True,
         'result':{'output_contract':'evidence_aware_incident_v1','incident':finding}}
    truth={'version':'interaction_truth_v3_native_identity','cases':{'p':{
        'links':[copy.deepcopy(link)],'available_evidence_ids':list(link['evidence_ids']),'answerability':'answerable'}}}
    return row,truth


class ScoringAuthorityTests(unittest.TestCase):
    def test_declared_contract_without_incident_cannot_use_a_boolean_cache(self):
        row,truth=sample();row['result'].pop('incident')
        self.assertEqual('invalid_output',decision(row,'correlated')['state'])
        self.assertEqual(0,score_links([row],truth,['p'])['tp_links'])

    def test_interrupted_invalid_source_and_contradictory_association_never_earn_exact_graph_credit(self):
        base,truth=sample()
        changes=[{'attempt_state':'interrupted'},{'attempt_state':'planned'},{'attempt_state':'running'},{'evidence_access':{'passed':False}},
                 {'correlated':False},{'correlated':None}]
        for patch in changes:
            row={**copy.deepcopy(base),**patch}
            self.assertIsNone(decision(row,'correlated')['prediction'])
            scored=score_links([row],truth,['p'])
            self.assertEqual(0,scored['grounded_exact_link_set_accuracy_all_attempts_percent'])
            self.assertEqual((0,1),(scored['tp_links'],scored['fn_links']))
        broken=copy.deepcopy(base);broken['result']['evidence_access']={'passed':False}
        self.assertEqual(0,score_links([broken],truth,['p'])['tp_links'])

    def test_canonical_activity_disagreement_is_visible_not_silently_repaired(self):
        row,truth=sample();row['final_detected']=False;original=copy.deepcopy(row)
        self.assertEqual('inconsistent_prediction',decision(row,'final_detected')['state'])
        self.assertEqual(original,row)
        self.assertTrue(decision(row,'correlated')['prediction'])
        del row['final_detected']
        self.assertTrue(decision(row,'final_detected')['prediction'])

    def test_semantic_wrong_identity_remains_a_valid_wrong_answer(self):
        row,truth=sample();row['result']['incident']['interactions'][0]['user_id']='other'
        self.assertTrue(decision(row,'correlated')['prediction'])
        self.assertEqual((0,1,1),tuple(score_links([row],truth,['p'])[k] for k in ('tp_links','fp_links','fn_links')))


class NativeEmailGateTests(unittest.TestCase):
    def test_raw_and_partial_source_paths_enforce_internal_exclusion_independently(self):
        import json
        from pathlib import Path
        from tools.raw_observation_dataset import truth
        from tools.uncertainty_dataset import truth as partial
        from tools.semantic_validation import source_targets
        base=Path('data/architecture_v7')
        case=next(c for c in json.loads((base/'tasks.json').read_text()) if c['scenario_type']=='binding' and c['ground_truth_correlated'])
        bundle=json.loads((base/case['frozen_inputs']['file']).read_text())
        email=next(e['input_data'] for e in case['events'] if e['task_type']=='email_analysis')
        logs=[json.loads(e['raw_entry']) for e in bundle['log']['evidence']]
        network=[json.loads(e['raw_entry']) for e in bundle['ip']['evidence']]
        mail,handle=self.changed(email,internal=True)
        receipt={**bundle['email']['structured_data']['receiver_observation'],'message_handle':handle}
        self.assertEqual((True,False),truth(mail,logs,network,'credential_interaction',receipt))
        self.assertEqual((True,False),partial(mail,logs,[],'credential_interaction',receipt))
        separate=source_targets(mail,logs,network,receipt,raw_policy=True)
        self.assertTrue(separate['detected']);self.assertFalse(separate['associated'])

    def test_public_native_reference_uses_observed_gate_without_label_oracle(self):
        from tools.generalization_dataset import prepare
        from tools.native_identity import encode_native
        from tools.reference_baselines import public_observations,native_identity_join
        from unittest.mock import patch
        email,logs,network,receipt=self.sources()
        mail,handle=self.changed(email,internal=True)
        receipt={**receipt,'message_handle':handle}
        bundle=prepare(mail,encode_native(logs,'json_array'),encode_native(network,'json_array'),receipt,'json_array')
        public=public_observations({'email':mail},bundle)
        with patch('tools.generalization_dataset.observed_targets',side_effect=AssertionError('No reference oracle')):
            self.assertIs(native_identity_join(public)['prediction'],False)

    def sources(self):
        from tools.generalization_dataset import _family_sources
        return _family_sources('mechanism',0,0,0,0)[:4]

    def changed(self,email,body=None,internal=False):
        from email import message_from_string
        from tools.architecture_dataset import sha
        msg=message_from_string(email)
        if body is not None:msg.set_payload(body)
        if internal:msg.replace_header('From','Internal <desk@organization.example>')
        value=msg.as_string();del msg['Date']
        return value,'message-'+sha(msg.as_string().encode())[:16]

    def test_false_email_gate_excludes_even_when_identity_and_receipt_are_unavailable(self):
        from tools.generalization_dataset import observed_targets
        from tools.generalization_semantics import source_targets
        email,logs,network,receipt=self.sources()
        url=next(w.rstrip('.') for w in email.split() if w.startswith('https://'))
        for body,internal in [('Read the published schedule and document revision history at '+url+'.',False),(None,True)]:
            mail,handle=self.changed(email,body,internal)
            for mappings,clock in [(network,{**receipt,'message_handle':handle}),([],None)]:
                for checker in (observed_targets,source_targets):
                    value=checker(mail,logs,mappings,clock)
                    self.assertIs(value['associated'],False)
                    self.assertIs(value['detected'],True)
                    self.assertEqual({},value['network_support'])

    def test_unrecognized_or_negated_request_is_unknown_not_a_positive_keyword_match(self):
        from tools.generalization_dataset import observed_targets
        from tools.generalization_semantics import source_targets
        email,logs,network,receipt=self.sources()
        url=next(w.rstrip('.') for w in email.split() if w.startswith('https://'))
        mail,handle=self.changed(email,'Do not provide your work password. Read '+url+'.')
        for checker in (observed_targets,source_targets):
            value=checker(mail,logs,network,{**receipt,'message_handle':handle})
            self.assertIsNone(value['associated']);self.assertTrue(value['detected'])
            wrong=copy.deepcopy(logs);wrong[0]['user_id']='other'
            self.assertIs(checker(mail,wrong,network,{**receipt,'message_handle':handle})['associated'],False)


class RuntimeFingerprintTests(unittest.TestCase):
    def test_active_helper_changes_are_detected_and_reports_secrets_and_data_are_excluded(self):
        import tempfile
        from pathlib import Path
        from tools.runtime_provenance import fingerprint
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/'tools').mkdir();(root/'state').mkdir()
            (root/'tools/__init__.py').mkdir()  # A directory is not a source file.
            helper=root/'tools/task_interface.py';helper.write_text('prompt A')
            context=root/'tools/peer_context.py';context.write_text('context A')
            scoring=root/'tools/decision_metrics.py';scoring.write_text('scoring A')
            before=fingerprint(root);helper.write_text('prompt B');after=fingerprint(root)
            self.assertNotEqual(before['analysis_code_hash'],after['analysis_code_hash'])
            self.assertNotEqual(before['composed_prompt_hash'],after['composed_prompt_hash'])
            context.write_text('context B');third=fingerprint(root)
            self.assertNotEqual(after['analysis_code_hash'],third['analysis_code_hash'])
            self.assertEqual(after['composed_prompt_hash'],third['composed_prompt_hash'])
            scoring.write_text('scoring B');fourth=fingerprint(root)
            self.assertNotEqual(third['analysis_code_hash'],fourth['analysis_code_hash'])
            for folder in ('reports','data','tests'):
                (root/folder).mkdir();(root/folder/'ignored.py').write_text('Not runtime source')
            (root/'.env').write_text('Do not fingerprint secret files')
            self.assertEqual(fourth,fingerprint(root))


class NativeReferenceCoverageTests(unittest.TestCase):
    def test_actual_public_reference_covers_all_configuration_cells_and_counterfactuals_without_oracle(self):
        import json
        from pathlib import Path
        from unittest.mock import patch
        from tools.benchmark import assemble_inputs
        from tools.reference_baselines import public_observations,join_prediction
        path=Path('data/architecture_configuration_v2/tasks.json');cases=json.loads(path.read_text())
        count=0
        with patch('tools.generalization_dataset.observed_targets',side_effect=AssertionError('No annotation oracle in predictions')):
            for case in cases:
                if case['split']!='development':continue
                bundle=json.loads((path.parent/case['frozen_inputs']['file']).read_text())
                predicted=join_prediction(public_observations(assemble_inputs(case),bundle))
                self.assertIs(predicted['prediction'],case['ground_truth_correlated'],case['scenario_id'])
                count+=1
        self.assertEqual(288,count)


class CurrentStatusTests(unittest.TestCase):
    def test_status_changes_with_real_plan_counts_and_registry_without_reusing_old_prose(self):
        import json,tempfile,hashlib
        from pathlib import Path
        from tools.evaluation_status import collect,render,write,check
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/'docs').mkdir();(root/'data').mkdir()
            task=root/'data/tasks.json';task.write_text(json.dumps([{'family_id':'f','split':'development','ground_truth_correlated':True}]))
            plan={'plan_version':'1.0.0','datasets':[{'id':'DS_CONTROLLED','path':'data/tasks.json','sha256':hashlib.sha256(task.read_bytes()).hexdigest()}]}
            reg={'issues':[{'id':'E16','title':'Model gate','status':'open','priority':'P0'}]}
            (root/'docs/EVALUATION_PLAN.json').write_text(json.dumps(plan));(root/'docs/EVALUATION_ISSUES.json').write_text(json.dumps(reg))
            data=collect(root);self.assertEqual(1,data['active_cases']);self.assertIn('1.0.0',render(data))
            write(root);self.assertTrue(check(root))
            plan['plan_version']='2.0.0';(root/'docs/EVALUATION_PLAN.json').write_text(json.dumps(plan))
            self.assertFalse(check(root));write(root);self.assertTrue(check(root))
            task.write_text('[]')
            with self.assertRaisesRegex(ValueError,'hash differs'):collect(root)


if __name__=='__main__':unittest.main()

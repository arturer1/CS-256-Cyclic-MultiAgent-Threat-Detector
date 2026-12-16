import copy
import unittest
from tools.communication_protocol import trace_summary,DEFINITION


class CommunicationTests(unittest.TestCase):
    def fixture(self):
        q={'source_agent':'email_node','target_agent':'log_node','ioc_value':'192.0.2.1',
            'question_type':'observe_entity','status':'resolved','answer':'observed','evidence_ids':['log'],
            'finding_scope':'Source-wide assessment; entity occurrence alone is not malicious'}
        return {'result':{'communication_enabled':True,'communication_protocol':DEFINITION,
            'email_reports':[{'evidence':[{'evidence_id':'email','entities':['192.0.2.1']}]}],
            'log_reports':[{'finding':{'status':'complete'},'evidence':[{'evidence_id':'log','entities':['192.0.2.1']}]}],
            'inquiries':[q]}}

    def test_trace_checks_source_grounding_target_occurrence_scope_and_duplicates(self):
        row=self.fixture();self.assertTrue(trace_summary(row)['passed'])
        mutations=[('ioc_value','192.0.2.99'),('evidence_ids',[]),('answer','not_found'),('finding_scope','entity is malicious')]
        for key,value in mutations:
            bad=copy.deepcopy(row);bad['result']['inquiries'][0][key]=value
            self.assertFalse(trace_summary(bad)['passed'])
        row['result']['inquiries'].append(copy.deepcopy(row['result']['inquiries'][0]))
        self.assertIn('duplicate query identities',trace_summary(row)['findings'])

    def test_pending_unavailable_and_disabled_communication_are_distinct(self):
        row=self.fixture();query=row['result']['inquiries'][0]
        query.update(status='pending',answer=None,evidence_ids=[])
        self.assertTrue(trace_summary(row)['passed'])
        self.assertEqual(trace_summary(row)['states'],{'pending':1})
        query.update(status='unavailable')
        self.assertFalse(trace_summary(row)['passed'])
        row['result']['log_reports'][0]['finding']['status']='unavailable'
        self.assertTrue(trace_summary(row)['passed'])
        row['result']['communication_enabled']=False
        self.assertFalse(trace_summary(row)['passed'])
        row['result']['inquiries']=[]
        self.assertTrue(trace_summary(row)['passed'])
        self.assertFalse(trace_summary({})['recorded'])


if __name__=='__main__':unittest.main()

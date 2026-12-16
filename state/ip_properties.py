"""Opt-in IP configuration-property outputs, separate from threat verdicts."""
from typing import Literal
import ipaddress
import json
from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator
from state.findings import Finding

PROPERTY_ID = 'anonymous_ftp_authentication_allowed'
PROPERTY_INSTRUCTIONS = '''Also assess each requested IP property independently of the host threat verdict.
For anonymous_ftp_authentication_allowed, return allowed only when supplied protocol
observations establish successful anonymous authentication; denied requires explicit
authentication refusal. Missing probes, timeouts, filtered ports and a service banner
alone require unknown. Assess the supplied observation, not unobserved current host
state. Do not infer other vulnerabilities are absent when anonymous access is denied.
Return exactly one property assessment per request, with supplied evidence citations.
Bind every assessment to its exact target IP, TCP port and transport. Evidence about
another host or port cannot answer this request. Conflicting authentication results
for the same observation require unknown. Cite matching authentication observations
for definite answers; banners are not authentication tests. Policy requiring
authenticated FTP does not itself prove anonymous access is enabled.'''
PROPERTY_SCOPE_NOTICE = ('Property assessments apply only to their stated target, port, transport and property. '
    'They do not replace independent threat findings. Denied anonymous authentication does not establish a safe host.')


class PropertyScope(BaseModel):
    model_config = ConfigDict(extra='forbid')
    property_id: Literal['anonymous_ftp_authentication_allowed']
    target: str
    port: StrictInt = Field(ge=1,le=65535)
    transport: Literal['tcp']

    @field_validator('target')
    @classmethod
    def canonical_host(cls,value):
        return str(ipaddress.ip_address(value))


class PropertyRequest(PropertyScope):
    policy: str


class PropertyAssessment(PropertyScope):
    result: Literal['allowed', 'denied', 'unknown']
    explanation: str
    evidence_ids: list[str]


class PropertyFinding(Finding):
    property_assessments: list[PropertyAssessment]


def scope_key(value):
    if isinstance(value,dict):value=PropertyScope.model_validate({k:value[k] for k in ('property_id','target','port','transport')})
    return value.property_id,value.target,value.port,value.transport


def evidence_scope(item, request, authentication_only=False):
    """Check provenance/type/scope, not whether the model interpreted a result correctly."""
    if item.get('domain')!='ip':return False
    try:data=json.loads(item['raw_entry'])
    except (KeyError,ValueError,TypeError):return False
    if not isinstance(data,dict):return False
    request=dict(zip(('property_id','target','port','transport'),scope_key(request)))
    if item.get('role')=='protocol_observation':
        return (data.get('operation')=='single_anonymous_authentication' and
                data.get('target')==request['target'] and data.get('port')==request['port'] and
                data.get('transport','tcp')==request['transport'] and
                (not authentication_only or (data.get('status')=='complete' and
                 type(data.get('anonymous_login_allowed')) is bool and
                 str(data.get('response',''))[:3] in ('230','530'))))
    return (not authentication_only and item.get('role')=='scanned_host' and
            item.get('source')==request['target'] and
            any(s.get('port')==request['port'] and s.get('protocol')==request['transport'] for s in data.get('services',[])))


def validate_property_output(value, requested, evidence):
    expected = [scope_key(PropertyRequest.model_validate(r)) for r in requested]
    actual = [scope_key(a) for a in value.property_assessments]
    if len(expected) != len(set(expected)) or sorted(actual) != sorted(expected):
        raise ValueError('Return exactly one assessment for each requested property and host/service scope')
    by_id={e['evidence_id']:e for e in evidence}
    for assessment in value.property_assessments:
        if not set(assessment.evidence_ids) <= set(by_id):
            raise ValueError('Unknown property evidence citation')
        cited=[by_id[i] for i in assessment.evidence_ids]
        if any(not evidence_scope(e,assessment) for e in cited):
            raise ValueError('Property citation does not match the requested IP, service or evidence type')
        if assessment.result!='unknown' and not any(evidence_scope(e,assessment,True) for e in cited):
            raise ValueError('A definite property result requires relevant authentication evidence')

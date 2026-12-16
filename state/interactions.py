"""Optional shared synthesis contract for evaluated, source-grounded interactions."""
import ipaddress
from typing import Literal
from pydantic import BaseModel,ConfigDict,Field,field_validator,model_validator
from state.findings import Incident


class SupportedInteraction(BaseModel):
    model_config=ConfigDict(extra='forbid')
    hostname:str=Field(min_length=1)
    destination_ip:str=Field(min_length=1)
    user_id:str=Field(min_length=1)
    path:str=Field(min_length=1)
    log_evidence_id:str=Field(min_length=1)
    evidence_ids:list[str]=Field(min_length=1)

    @field_validator('destination_ip')
    @classmethod
    def address(cls,value):return str(ipaddress.ip_address(value))


class GroundedIncident(Incident):
    # Required, not an optional/default property: preserves the existing strict
    # provider JSON-schema conventions. Legacy Incident is unchanged.
    interactions:list[SupportedInteraction]

    @model_validator(mode='after')
    def consistent_associations(self):
        if self.correlated!=bool(self.interactions):
            raise ValueError('Positive correlation needs interactions; negative correlation has none')
        return self


class EvidenceAwareIncident(GroundedIncident):
    association_answer:Literal['supported_positive','supported_negative','insufficient_evidence']
    association_reason:str=Field(min_length=1)

    @model_validator(mode='after')
    def separate_association_certainty(self):
        if self.correlated!=(self.association_answer=='supported_positive'):
            raise ValueError('Compatibility correlation must agree with the association answer')
        return self


CONTRACT='grounded_incident_v1'
NOTICE='''Activity detection does NOT require all three domains. EACH positive
interaction needs relevant email/receiver, log and ip identity support; the IP
verdict need not be malicious. Link evidence_ids must be unique supplied IDs
from email/log/ip, include a log-domain log_evidence_id, and occur in incident
evidence_ids. Include all link citations there. Interactions contain supported
associations only, not standalone events or rejected candidates. Negative
correlation has interactions=[]. Keep independent activity in summary/evidence.
Verify original records; peer opinions are not independent observations.
Associations do not establish causation or compromise. No answers are supplied.'''
PROPOSAL_INSTRUCTIONS='''Cite source-supported interactions when asserting correlation;
heuristic relationship IDs are optional and must exist if supplied.'''

UNCERTAINTY_CONTRACT='evidence_aware_incident_v1'
UNCERTAINTY_NOTICE='''State association_answer and source-based association_reason
independently of activity: supported_positive, supported_negative or
insufficient_evidence. Unknown activity permits definite association; known
activity permits uncertain association. Check originals before copying specialist
uncertainty. Positive requires correlated=true and supported interactions.
Negative and insufficient use false and []; insufficient is neither a negative
nor an execution failure. Preserve activity and disclose coverage.'''


class InteractionValidationError(ValueError):
    def __init__(self,message,**details):
        super().__init__(message);self.details=details


def validate_interactions(finding,records):
    available={r['evidence_id']:r for r in records}
    if finding.correlated != bool(finding.interactions):
        raise ValueError('Positive correlation requires supported interactions; negative correlation has none')
    for index,link in enumerate(finding.interactions):
        cited=set(link.evidence_ids)
        if len(cited)!=len(link.evidence_ids) or not cited<=set(available) or not cited<=set(finding.evidence_ids):
            raise InteractionValidationError('Interaction citations must be unique supplied evidence, also cited by the incident',
                interaction=index,unknown_ids=sorted(cited-set(available)),missing_incident_ids=sorted(cited-set(finding.evidence_ids)),
                duplicate_ids=sorted({i for i in link.evidence_ids if link.evidence_ids.count(i)>1}))
        if link.log_evidence_id not in cited or available[link.log_evidence_id]['domain']!='log':
            raise InteractionValidationError('log_evidence_id must identify a cited log observation',
                interaction=index,invalid_log_evidence_id=link.log_evidence_id,required_domain='log')
        if {available[e]['domain'] for e in cited}!={'email','log','ip'}:
            raise InteractionValidationError('This controlled interaction contract requires source support from all three domains',
                interaction=index,cited_domains=sorted({available[e]['domain'] for e in cited}),
                missing_domains=sorted({'email','log','ip'}-{available[e]['domain'] for e in cited}))

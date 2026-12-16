"""Prospective synthesis wire contract; legacy incidents retain their meaning."""
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from state.findings import Finding
from state.interactions import EvidenceAwareIncident, InteractionValidationError, SupportedInteraction

VERSION = 'association_assessment_v2'
NOTICE = '''State association_answer once: supported_positive, supported_negative,
or insufficient_evidence, independently of activity. Positive requires at least
one supported interaction; negative and insufficient require interactions=[].
For each link, cite email_evidence_ids, log_evidence_ids and ip_evidence_ids
from those original domains. EACH link's email citations must include its To
recipient/account record, solicitation/URL body record, and separate receiver
observation with its clock interval. Cite them on that link even if another link
or the incident already cites them. EACH link's network citations must include
every applicable alias edge and final binding/translation needed for a coherent
event-time endpoint, including repeated consistent records when required by
TASK POLICY. Compare resolved destination address AND required destination port
to the exact execution; a shared IP alone is not enough. Do not confuse the URL's
service port with a translated observed destination port. The FIRST log ID
identifies the linked event; later log IDs are support. For a negative or unknown
answer, explain the failed or unresolved necessary condition using source facts;
do not substitute malicious activity for an association proof.
These lists are citations, not proof by themselves. evidence_ids at
the top level supports independent activity; do not repeat link citations there.
The pipeline derives the compatibility boolean and aggregate evidence union
solely from your explicit answer and citations. It never chooses citations,
invents a link, turns uncertainty negative or corrects a semantic answer.
Do not output correlated or relationship_ids. Peer opinions are not independent
observations. Missing citations in your answer do not mean records were withheld.
Preserve genuinely unresolved evidence; apply the system's bounded target rules.'''


class AssessmentInteraction(BaseModel):
    model_config = ConfigDict(extra='forbid')
    hostname: str = Field(min_length=1)
    destination_ip: str = Field(min_length=1)
    user_id: str = Field(min_length=1)
    path: str = Field(min_length=1)
    email_evidence_ids: list[str] = Field(min_length=1)
    log_evidence_ids: list[str] = Field(min_length=1)
    ip_evidence_ids: list[str] = Field(min_length=1)


class AssociationAssessment(Finding):
    association_answer: Literal['supported_positive', 'supported_negative', 'insufficient_evidence']
    association_reason: str = Field(min_length=1)
    correlation_confidence: float = Field(ge=0, le=1)
    interactions: list[AssessmentInteraction]
    hypotheses: list[str]

    @model_validator(mode='after')
    def answer_has_witnesses(self):
        if (self.association_answer == 'supported_positive') != bool(self.interactions):
            raise ValueError('supported_positive requires interactions; supported_negative and insufficient_evidence require []')
        return self


def policy():
    return {'version': VERSION, 'canonical_contract': 'evidence_aware_incident_v1',
            'decision': 'correlated = (explicit association_answer == supported_positive)',
            'citations': 'Typed source citations validated before flattening; aggregate evidence is the union of explicitly cited IDs only.',
            'relationships': 'No heuristic relationship ID required or inferred; compatibility relationship_ids is [].',
            'link_witness_guidance': 'Recipient, solicitation/URL, separate receiver, exact execution and complete applicable identity chain per link; role diagnostics never repair or decide semantic truth.',
            'no_semantic_repair': True, 'historical_migration': False}


def to_incident(assessment, records):
    """Lossless declared projection of explicit claims; no truth/policy lookup."""
    available = {r['evidence_id']: r for r in records}
    if len(available) != len(records):
        raise ValueError('Ambiguous supplied evidence IDs')
    def citations(ids, domain=None, interaction=None):
        unknown = sorted(set(ids) - available.keys())
        duplicates = sorted({i for i in ids if ids.count(i) > 1})
        wrong = sorted(i for i in ids if i in available and domain and available[i]['domain'] != domain)
        if unknown or duplicates or wrong:
            raise InteractionValidationError('Citations must be unique supplied IDs from their declared domain',
                interaction=interaction, required_domain=domain, unknown_ids=unknown,
                duplicate_ids=duplicates, wrong_domain_ids=wrong)
    citations(assessment.evidence_ids)
    links = []
    for index, link in enumerate(assessment.interactions):
        citations(link.email_evidence_ids, 'email', index)
        citations(link.log_evidence_ids, 'log', index)
        citations(link.ip_evidence_ids, 'ip', index)
        value = link.model_dump(exclude={'email_evidence_ids', 'log_evidence_ids', 'ip_evidence_ids'})
        value['log_evidence_id'] = link.log_evidence_ids[0]
        value['evidence_ids'] = link.email_evidence_ids + link.log_evidence_ids + link.ip_evidence_ids
        links.append(SupportedInteraction.model_validate(value).model_dump())
    value = assessment.model_dump(exclude={'interactions'})
    value.update(correlated=assessment.association_answer == 'supported_positive',
                 evidence_ids=sorted(set(assessment.evidence_ids).union(*(set(l['evidence_ids']) for l in links))),
                 relationship_ids=[], interactions=links)
    return EvidenceAwareIncident.model_validate(value)

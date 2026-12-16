"""Private evaluation labels, never model inputs or detector verdicts.

Truth and answerability are separate: a known simulated world fact can be
unanswerable from the supplied observations. Neither is execution success.
"""
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

ONTOLOGY_VERSION = 'evidence_targets_v1'
ENDPOINTS = ('threat_activity', 'threat_association', 'causation', 'vulnerability_applicability')
TruthState = Literal['supported_positive', 'supported_negative', 'insufficient_evidence', 'out_of_scope']


class EndpointLabel(BaseModel):
    model_config = ConfigDict(extra='forbid')
    truth: TruthState
    answerability: Literal['answerable', 'unanswerable', 'out_of_scope']
    reason: str = Field(min_length=1)
    policy: str = Field(min_length=1)

    @model_validator(mode='after')
    def coherent(self):
        if (self.truth == 'out_of_scope') != (self.answerability == 'out_of_scope'):
            raise ValueError('Out-of-scope truth and answerability must agree')
        if self.truth == 'insufficient_evidence' and self.answerability != 'unanswerable':
            raise ValueError('Insufficient evidence is not answerable')
        return self

    @property
    def observable_target(self):
        if self.answerability == 'unanswerable':
            return 'insufficient_evidence'
        return self.truth


class EvaluationLabels(BaseModel):
    model_config = ConfigDict(extra='forbid')
    version: Literal['evidence_targets_v1'] = ONTOLOGY_VERSION
    endpoints: dict[str, EndpointLabel]
    source_availability: dict[str, Literal['complete', 'partial', 'unavailable', 'unknown']]

    @model_validator(mode='after')
    def complete_contract(self):
        if set(self.endpoints) != set(ENDPOINTS):
            raise ValueError('Every named endpoint needs a label, including excluded endpoints')
        if set(self.source_availability) != {'email', 'log', 'ip'}:
            raise ValueError('Source availability is recorded separately for each domain')
        return self


def binary_label(value, *, reason, policy):
    """An absent ground truth is insufficient, never a supported negative."""
    return EndpointLabel(truth=('supported_positive' if value else 'supported_negative')
                         if isinstance(value, bool) else 'insufficient_evidence',
                         answerability='answerable' if isinstance(value, bool) else 'unanswerable',
                         reason=reason, policy=policy)


def controlled_labels(scenario, prepared):
    """Explicit compatibility adapter for the existing complete schema-6 task.

    This preserves its closed, simulated policy rather than claiming that its
    boolean negatives establish absence of campaigns, causation or host risk.
    Uncertain/new protocols must supply their own independently reviewed labels.
    """
    if scenario.get('schema_version') != 6:
        raise ValueError('The complete-fixture adapter is only defined for schema 6')
    states = {d: prepared.get(d, {}).get('structured_data', {}).get('status', 'unknown')
              for d in ('email', 'log', 'ip')}
    if any(s != 'complete' for s in states.values()):
        raise ValueError('Incomplete observations require explicit truth/answerability labels')
    excluded = dict(truth='out_of_scope', answerability='out_of_scope',
                    reason='This protocol provides no independent ground truth for this endpoint.',
                    policy='schema6_complete_fixture_compatibility')
    return EvaluationLabels(source_availability=states, endpoints={
        'threat_activity': binary_label(scenario.get('ground_truth_malicious'),
            reason='Policy-defined threat activity in this complete simulated session; not successful compromise.',
            policy='schema6_complete_fixture_compatibility'),
        'threat_association': binary_label(scenario.get('ground_truth_correlated'),
            reason='Supported same-victim threat interaction within the fixture policy; negative is scoped to this session/link.',
            policy='schema6_complete_fixture_compatibility'),
        'causation': EndpointLabel(**excluded), 'vulnerability_applicability': EndpointLabel(**excluded)})


class EvaluationDecision(BaseModel):
    model_config = ConfigDict(extra='forbid')
    prediction: Literal['supported_positive', 'supported_negative', 'insufficient_evidence', 'out_of_scope'] | None
    execution: Literal['complete', 'partial', 'error', 'not_requested']

    @model_validator(mode='after')
    def no_failed_answers(self):
        if self.execution in ('error', 'not_requested') and self.prediction is not None:
            raise ValueError('Failed/not-requested execution cannot supply an answer')
        return self


def legacy_decision(value):
    # Older contracts cannot distinguish intentional abstention from failure.
    # Missing legacy results therefore never receive uncertainty credit.
    if not isinstance(value, bool):
        return EvaluationDecision(prediction=None, execution='error')
    return EvaluationDecision(prediction='supported_positive' if value else 'supported_negative', execution='complete')

"""Identical scenario state for independent and communicating workflows."""
from typing import Any, TypedDict


class InvestigationState(TypedDict, total=False):
    raw_inputs: dict[str, str]
    domain_history: dict[str, list[dict[str, Any]]]
    prepared_inputs: dict[str, dict[str, Any]]
    assessment_context: dict[str, Any]
    structured_interactions: bool
    association_uncertainty: bool
    output_contract: str
    synthesis_wire_contract: str
    link_witness_diagnostics: dict[str, Any]
    observation_origins: dict[str,list[str]]
    email_reports: list[dict[str, Any]]
    log_reports: list[dict[str, Any]]
    ip_reports: list[dict[str, Any]]
    property_assessments: list[dict[str, Any]]
    communication_enabled: bool
    communication_protocol: dict[str,Any]
    revision_control_policy: str
    revision_completion: dict[str, str]
    specialist_passes: list[dict[str, Any]]
    inquiries: list[dict[str, Any]]
    swarm_trace: list[str]
    iteration_count: int
    max_iterations: int
    max_inquiries: int
    investigation_budget: dict[str, Any]
    investigation_completion: dict[str, Any]
    require_complete_evidence: bool
    evidence_access_preflight: dict[str, Any]
    advice_profile: str
    advice_events: list[dict[str,Any]]
    primary_findings: dict[str,dict[str,Any]]
    incident: dict[str, Any]
    threat_narrative: str
    correlation_confidence: float
    actionable_recommendations: list[str]
    relationships: list[dict[str, Any]]
    investigation_limits: list[str]
    unresolved_inquiries: list[dict[str, Any]]
    omitted_evidence_ids: list[str]
    token_usage: dict[str, Any]

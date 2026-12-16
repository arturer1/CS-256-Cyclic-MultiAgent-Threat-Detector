"""Decisions are scored only from validated contracts; failures are not negatives."""
from state.findings import Finding, Incident


def available_incident(state):
    if state.get('evidence_access',{}).get('passed') is False:
        raise ValueError('Incident used altered or omitted frozen public evidence')
    schema=Incident
    if state.get('output_contract')=='grounded_incident_v1':
        from state.interactions import GroundedIncident
        schema=GroundedIncident
    elif state.get('output_contract')=='evidence_aware_incident_v1':
        from state.interactions import EvidenceAwareIncident
        schema=EvidenceAwareIncident
    incident = schema.model_validate(state.get("incident"))
    if incident.status == "unavailable":raise ValueError('Unscorable: unavailable incident')
    return incident


def validated_incident(state):
    incident=available_incident(state)
    if incident.verdict=='unknown':raise ValueError('Unscorable: unknown activity verdict')
    return incident


def parse_final_decision(state):
    return validated_incident(state).verdict=='malicious'


def parse_detection_decision(state):
    reports = [r for d in ("email", "log", "ip") for r in state.get(d + "_reports", [])]
    if not reports:
        return validated_incident(state).verdict == "malicious"  # legacy API
    findings = [Finding.model_validate(r["finding"]) for r in reports]
    # A supported independent detection survives missing/unavailable peer sources.
    if any(f.status != "unavailable" and f.verdict == "malicious" for f in findings):
        return True
    if any(f.status == "unavailable" or f.verdict == "unknown" for f in findings):
        raise ValueError("Unscorable detection: at least one source is unavailable/unknown")
    return False  # suspicious is not a confirmed detection; reported separately


def parse_correlation_decision(state, confidence_field=None):
    if state.get('output_contract')=='evidence_aware_incident_v1':
        incident=available_incident(state)
        if incident.association_answer=='insufficient_evidence':return None
        return incident.association_answer=='supported_positive'
    return validated_incident(state).correlated

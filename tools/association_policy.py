"""Public target definition and three-valued reference logic, never case answers.

The detector receives definition() only. The reference functions combine supplied
truth states for offline alignment tests; they do not parse or score observations.
"""
VERSION='observed_credential_threat_link_v1'


def definition():
    return {
        'version':VERSION,
        'target':'Credential-threat link only, not generic association or approval/execution. Require an external email soliciting work authentication disclosure; routine mail and assessment approvals fail this gate. Unrecognized/unavailable content is unknown.',
        'candidate_requirements':'HTTP submission of a protected field outside TASK POLICY receiver allowlist; matching recipient/account and URL path; whole receiver interval in [execution-3600s, execution], inclusive; matching destination identity (port only when TASK POLICY requires it). SQL column text is not a submitted field.',
        'per_candidate':'Any known false requirement excludes a candidate despite other unknowns. All true supports it; otherwise unresolved.',
        'over_candidates':'Any supported candidate => supported_positive. Otherwise all candidates excluded with complete relevant coverage => supported_negative; unresolved viable candidate or unavailable log coverage => insufficient_evidence. A false email gate excludes the target despite other missing sources.',
        'identity':'Apply TASK POLICY hostname/event-time and alias/translation/port rules. Historical or other-host rows are not current conflicts; never select the last row blindly.',
        'activity':'Independent: exact approved assessments are permitted; out-of-scope actions may be malicious without this link. Routine access does not universally require approval.',
        'citations':'Own missing citations are not withheld observations. Reinspect sources; never fabricate. Join facts, not equal evidence ID strings.',
        'coverage':'Only this bounded replay. Missing/partial sources are not empty complete sets. Preserve uncertainty and out-of-scope handling.'
    }


def conjunction(conditions):
    values=list(conditions)
    if not values or any(v is not None and type(v) is not bool for v in values):
        raise ValueError('Nonempty boolean/unknown conditions required')
    return False if False in values else None if None in values else True


def association_answer(email_request,candidates,*,coverage_complete):
    if email_request is not None and type(email_request) is not bool or type(coverage_complete) is not bool:
        raise ValueError('Explicit boolean/unknown email and boolean coverage required')
    values=[conjunction((email_request,state)) for state in candidates]
    if email_request is False:
        return 'supported_negative'
    if True in values:
        return 'supported_positive'
    if None in values or not coverage_complete:
        return 'insufficient_evidence'
    return 'supported_negative'

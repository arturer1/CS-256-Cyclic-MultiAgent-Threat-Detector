"""Typed observed outcomes; none of these establish successful compromise."""
import json
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field

VERSION = 'controlled_outcomes_v1'


class ObservedOutcome(BaseModel):
    model_config = ConfigDict(extra='forbid')
    kind: Literal['credential_disclosure_request', 'secret_submission_attempt',
                  'authorized_probe', 'unauthorized_probe_attempt', 'unauthorized_action_attempt',
                  'authorized_request', 'unauthorized_request_attempt',
                  'routine_document_access', 'service_exposure']
    result: Literal['blocked', 'success', 'unknown', 'not_applicable']
    domain: Literal['email', 'log', 'ip']
    evidence_ids: list[str] = Field(min_length=1)
    scope: str = Field(min_length=1)
    compromise: Literal['not_assessed'] = 'not_assessed'


def controlled_outcomes(scenario, prepared):
    """Describe existing schema-6 observations; unsupported protocols fail closed.

    Approval trust and the existing annotation policy are explicitly inherited,
    not independently established by this compatibility adapter.
    """
    if scenario.get('schema_version') != 6:
        raise ValueError('Typed controlled outcomes require schema 6')
    if any(prepared.get(d, {}).get('structured_data', {}).get('status') != 'complete'
           for d in ('email','log','ip')):
        raise ValueError('Incomplete sources need a reviewed outcome adapter')
    result = []
    if scenario['ground_truth_rationale']['rule'] == 'credential_interaction':
        result.append(ObservedOutcome(kind='credential_disclosure_request', result='not_applicable', domain='email',
            evidence_ids=[e['evidence_id'] for e in prepared['email']['evidence']],
            scope='Simulated email requests work authentication material; intent/outcome is not successful compromise.'))
    for item in prepared['log']['evidence']:
        raw = json.loads(item['raw_entry'])
        action = raw.get('action')
        if action == 'blocked_secret_submission':
            kind = 'secret_submission_attempt'
        elif action == 'sql_injection_probe':
            if scenario['ground_truth_rationale']['rule'] != 'authorization_scope':
                raise ValueError('Probe authorization requires a reviewed scope annotation')
            kind = 'unauthorized_probe_attempt' if scenario['ground_truth_malicious'] else 'authorized_probe'
        elif action == 'document_fetch':
            kind = 'routine_document_access'
        else:
            raise ValueError('Unsupported log action; do not inherit a threat outcome')
        outcome = raw.get('outcome','unknown')
        if outcome not in ('blocked','success','unknown'):
            raise ValueError('Unsupported observed result')
        result.append(ObservedOutcome(kind=kind, result=outcome, domain='log', evidence_ids=[item['evidence_id']],
            scope='Observed action/result under the complete synthetic session policy; no successful exploitation or compromise assertion.'))
    for item in prepared['ip']['evidence']:
        result.append(ObservedOutcome(kind='service_exposure', result='not_applicable', domain='ip',
            evidence_ids=[item['evidence_id']],
            scope='Synthetic HTTPS availability/name binding only; not vulnerability applicability, host safety or compromise.'))
    return {'version':VERSION,'review_basis':'Existing simulated fixture policy; independent annotation review pending.',
            'outcomes':[o.model_dump() for o in result]}


def outcome_metrics(rows):
    from tools.architecture_metrics import endpoint
    kinds = sorted({o['kind'] for r in rows for o in r['security_outcomes']['outcomes']})
    versions = sorted({r['security_outcomes']['version'] for r in rows})
    return {'versions':versions,'unit':'case membership in an observed-outcome stratum; strata may overlap and must not be summed as independent cases',
            'by_outcome':{kind:{'cases':len(group),
                'detection':endpoint(group,'final_detected','ground_truth_malicious'),
                'association':endpoint(group,'correlated','ground_truth_correlated')}
                for kind in kinds for group in [[r for r in rows if any(o['kind']==kind for o in r['security_outcomes']['outcomes'])]]},
            'excluded_inferences':['successful compromise','causation','host safety','CVE applicability'],
            'interpretation':'Accuracy within an outcome stratum is not a separately measured detector for that outcome. Service exposure is not threat ground truth.'}

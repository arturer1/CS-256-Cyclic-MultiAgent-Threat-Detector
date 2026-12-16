"""Deterministic reference over public evidence only; never reads expected labels."""
import json
from state.ip_properties import PropertyAssessment, scope_key, evidence_scope


def reference_assessment(request, evidence):
    scope=dict(zip(('property_id','target','port','transport'),scope_key(request)))
    matching=[e for e in evidence if e.get('role')=='protocol_observation' and evidence_scope(e,request)]
    values=set();incomplete=False
    for item in matching:
        data=json.loads(item['raw_entry'])
        value=data.get('anonymous_login_allowed');code=str(data.get('response',''))[:3]
        if data.get('status')=='complete' and type(value) is bool and code==('230' if value else '530'):
            values.add('allowed' if value else 'denied')
        else:incomplete=True
    answer=next(iter(values)) if len(values)==1 and not incomplete else 'unknown'
    reason=('Matching complete protocol observations agree.' if answer!='unknown' else
            'Authentication evidence is missing, incomplete or conflicting for this exact host/service.')
    ids=[e['evidence_id'] for e in matching]
    if not ids:ids=[e['evidence_id'] for e in evidence if evidence_scope(e,request)]
    return PropertyAssessment(**scope,result=answer,explanation=reason,evidence_ids=ids).model_dump()

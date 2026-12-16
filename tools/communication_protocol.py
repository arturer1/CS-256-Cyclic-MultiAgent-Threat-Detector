"""Observable contract for the bounded, frozen-evidence peer protocol."""
from collections import Counter

VERSION='frozen_entity_observation_v2'
CONTROLLED_REVIEW_VERSION='one_source_review_v2'
DEFINITION={
    'version':VERSION,
    'candidate_policy':'Sorted exact IP addresses and URL hostnames extracted from source evidence; no model-selected questions.',
    'query_type':'observe_entity',
    'answer_policy':'Exact occurrence lookup plus explicitly scoped source-wide primary finding. Native network replies also carry the complete unchanged frozen identity source, including historical, conflicting and intermediate alias records; context is not a resolved path or association decision.',
    'new_source_acquisition':False,
    'controlled_review_policy':'Complete available primary analyses, answer pending queries from unchanged primaries, then one review per available source.',
    'limits':'Default 26 inquiries and 12 graph iterations, covering current finite-corpus enumeration; explicit smaller limits preserve stops/omissions. Inference calls are not equal computation.',
    'claim_scope':'Bounded scripted evidence sharing and peer-informed revision; not arbitrary autonomous investigation or acquisition.'}

IDENTITY_CONTEXT_SCOPE='Complete frozen native identity source, not an applicable path, endpoint decision or independent corroboration. Determine time/port/alias applicability from these original records.'


def identity_context(report):
    """Return original network context only; never select a gold/applicable path."""
    data=report.get('structured_data',{})
    from tools.generalization_dataset import protocol, FORMATS
    if data.get('assessment_context')!=protocol() or data.get('source_format') not in FORMATS:
        return []
    return [e for e in report.get('evidence',[]) if e.get('domain')=='ip']


def trace_summary(row):
    result=row.get('result') or {}
    inquiries=result.get('inquiries',[])
    findings=[]
    for query in inquiries:
        source=query.get('source_agent','').removesuffix('_node')
        target=query.get('target_agent','').removesuffix('_node')
        if source not in ('email','log','ip') or target not in ('email','log','ip') or source==target:
            findings.append('invalid source/target');continue
        own=(result.get(source+'_reports') or [{}])[-1]
        peer=(result.get(target+'_reports') or [{}])[-1]
        entities={v for e in own.get('evidence',[]) for v in e.get('entities',[])}
        if query.get('question_type')!='observe_entity' or query.get('ioc_value') not in entities:
            findings.append('query not grounded in supported source entities')
        expected={e['evidence_id'] for e in peer.get('evidence',[]) if query.get('ioc_value') in e.get('entities',[])}
        if query.get('status')=='resolved':
            if set(query.get('evidence_ids',[]))!=expected or query.get('answer')!=('observed' if expected else 'not_found'):
                findings.append('answer differs from frozen target occurrence')
            if query.get('finding_scope')!='Source-wide assessment; entity occurrence alone is not malicious':
                findings.append('source-wide assessment scope missing')
            context=identity_context(peer) if target=='ip' else []
            context_ids={e['evidence_id'] for e in context}
            if context_ids:
                payload={e['evidence_id']:e for e in query.get('evidence',[])}
                if (set(query.get('context_evidence_ids',[]))!=context_ids or
                    query.get('context_scope')!=IDENTITY_CONTEXT_SCOPE or
                    any(payload.get(e['evidence_id'])!=e for e in context)):
                    findings.append('native identity context missing or altered')
            elif query.get('context_evidence_ids'):
                findings.append('unscoped identity context')
        elif query.get('status')=='unavailable':
            if peer.get('finding',{}).get('status')!='unavailable' or query.get('evidence_ids'):
                findings.append('unsupported unavailable answer')
        elif query.get('status')!='pending':findings.append('unknown query state')
    keys=[(q.get('source_agent'),q.get('target_agent'),q.get('ioc_value'),q.get('question_type')) for q in inquiries]
    if len(keys)!=len(set(keys)):findings.append('duplicate query identities')
    recorded=result.get('communication_protocol',{}).get('version')==VERSION
    if not recorded:findings.append('protocol version not recorded')
    if not result.get('communication_enabled',False) and inquiries:findings.append('disabled communication has queries')
    return {'version':VERSION,'recorded':recorded,'passed':not findings,'findings':findings,
        'inquiries':len(inquiries),'states':dict(Counter(q.get('status','unknown') for q in inquiries)),
        'question_types':dict(Counter(q.get('question_type','unknown') for q in inquiries)),
        'scope':DEFINITION['claim_scope'],'new_source_acquisition':False}

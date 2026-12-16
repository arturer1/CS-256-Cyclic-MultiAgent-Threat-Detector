"""Lossless peer-assessment deduplication; inquiry answers stay individually visible."""
import copy
import hashlib
import json
from collections import Counter


def compact_findings(findings):
    """Intern repeated long assessment prose without dropping a field or fact."""
    counts=Counter(f.get('summary','') for f in findings)
    repeated={s for s,n in counts.items() if n>1 and len(s)>160}
    if not repeated:return {'findings':copy.deepcopy(findings)}
    texts={};packed=[]
    for original in findings:
        finding=copy.deepcopy(original)
        if finding.get('summary') in repeated:
            identifier=hashlib.sha256(finding['summary'].encode()).hexdigest()
            texts.setdefault(identifier,finding.pop('summary'))
            finding['summary_ref']=identifier
        packed.append(finding)
    return {'findings':packed,'assessment_texts':texts,
            'assessment_text_format':'summary_ref replaces only repeated summary text: look up that exact key in assessment_texts. All other assessment fields and source records are unchanged.'}


def compact_peer_context(peers):
    answers=[];assessments={}
    for peer in peers:
        answer={k:copy.deepcopy(v) for k,v in peer.items() if k not in ('evidence','finding','property_assessments','property_scope_notice','context_evidence_ids','context_scope')}
        if 'finding' in peer or 'property_assessments' in peer:
            source={k:copy.deepcopy(peer[k]) for k in ('target_agent','finding','finding_scope','property_assessments','property_scope_notice','context_evidence_ids','context_scope') if k in peer}
            identifier=hashlib.sha256(json.dumps(source,sort_keys=True,ensure_ascii=False).encode()).hexdigest()[:20]
            assessments.setdefault(identifier,{'assessment_id':identifier,**source})
            answer['assessment_id']=identifier
        answers.append(answer)
    return {'peer_answers':answers,'peer_source_assessments':list(assessments.values())}

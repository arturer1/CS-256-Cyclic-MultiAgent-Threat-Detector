"""Private evaluation of heuristic proposals against canonical interaction support."""
from collections import defaultdict
from tools.evidence import relationships

VERSION='cooccurrence_coverage_v1'
VALIDATION_POLICY='grounded_interactions_without_required_cooccurrences_v1'
DEFINITION={
    'version':VERSION,
    'entities':'Valid IPv4 literals and normalized hosts extracted from HTTP/HTTPS URLs (a URL host can itself be an IP literal); no bare-hostname, user, IPv6 or alias-resolution completeness claim.',
    'proposals':'Cross-domain shared extracted entity; two known timestamps must differ by at most 3600 seconds. Unknown timestamps are admitted as unknown temporal support.',
    'temporal_limit':'Record timestamps, including untrusted sender dates, are heuristic cues. They do not replace authoritative receiver/binding/session time in the interaction policy.',
    'meaning':'Co-occurrence candidates, never causal or task-association truth. Grounded interactions need no heuristic proposal ID; any proposal IDs supplied must still exist.'}


def case_metrics(bundle,annotation):
    records=list({e['evidence_id']:e for part in bundle.values() for e in part['evidence']}.values())
    index={e['evidence_id']:e for e in records};proposals=relationships(records)
    if set(index)!=set(annotation['available_evidence_ids']):raise ValueError('Proposal reference and annotation source IDs differ')
    known=annotation.get('answerability')!='unanswerable'
    links=annotation['links'] if known else []
    supports=[set(link['evidence_ids']) for link in links]
    if any(not ids<=set(index) for ids in supports):raise ValueError('Canonical support is outside supplied sources')
    log_candidates={eid for p in proposals for eid in p['evidence_ids'] if index[eid]['domain']=='log'}
    gold_logs={link['log_evidence_id'] for link in links}
    compatible=sum(any(set(p['evidence_ids'])<=support for support in supports) for p in proposals) if known else None
    paths=0;missing_anchors=0
    for link,support in zip(links,supports):
        host=link['hostname'].casefold().rstrip('.')
        anchors={eid for eid in support if index[eid]['domain']=='email' and
                 host in {value.casefold().rstrip('.') for value in index[eid]['entities']}}
        if not anchors:missing_anchors+=1
        graph=defaultdict(set)
        for p in proposals:
            a,b=p['evidence_ids']
            if {a,b}<=support:graph[a].add(b);graph[b].add(a)
        reached=set(anchors);pending=list(anchors)
        while pending:
            current=pending.pop()
            for target in graph[current]-reached:reached.add(target);pending.append(target)
        paths+=link['log_evidence_id'] in reached
    return {'known_graph_truth':known,'gold_interactions':len(links) if known else None,
        'proposals':len(proposals),'proposed_log_events':len(log_candidates),
        'gold_log_events':len(gold_logs) if known else None,
        'covered_gold_log_events':len(gold_logs&log_candidates) if known else None,
        'log_event_candidates_outside_gold':len(log_candidates-gold_logs) if known else None,
        'canonical_support_compatible_pairs':compatible,
        'pairs_outside_canonical_support':len(proposals)-compatible if known else None,
        'email_to_log_paths_within_canonical_support':paths if known else None,
        'gold_interactions_without_extracted_email_host_anchor':missing_anchors if known else None,
        'positive_graph_with_no_proposals':bool(links) and not proposals if known else None}


def summarize(rows):
    known=[r for r in rows if r['known_graph_truth']]
    negative=[r for r in known if r['gold_interactions']==0]
    total=lambda key:sum(r[key] for r in known)
    pct=lambda a,b:100*a/b if b else None
    gold=total('gold_interactions');logs=total('gold_log_events');proposed=total('proposed_log_events')
    return {'cases':len(rows),'known_graph_cases':len(known),'unknown_graph_cases':len(rows)-len(known),
        'proposals_all_cases':sum(r['proposals'] for r in rows),'gold_interactions':gold,
        'gold_log_event_candidate_recall_percent':pct(total('covered_gold_log_events'),logs),
        'log_event_candidate_relevance_precision_percent':pct(total('covered_gold_log_events'),proposed),
        'candidate_log_events_outside_gold':total('log_event_candidates_outside_gold'),
        'canonical_support_compatible_pairs':total('canonical_support_compatible_pairs'),
        'pairs_outside_canonical_support':total('pairs_outside_canonical_support'),
        'email_to_log_canonical_path_coverage_percent':pct(total('email_to_log_paths_within_canonical_support'),gold),
        'gold_interactions_without_email_host_anchor':total('gold_interactions_without_extracted_email_host_anchor'),
        'positive_graphs_without_proposals':sum(r['positive_graph_with_no_proposals'] for r in known),
        'known_negative_cases':len(negative),'known_negative_cases_with_proposals':sum(r['proposals']>0 for r in negative),
        'known_negative_candidate_case_rate_percent':pct(sum(r['proposals']>0 for r in negative),len(negative))}


def coverage(cases,bundles,truth):
    if set(bundles)!={c['scenario_id'] for c in cases}:raise ValueError('Proposal coverage requires every selected frozen case')
    rows=[]
    for case in cases:
        sid=case['scenario_id']
        rows.append({'scenario_id':sid,'family_id':case['family_id'],'split':case['split'],
            **case_metrics(bundles[sid],truth['cases'][sid])})
    return {'version':VERSION,'definition':DEFINITION,'summary':summarize(rows),
        'by_split':{split:summarize([r for r in rows if r['split']==split]) for split in sorted({r['split'] for r in rows})},
        'cases':rows,
        'scope':'Private annotation-relative engineering diagnostics. Log-event recall is a permissive candidate-coverage measure, not correct same-victim linkage. Path coverage uses only published canonical support; alternative valid support can be missed. Pairs outside that support are not assertions that co-occurrence itself is false. Unknown graphs are excluded from relevance/coverage truth denominators, never treated as negatives. Formal synthetic annotations/separate executable checks, not human review, detector performance, causal evidence or independent incident samples.'}

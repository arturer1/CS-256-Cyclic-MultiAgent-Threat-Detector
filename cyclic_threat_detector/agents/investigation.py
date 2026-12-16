"""Bounded peer investigation over source evidence, with incremental revision."""
import hashlib
from tools.analysis_engine import analyze
from tools.token_tracker import aggregate_token_usage
from tools.investigation_budget import DEFAULT_MAX_INQUIRIES

DOMAINS = ("email", "log", "ip")


def peer_signature(inquiries, domain):
    return sorted(q["inquiry_id"] for q in inquiries if q["source_agent"] == domain + "_node" and q["status"] != "pending")


def investigate(state, domain):
    reports = {d: list(state.get(d + "_reports", [])) for d in DOMAINS}
    inquiries = [dict(q) for q in state.get("inquiries", [])]
    trace = list(state.get("swarm_trace", []))
    usage = state.get("token_usage") or {}
    raw = state.get("raw_inputs", {})
    communicate = state.get("communication_enabled", True)
    advice_events=list(state.get('advice_events',[]));primary_findings=dict(state.get('primary_findings',{}))
    profile=state.get('advice_profile','none')
    primary_complete = all(not raw.get(d) or reports[d] for d in DOMAINS)
    own = reports[domain][-1] if reports[domain] else None
    peers = [q for q in inquiries if communicate and primary_complete and q["source_agent"] == domain + "_node" and q["status"] != "pending"]
    answering_phase = primary_complete and any(q["status"] == "pending" for q in inquiries)
    if raw.get(domain) and (own is None or (not answering_phase and own.get("consumed_inquiries", []) != peer_signature(inquiries, domain))):
        # Prepared source observations are shared by paired evaluations. Revisions
        # reuse them and cannot trigger new DNS, retrieval, scanning or CVE calls.
        prepared = own or state.get("prepared_inputs", {}).get(domain)
        is_primary=own is None
        own = analyze(domain, raw[domain], peers, prepared,
                      history=state.get("domain_history", {}).get(domain, []),
                      require_complete_evidence=state.get('require_complete_evidence',False))
        if is_primary:
            from tools.advice_stress import primary
            own,snapshot=primary(profile,domain,own)
            primary_findings[domain]=snapshot;advice_events.append(snapshot)
        reports[domain] = [own]
        usage = aggregate_token_usage(usage, own["token_usage"])
        trace.append(f"{domain}: analyzed/revised evidence; verdict={own['finding']['verdict']}")
    for query_index,query in enumerate(inquiries):
        if not communicate or not primary_complete:
            break
        if query["target_agent"] != domain + "_node" or query["status"] != "pending":
            continue
        if not own or own["finding"]["status"] == "unavailable":
            query.update(status="unavailable", answer="Source unavailable", evidence_ids=[])
        else:
            hits = [e for e in own["evidence"] if query["ioc_value"] in e["entities"]]
            supporting = [e for e in own["evidence"] if e in hits or e["evidence_id"] in own["finding"]["evidence_ids"]]
            from tools.communication_protocol import identity_context,IDENTITY_CONTEXT_SCOPE
            context=identity_context(own) if domain=='ip' else []
            supporting=list({e['evidence_id']:e for e in supporting+context}.values())
            query.update(status="resolved", answer="observed" if hits else "not_found",
                         evidence_ids=[e["evidence_id"] for e in hits], evidence=supporting,
                         finding=own["finding"], finding_scope="Source-wide assessment; entity occurrence alone is not malicious")
            if context:query.update(context_evidence_ids=[e['evidence_id'] for e in context],context_scope=IDENTITY_CONTEXT_SCOPE)
        if own and own.get('property_assessments'):
            from state.ip_properties import PROPERTY_SCOPE_NOTICE
            query['property_assessments']=own['property_assessments']
            query['property_scope_notice']=PROPERTY_SCOPE_NOTICE
        from tools.advice_stress import peer
        query,event=peer(profile,query,advice_events);inquiries[query_index]=query
        if event is not None:advice_events.append(event)
        trace.append(f"{domain}: answered {query['inquiry_id']} = {query['answer']}")
    if own and communicate:
        existing = {(q["source_agent"], q["target_agent"], q["ioc_value"], q.get("question_type")) for q in inquiries}
        for entity in sorted({v for e in own["evidence"] for v in e["entities"]}):
            for target in DOMAINS:
                key = (domain + "_node", target + "_node", entity, "observe_entity")
                if target == domain or not raw.get(target) or key in existing:
                    continue
                if len(inquiries) >= state.get("max_inquiries", DEFAULT_MAX_INQUIRIES):
                    trace.append("Inquiry budget reached; additional entities not queried")
                    break
                identifier = hashlib.sha256(str(key).encode()).hexdigest()[:16]
                inquiries.append(dict(inquiry_id=identifier, source_agent=key[0], target_agent=key[1],
                                      ioc_type="entity", ioc_value=entity, question_type=key[3],
                                      question="Is this exact entity observed in source evidence?", status="pending", answer=None))
                existing.add(key)
    return {**{d + "_reports": reports[d] for d in DOMAINS}, "inquiries": inquiries,
            'advice_events':advice_events,'primary_findings':primary_findings,
            "swarm_trace": trace, "iteration_count": state.get("iteration_count", 0) + 1, "token_usage": usage}

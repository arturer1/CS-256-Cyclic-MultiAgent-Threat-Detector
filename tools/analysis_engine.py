"""One analysis implementation for the pipeline and cyclic graph."""
import json
import hashlib
from email import message_from_string
from email.utils import parsedate_to_datetime
from state.findings import Finding, Incident
from tools.evidence import record, relationships
from tools.structured_llm import invoke_validated
from tools.token_tracker import aggregate_token_usage


def unavailable(reason):
    return dict(status="unavailable", verdict="unknown", severity="unknown", confidence=0,
                summary=reason, evidence_ids=[], recommendations=[])


def prepare(domain, value):
    from tools.fixtures import lookup
    fixture = lookup(domain, value)
    if fixture is not None:
        return fixture["data"], fixture["evidence"]
    if domain == "log":
        from tools.log_processors import execute_log_preprocessing
        data = execute_log_preprocessing(value)
        return data, data["evidence"]
    if domain == "ip":
        from tools.nmap_scanner import execute_ip_extraction
        data = execute_ip_extraction(value)
        evidence = [record("ip", host, json.dumps(details), details.get("observed_at"), role="scanned_host")
                    for host, details in data.get("hosts", {}).items()]
        return data, evidence
    from tools.email_parsers import execute_email_preprocessing
    from agents.email_agent import retrieve_similar_emails
    data = execute_email_preprocessing(value)
    data["historical_context"] = retrieve_similar_emails(value)
    timestamp = None
    try:
        timestamp = parsedate_to_datetime(message_from_string(value).get("Date", "")).isoformat()
    except (ValueError, TypeError, IndexError):
        pass
    # Complete lines are selectable evidence units; preserve the full email in state input.
    evidence = [record("email", f"email:{hashlib.sha256(value.encode()).hexdigest()[:16]}:line:{i+1}", line, timestamp, role="email_artifact")
                for i, line in enumerate(value.splitlines()) if line.strip()]
    return data, evidence


def analyze(domain, value, peers=(), previous=None, history=(), revision_context=None,require_complete_evidence=False):
    data, evidence = (previous["structured_data"], previous["evidence"]) if previous else prepare(domain, value)
    property_assessments = []
    requests = data.get('property_requests', []) if domain == 'ip' else []
    if requests:
        import ipaddress
        from state.ip_properties import PropertyRequest, scope_key
        requests = [PropertyRequest.model_validate(request).model_dump() for request in requests]
        if len({scope_key(r) for r in requests}) != len(requests):
            raise ValueError('Duplicate property host/service requests')
        if any(ipaddress.ip_address(r['target']) not in ipaddress.ip_network(value,strict=False) for r in requests):
            raise ValueError('Property target is outside the supplied IP task')
        data = {**data, 'property_requests': requests}
    if data.get("status") == "unavailable":
        finding, usage, selected = unavailable(data.get("error", "Source unavailable")), {}, {"records": [], "omitted_evidence_ids": []}
        if requests:
            from state.ip_properties import PropertyAssessment
            property_assessments = [PropertyAssessment(**{k:request[k] for k in ('property_id','target','port','transport')},result='unknown',
                explanation='Source observations are unavailable; the requested property cannot be established.',
                evidence_ids=[]).model_dump() for request in requests]
    else:
        peer_evidence = [e for p in peers for e in p.get("evidence", [])]
        from tools.evidence_policy import selection
        selected = selection(evidence + peer_evidence,require_complete_evidence)
        from tools.peer_context import compact_peer_context
        context = {"domain": domain, "evidence": selected,
                   **compact_peer_context(peers),
                   "recent_domain_history": [r["finding"] for r in list(history)[-3:]],
                   "tool_metadata": {k: v for k, v in data.items() if k not in ("evidence", "critical_events", "hosts")}}
        ids = [e["evidence_id"] for e in selected["records"]]
        options = {}
        if revision_context is not None:
            from tools.prompts import instructions, REVISION_INSTRUCTIONS
            context['revision'] = revision_context
            options['system_instructions'] = instructions(domain) + REVISION_INSTRUCTIONS
        if requests:
            from state.ip_properties import PropertyFinding, PROPERTY_INSTRUCTIONS, validate_property_output
            from tools.prompts import instructions
            finding, usage = invoke_validated(PropertyFinding, context, ids, role=domain,
                system_instructions=options.get('system_instructions', instructions(domain))+'\n'+PROPERTY_INSTRUCTIONS,
                output_validator=lambda value: validate_property_output(value, requests, selected['records']))
            property_assessments = finding.pop('property_assessments')
        else:
            finding, usage = invoke_validated(Finding, context, ids, role=domain, **options)
        if selected["omitted_evidence_ids"] or data.get("status") == "partial":
            finding["status"] = "partial"
    result = dict(source=domain + "_agent", finding=finding, raw_analysis=finding["summary"],
                evidence=evidence, structured_data=data, technical_metadata=data,
                omitted_evidence_ids=selected["omitted_evidence_ids"], token_usage=usage,
                consumed_inquiries=sorted(p["inquiry_id"] for p in peers))
    if data.get('property_requests') and domain == 'ip':
        result['property_assessments'] = property_assessments
    return result


def pipeline_node(state, domain):
    report = analyze(domain, state["current_input"], history=state.get(domain + "_reports", []))
    return {domain + "_reports": [report], "token_usage": aggregate_token_usage(state.get("token_usage"), report["token_usage"])}


def synthesize(state):
    from tools.investigation_budget import completion
    work = completion(state)
    from tools.observation_origin import source_origins,notice
    origins=source_origins(state)
    reports = sum([state.get(d + "_reports", []) for d in ("email", "log", "ip")], [])
    # Deduplicate stable IDs without treating repeated reports as independent evidence.
    evidence = list({e["evidence_id"]: e for r in reports for e in r.get("evidence", [])}.values())
    from tools.evidence_policy import selection
    selected = selection(evidence,state.get('require_complete_evidence',False))
    ids = {e["evidence_id"] for e in selected["records"]}
    links = [r for r in relationships(evidence) if set(r["evidence_ids"]) <= ids]
    pending = [q for q in state.get("inquiries", []) if q["status"] == "pending"]
    incomplete = []
    if any("Inquiry budget reached" in entry for entry in state.get("swarm_trace", [])):
        incomplete.append("Peer inquiry budget reached; some entities were not queried")
    for domain, value in state.get("raw_inputs", {}).items():
        if value and not state.get(domain + "_reports"):
            incomplete.append(domain + ": primary analysis not completed")
    for domain in ("email", "log", "ip"):
        own = state.get(domain + "_reports", [])
        resolved = sorted(q["inquiry_id"] for q in state.get("inquiries", [])
                          if q["source_agent"] == domain + "_node" and q["status"] != "pending")
        if own and own[-1].get("consumed_inquiries", []) != resolved:
            incomplete.append(domain + ": peer evidence revision not completed")
        if state.get('revision_control_policy') and state.get('raw_inputs', {}).get(domain) and domain not in state.get('revision_completion', {}):
            incomplete.append(domain + ': scheduled review not completed')
    # Index the unchanged records instead of repeating their long IDs in every
    # proposal. Persist the full relationships below; this wire format only
    # removes fields reconstructable from the referenced public records.
    positions = {item['evidence_id']: i for i, item in enumerate(selected['records'])}
    from tools.peer_context import compact_findings
    context = {"incomplete_investigations": incomplete, "evidence": selected,
               "relationships": [{'relationship_id': r['relationship_id'],
                                  'evidence_indices': [positions[key] for key in r['evidence_ids']]}
                                 for r in links],
               'relationship_metadata': {'format': 'indexed_co_occurrences_v2',
                   'task_relevance': 'Optional lexical leads, not an exhaustive identity/port/account/receipt candidate set or a supported association. Original evidence and TASK POLICY determine applicability.',
                   'definition': 'evidence_indices are zero-based positions in evidence.records, in pair order. Each proposal is a co_occurrence, not a causal conclusion. Shared entities are the intersection of record entities; roles come from those records (default unknown). temporal_support is within_window when both timestamps are valid, otherwise unknown; valid pairs are at most 3600 seconds apart.'},
               'observation_origins':origins,
               **compact_findings([state[d+'_reports'][-1]['finding'] for d in ('email','log','ip') if state.get(d+'_reports')]),
               "inquiries": [{k: v for k, v in q.items() if k != "evidence"} for q in state.get("inquiries", [])]}
    if state.get('revision_control_policy'):
        # Both controlled arms synthesize the same public sources and latest
        # findings. Peer transcripts affect specialist reviews, not an extra
        # information channel directly into the common synthesizer.
        context['inquiries'] = []
    if state.get('assessment_context'):
        context['assessment_context'] = state['assessment_context']
    grounded=bool(state.get('structured_interactions'))
    aware=bool(state.get('association_uncertainty'))
    if aware and not grounded:raise ValueError('Association uncertainty requires the grounded contract')
    if grounded:
        from state.interactions import NOTICE
        context['interaction_contract']=NOTICE
        if aware:
            from state.interactions import UNCERTAINTY_NOTICE
            context['association_contract']=UNCERTAINTY_NOTICE
    properties=[a for domain in ('email','log','ip') for r in state.get(domain+'_reports',[])[-1:]
                for a in r.get('property_assessments',[])]
    if properties:
        from state.ip_properties import PROPERTY_SCOPE_NOTICE
        context['property_assessments']=properties
        context['property_scope_notice']=PROPERTY_SCOPE_NOTICE
        context['omitted_property_evidence_ids']=sorted({eid for a in properties for eid in a['evidence_ids'] if eid not in ids})
    if not evidence:
        finding = dict(unavailable("No evidence available"), correlated=False,
                       correlation_confidence=0, relationship_ids=[], hypotheses=[])
        usage = {}
        if grounded:finding['interactions']=[]
        if aware:finding.update(association_answer='insufficient_evidence',association_reason='No source evidence available.')
    else:
        options={}
        if properties:
            from tools.prompts import instructions
            options['system_instructions']=instructions('synthesis')+'\n'+PROPERTY_SCOPE_NOTICE+' Summarize property results with their scope; do not rely on omitted evidence.'
        schema=Incident
        if grounded:
            from state.interactions import GroundedIncident,validate_interactions
            schema=GroundedIncident
            if aware:
                from state.assessment import AssociationAssessment
                schema=AssociationAssessment
            options['output_validator']=lambda finding:validate_interactions(finding,selected['records'])
        finding, usage = invoke_validated(schema, context, ids, [r["relationship_id"] for r in links], role="synthesis", **options)
        if incomplete or pending or selected["omitted_evidence_ids"] or any(r["finding"]["status"] != "complete" for r in reports):
            finding["status"] = "partial"
    narrative = (notice(origins)+f"\nSTATUS: {finding['status']}\nINVESTIGATION LIMITS: {incomplete}\nUNRESOLVED INQUIRIES: {len(pending)}\n"
                 f"VERDICT: {finding['verdict']}\nSEVERITY: {finding['severity']}\n"
                 f"CORRELATED: {finding['correlated']}\nNARRATIVE SUMMARY: {finding['summary']}\n"
                 "EVIDENCE TRACES: " + ", ".join(finding["evidence_ids"]) + "\nACTIONABLE RECOMMENDATIONS:\n" +
                 "\n".join("- " + r for r in finding["recommendations"]))
    if properties:
        narrative+='\nSCOPED PROPERTY ASSESSMENTS:\n'+'\n'.join(
            f"{a['target']}:{a['port']}/{a['transport']} {a['property_id']}={a['result']} ["+', '.join(a['evidence_ids'])+']'
            for a in properties)
    if grounded:narrative+='\nSUPPORTED INTERACTIONS:\n'+json.dumps(finding.get('interactions',[]),ensure_ascii=False)
    if aware:narrative+='\nASSOCIATION ANSWER: '+finding['association_answer']+'\nASSOCIATION REASON: '+finding['association_reason']
    result = {"incident": finding, "threat_narrative": narrative,
            "correlation_confidence": finding["correlation_confidence"],
            "actionable_recommendations": finding["recommendations"], "relationships": links,
            "investigation_limits": incomplete, "unresolved_inquiries": pending, "omitted_evidence_ids": selected["omitted_evidence_ids"],
            "token_usage": aggregate_token_usage(state.get("token_usage"), usage)}
    result['output_contract']='evidence_aware_incident_v1' if aware else 'grounded_incident_v1' if grounded else 'incident_v1'
    if aware:
        from state.assessment import VERSION as ASSESSMENT_VERSION
        result['synthesis_wire_contract']=ASSESSMENT_VERSION
        from tools.witness_diagnostics import inspect_links
        result['link_witness_diagnostics']=inspect_links(finding,selected['records'])
    result['observation_origins']=origins
    result['investigation_completion']=work
    if properties:result['property_assessments']=properties
    return result

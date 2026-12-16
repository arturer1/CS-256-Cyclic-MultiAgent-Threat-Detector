from cyclic_threat_detector.agents.investigation import DOMAINS, peer_signature


def route_swarm_cycle(state):
    if state.get("iteration_count", 0) >= state.get("max_iterations", 12):
        return "synthesis_node"
    # Every supplied domain gets primary analysis before optional follow-ups.
    for domain in DOMAINS:
        if state.get("raw_inputs", {}).get(domain) and not state.get(domain + "_reports"):
            return domain + "_node"
    if not state.get("communication_enabled", True):
        return "synthesis_node"
    for query in state.get("inquiries", []):
        if query["status"] == "pending" and query["target_agent"] in [d + "_node" for d in DOMAINS]:
            return query["target_agent"]
    for domain in DOMAINS:
        reports = state.get(domain + "_reports", [])
        if reports and reports[-1].get("consumed_inquiries", []) != peer_signature(state.get("inquiries", []), domain):
            return domain + "_node"
    return "synthesis_node"

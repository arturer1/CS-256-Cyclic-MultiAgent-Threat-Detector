"""Controlled architecture comparison: only peer communication is toggled."""
from langgraph.graph import END, StateGraph
from state.investigation import InvestigationState
from tools.analysis_engine import synthesize
from cyclic_threat_detector.agents.investigation import DOMAINS, investigate
from cyclic_threat_detector.router import route_swarm_cycle
from tools.investigation_budget import DEFAULT_MAX_INQUIRIES


def build_investigation_graph(communication_enabled=False, revision_control=False):
    if revision_control:
        from tools.revision_control import controlled_investigate, controlled_route, POLICY
    route = controlled_route if revision_control else route_swarm_cycle
    investigate_node = controlled_investigate if revision_control else investigate
    graph = StateGraph(InvestigationState)
    # Freeze the architecture in the graph, not in caller-provided state.
    def configure(state):
        from tools.communication_protocol import DEFINITION
        from agents.dispatcher import validate_and_classify
        for domain, value in state.get("raw_inputs", {}).items():
            if domain not in DOMAINS or not value or validate_and_classify(value) != domain:
                raise ValueError(f"Invalid {domain} scenario input")
        update = {"communication_enabled": communication_enabled, 'revision_control_policy': '',
                  'communication_protocol':dict(DEFINITION)}
        from tools.investigation_budget import policy
        budget = policy(state.get('max_iterations', 12), state.get('max_inquiries', DEFAULT_MAX_INQUIRIES))
        update.update(investigation_budget=budget, max_iterations=budget['max_iterations'], max_inquiries=budget['max_inquiries'])
        from tools.advice_stress import policy as advice_policy
        profile=advice_policy(state.get('advice_profile','none'))['profile']
        if profile!='none' and any(state.get(d+'_reports') for d in DOMAINS):
            raise ValueError('Advice-stress profiles require fresh investigations')
        update.update(advice_profile=profile,advice_events=[],primary_findings={})
        if state.get('require_complete_evidence'):
            from tools.evidence_policy import preflight
            supplied={d for d,v in state.get('raw_inputs',{}).items() if v}
            if not supplied<=set(state.get('prepared_inputs',{})):
                raise ValueError('Full-evidence studies require every supplied source to be frozen')
            update['evidence_access_preflight']=preflight({'scenario':{d:state['prepared_inputs'][d] for d in supplied}})
        if revision_control:
            if any(state.get(d + '_reports') for d in DOMAINS):
                raise ValueError('Revision control requires a fresh investigation state')
            update.update(revision_control_policy=POLICY, revision_completion={}, specialist_passes=[], inquiries=[])
        return update
    graph.add_node("dispatcher", configure)
    graph.set_entry_point("dispatcher")
    routes = {d + "_node": d + "_node" for d in DOMAINS}
    routes["synthesis_node"] = "synthesis_node"
    for domain in DOMAINS:
        def specialist(state, domain=domain):
            return investigate_node(state, domain)
        graph.add_node(domain + "_node", specialist)
        graph.add_conditional_edges(domain + "_node", route, routes)
    graph.add_conditional_edges("dispatcher", route, routes)
    graph.add_node("synthesis_node", synthesize)
    graph.add_edge("synthesis_node", END)
    return graph.compile()

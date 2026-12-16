from cyclic_threat_detector.agents.investigation import investigate

def ip_node(state):
    return investigate(state, "ip")

from cyclic_threat_detector.agents.investigation import investigate

def email_node(state):
    return investigate(state, "email")

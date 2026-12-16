from tools.analysis_engine import pipeline_node

def ip_range_analyzer_node(state):
    return pipeline_node(state, "ip")

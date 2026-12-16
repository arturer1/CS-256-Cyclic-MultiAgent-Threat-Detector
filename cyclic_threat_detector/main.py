import json
import os
import sys
import time

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

# Ensure UTF-8 output on Windows consoles to prevent charmap UnicodeEncodeErrors
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

from dotenv import load_dotenv
from langgraph.graph import StateGraph, END
from cyclic_threat_detector.schema import CyclicThreatState
from cyclic_threat_detector.agents.email_node import email_node
from cyclic_threat_detector.agents.log_node import log_node
from cyclic_threat_detector.agents.ip_node import ip_node
from cyclic_threat_detector.agents.synthesis_node import synthesis_node
from cyclic_threat_detector.router import route_swarm_cycle

load_dotenv()

def build_cyclic_threat_graph():
    from tools.workflow import build_investigation_graph
    return build_investigation_graph(communication_enabled=True)

# Pre-compiled application
swarm_app = build_cyclic_threat_graph()

if __name__ == "__main__":
    print("===================================================================")
    print("   CYCLIC MULTI-AGENT THREAT DETECTOR (AI SWARM ARCHITECTURE)      ")
    print("===================================================================")
    
    # Demo Scenario: An interconnected multi-stage attack
    # 1. Phishing email references IP 192.168.14.50
    # 2. Server auth log contains brute force attempts from 192.168.14.50
    # 3. Network scan target includes 192.168.14.50/32
    
    demo_log_file = "data/cic_ids_2017/temp_demo_cyclic_log.json"
    os.makedirs(os.path.dirname(demo_log_file), exist_ok=True)
    with open(demo_log_file, "w", encoding="utf-8") as f:
        json.dump([
            {
                "raw_entry": "2026-09-25T11:20:00Z sshd[912]: Failed password for invalid user admin from 192.168.14.50 port 48212 ssh2",
                "extracted_ips": ["192.168.14.50"],
                "timestamp": "2026-09-25T11:20:00Z",
                "user_id": "admin"
            },
            {
                "raw_entry": "2026-09-25T11:21:05Z sshd[914]: Failed password for invalid user root from 192.168.14.50 port 48214 ssh2",
                "extracted_ips": ["192.168.14.50"],
                "timestamp": "2026-09-25T11:21:05Z",
                "user_id": "root"
            }
        ], f)
        
    initial_swarm_state: CyclicThreatState = {
        "raw_inputs": {
            "email": (
                "From: security-notice@internal-portal-update.com\n"
                "To: analyst@enterprise.com\n"
                "Subject: URGENT: Credential Re-authentication from 192.168.14.50\n\n"
                "Suspicious activity was identified originating from IP 192.168.14.50. "
                "Verify your credentials immediately at https://internal-portal-update.com/login"
            ),
            "log": demo_log_file,
            "ip": "192.168.14.50/32"
        },
        "email_reports": [],
        "log_reports": [],
        "ip_reports": [],
        "inquiries": [],
        "swarm_trace": [],
        "iteration_count": 0,
        "max_iterations": 12,
        "next_agent": None,
        "correlation_confidence": None,
        "threat_narrative": None,
        "actionable_recommendations": None
    }
    
    print("\n[+] Launching Cyclic Investigation Swarm...")
    start_time = time.perf_counter()
    
    result = swarm_app.invoke(initial_swarm_state)
    elapsed = time.perf_counter() - start_time
    
    print(f"\n[+] Investigation completed in {elapsed:.2f}s ({result.get('iteration_count')} iterations).\n")
    
    print("-------------------------------------------------------------------")
    print("                    SWARM COLLABORATION TRACE                      ")
    print("-------------------------------------------------------------------")
    for step in result.get("swarm_trace", []):
        print(f" * {step}")
        
    print("\n-------------------------------------------------------------------")
    print("                   FINAL UNIFIED SOC THREAT REPORT                 ")
    print("-------------------------------------------------------------------")
    try:
        print(result.get("threat_narrative"))
    except UnicodeEncodeError:
        print(result.get("threat_narrative", "").encode("ascii", errors="replace").decode("ascii"))
    
    # Cleanup demo file
    if os.path.exists(demo_log_file):
        os.remove(demo_log_file)

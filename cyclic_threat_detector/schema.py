from typing import TypedDict, Optional, List, Dict, Any
from pydantic import BaseModel, Field

class IOCInquiry(BaseModel):
    """
    Represents a structured query sent from one domain agent to another
    to clarify ambiguities and request peer context regarding an observed IOC.
    """
    inquiry_id: str
    source_agent: str              # "email_node", "log_node", "ip_node"
    target_agent: str              # "email_node", "log_node", "ip_node"
    ioc_type: str                  # "ip", "domain", "user", "port"
    ioc_value: str                 # e.g. "192.168.14.10", "evil-login.com"
    question: str                  # e.g. "Did this IP exhibit authentication failures or brute force?"
    status: str = "pending"        # "pending" -> "resolved"
    answer: Optional[str] = None   # Filled by target agent

# Compatibility alias: both architectures now use the same neutral state contract.
from state.investigation import InvestigationState
CyclicThreatState = InvestigationState

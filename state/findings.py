"""Validated contracts shared by both workflows."""
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field

class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["complete", "unavailable", "partial"]
    verdict: Literal["benign", "suspicious", "malicious", "unknown"]
    severity: Literal["low", "medium", "high", "critical", "unknown"]
    confidence: float = Field(ge=0, le=1)
    summary: str
    evidence_ids: list[str]
    recommendations: list[str]

class Incident(Finding):
    correlated: bool
    correlation_confidence: float = Field(ge=0, le=1)
    relationship_ids: list[str]
    hypotheses: list[str]

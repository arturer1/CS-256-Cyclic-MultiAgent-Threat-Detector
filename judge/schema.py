from typing import Literal
from pydantic import BaseModel, ConfigDict, Field


class Rating(BaseModel):
    model_config = ConfigDict(extra="forbid")
    score: int | None = Field(ge=1, le=5)
    rationale: str = Field(min_length=1)
    evidence_ids: list[str]
    report_quotes: list[str]


class ClaimReview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    report: Literal["email", "log", "ip", "final"]
    quote: str = Field(min_length=1)
    claim_type: Literal["correlation", "factual"]
    assertion: Literal["linked", "unlinked", "not_applicable"]
    assessment: Literal["supported", "contradicted", "unsupported", "insufficient_evidence"]
    evidence_ids: list[str]
    rationale: str = Field(min_length=1)


class JudgeAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["assessed", "insufficient_evidence"]
    summary: str = Field(min_length=1)
    grounding: Rating
    correlation_reasoning: Rating
    completeness: Rating
    uncertainty_handling: Rating
    clarity: Rating
    actionability: Rating
    claims: list[ClaimReview]
    limitations: list[str]


CRITERIA = ("grounding", "correlation_reasoning", "completeness", "uncertainty_handling", "clarity", "actionability")

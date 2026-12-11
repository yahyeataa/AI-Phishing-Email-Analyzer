"""Pydantic request and response schemas for the API."""

from typing import Literal

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """Response model for the health check endpoint."""

    status: str = "ok"


class AnalyzeEmailRequest(BaseModel):
    """JSON request body for analyzing a raw email string."""

    raw_email: str = Field(..., min_length=1, description="Raw email text including headers and body.")


class AnalyzeEmailResponse(BaseModel):
    """Response model returned by POST /api/analyze."""

    verdict: Literal["Phishing", "Legitimate", "Suspicious"]
    risk_score: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0.0, le=1.0)
    reasons: list[str] = Field(default_factory=list)
    ai_explanation: str
    recommended_action: str

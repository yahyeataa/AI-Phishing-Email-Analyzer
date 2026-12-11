"""Combines header, URL, and keyword heuristic signals into a 0-100 risk score."""

from pydantic import BaseModel, Field

from app.core.header_checker import HeaderCheckResult
from app.core.keyword_detector import KeywordDetectionResult
from app.core.url_analyzer import UrlAnalysisResult


class HeuristicResult(BaseModel):
    """Combined heuristic evaluation for an email."""

    risk_score: int = Field(ge=0, le=100)
    reasons: list[str] = Field(default_factory=list)
    header_result: HeaderCheckResult
    url_result: UrlAnalysisResult
    keyword_result: KeywordDetectionResult


def score_email(
    header_result: HeaderCheckResult,
    url_result: UrlAnalysisResult,
    keyword_result: KeywordDetectionResult,
) -> HeuristicResult:
    """Aggregate heuristic check results into a clamped 0-100 risk score."""
    raw_score = header_result.score + url_result.score + keyword_result.score
    risk_score = max(0, min(100, raw_score))

    combined_reasons: list[str] = []
    seen: set[str] = set()
    for reason in (
        header_result.reasons + url_result.reasons + keyword_result.reasons
    ):
        if reason not in seen:
            seen.add(reason)
            combined_reasons.append(reason)

    return HeuristicResult(
        risk_score=risk_score,
        reasons=combined_reasons,
        header_result=header_result,
        url_result=url_result,
        keyword_result=keyword_result,
    )

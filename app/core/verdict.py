"""Combines heuristic risk score and AI classification into the final verdict."""

from typing import Literal

from pydantic import BaseModel, Field

from app.core.ai_classifier import AIClassificationResult
from app.core.heuristic_scorer import HeuristicResult

VerdictLabel = Literal["Phishing", "Legitimate", "Suspicious"]

_DEFAULT_ACTIONS: dict[VerdictLabel, str] = {
    "Phishing": "Do not click any links or download attachments. Report the email as phishing and delete it.",
    "Suspicious": "Verify the sender through an independent, trusted channel before clicking links or replying.",
    "Legitimate": "No immediate phishing indicators detected, though standard caution still applies.",
}


class FinalVerdict(BaseModel):
    """Final combined analysis verdict."""

    verdict: VerdictLabel
    risk_score: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0.0, le=1.0)
    reasons: list[str] = Field(default_factory=list)
    ai_explanation: str
    recommended_action: str


def _heuristic_label(risk_score: int) -> VerdictLabel:
    """Map a 0-100 heuristic score to a verdict label."""
    if risk_score >= 70:
        return "Phishing"
    if risk_score >= 40:
        return "Suspicious"
    return "Legitimate"


def _heuristic_confidence(risk_score: int) -> float:
    """Derive a confidence score in [0.5, 0.95] when the AI layer is skipped."""
    distance = abs(risk_score - 50)
    return round(min(0.95, 0.5 + distance / 100.0), 2)


def combine_verdict(
    heuristic: HeuristicResult,
    ai_result: AIClassificationResult,
) -> FinalVerdict:
    """Combine heuristic and AI results according to the verdict decision rules."""
    score = heuristic.risk_score
    h_label = _heuristic_label(score)

    if ai_result.skipped:
        verdict = h_label
        confidence = _heuristic_confidence(score)
        recommended_action = _DEFAULT_ACTIONS[verdict]
    else:
        if score >= 70 or (ai_result.verdict == "Phishing" and ai_result.confidence >= 0.8):
            verdict = "Phishing"
        elif 40 <= score <= 69 or ai_result.verdict != h_label:
            verdict = "Suspicious"
        else:
            verdict = "Legitimate"

        confidence = round(ai_result.confidence, 2)
        recommended_action = ai_result.recommended_action or _DEFAULT_ACTIONS[verdict]

    combined_reasons: list[str] = []
    seen: set[str] = set()
    for reason in heuristic.reasons + ai_result.reasons:
        cleaned = reason.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            combined_reasons.append(cleaned)

    return FinalVerdict(
        verdict=verdict,
        risk_score=score,
        confidence=confidence,
        reasons=combined_reasons,
        ai_explanation=ai_result.explanation,
        recommended_action=recommended_action,
    )

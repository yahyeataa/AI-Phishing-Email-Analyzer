"""Unit tests for final verdict combination logic."""

from app.core.ai_classifier import AIClassificationResult
from app.core.header_checker import HeaderCheckResult
from app.core.heuristic_scorer import HeuristicResult
from app.core.keyword_detector import KeywordDetectionResult
from app.core.url_analyzer import UrlAnalysisResult
from app.core.verdict import combine_verdict


def _heuristic(score: int, reasons: list[str] | None = None) -> HeuristicResult:
    return HeuristicResult(
        risk_score=score,
        reasons=reasons or [],
        header_result=HeaderCheckResult(),
        url_result=UrlAnalysisResult(),
        keyword_result=KeywordDetectionResult(),
    )


def _ai(
    verdict: str = "Legitimate",
    confidence: float = 0.9,
    skipped: bool = False,
) -> AIClassificationResult:
    return AIClassificationResult(
        verdict=verdict,  # type: ignore[arg-type]
        confidence=confidence,
        reasons=["AI reason"] if not skipped else [],
        explanation="AI explanation" if not skipped else "AI layer skipped",
        recommended_action="Action" if not skipped else "",
        skipped=skipped,
    )


def test_phishing_when_heuristic_score_high() -> None:
    """Heuristic score >= 70 yields Phishing even if AI disagrees."""
    res = combine_verdict(_heuristic(75, ["IP URL"]), _ai("Legitimate", 0.6))
    assert res.verdict == "Phishing"
    assert res.risk_score == 75


def test_phishing_when_ai_high_confidence() -> None:
    """AI Phishing with confidence >= 0.8 yields Phishing even if heuristic is low."""
    res = combine_verdict(_heuristic(20), _ai("Phishing", 0.85))
    assert res.verdict == "Phishing"


def test_suspicious_when_heuristic_mid_range() -> None:
    """Heuristic score 40..69 yields Suspicious."""
    res = combine_verdict(_heuristic(50), _ai("Legitimate", 0.9))
    assert res.verdict == "Suspicious"


def test_suspicious_when_ai_and_heuristics_disagree() -> None:
    """Disagreement between low heuristic (<40) and AI Phishing (<0.8) yields Suspicious."""
    res = combine_verdict(_heuristic(20), _ai("Phishing", 0.7))
    assert res.verdict == "Suspicious"


def test_legitimate_when_low_score_and_ai_agrees() -> None:
    """Heuristic < 40 and AI Legitimate yields Legitimate."""
    res = combine_verdict(_heuristic(10), _ai("Legitimate", 0.95))
    assert res.verdict == "Legitimate"


def test_heuristic_only_fallback_when_ai_skipped() -> None:
    """When AI is skipped, verdict follows heuristic thresholds cleanly."""
    assert combine_verdict(_heuristic(80), _ai(skipped=True)).verdict == "Phishing"
    assert combine_verdict(_heuristic(55), _ai(skipped=True)).verdict == "Suspicious"
    assert combine_verdict(_heuristic(15), _ai(skipped=True)).verdict == "Legitimate"

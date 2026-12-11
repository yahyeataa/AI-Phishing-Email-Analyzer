"""AI email classifier using Gemini with graceful heuristic-only fallback."""

from typing import Literal

from pydantic import BaseModel, Field

from app.config import get_settings
from app.core.heuristic_scorer import HeuristicResult
from app.core.parser import ParsedEmail
from app.services.llm_client import GeminiClient

_SYSTEM_INSTRUCTION = (
    "You are an expert cybersecurity analyst specializing in phishing email detection. "
    "Analyze the provided email metadata, cleaned text, extracted URLs, and heuristic findings. "
    "Classify the email as 'Phishing', 'Legitimate', or 'Suspicious'. "
    "Never invent URLs or headers not present in the input. Be concise and accurate."
)


class AIClassificationSchema(BaseModel):
    """Structured JSON schema requested from Gemini."""

    verdict: Literal["Phishing", "Legitimate", "Suspicious"]
    confidence: float = Field(ge=0.0, le=1.0)
    reasons: list[str] = Field(default_factory=list)
    explanation: str
    recommended_action: str


class AIClassificationResult(AIClassificationSchema):
    """AI classification result including whether the AI layer was skipped."""

    skipped: bool = False


def _build_prompt(parsed: ParsedEmail, heuristic: HeuristicResult) -> str:
    """Build a structured analysis prompt from parsed email and heuristic findings."""
    urls_summary = (
        "\n".join(
            f"- {link.url}" + (f" (anchor text: {link.text})" if link.text else "")
            for link in parsed.links[:20]
        )
        or "None"
    )
    heuristic_reasons = (
        "\n".join(f"- {reason}" for reason in heuristic.reasons) or "None"
    )
    auth_headers = "; ".join(parsed.headers.get("authentication-results", [])) or "None"
    body_excerpt = parsed.clean_text[:4000]

    return (
        f"Sender: {parsed.sender or 'Unknown'}\n"
        f"Reply-To: {parsed.reply_to or 'None'}\n"
        f"Subject: {parsed.subject or 'None'}\n"
        f"Authentication-Results: {auth_headers}\n"
        f"Heuristic Risk Score: {heuristic.risk_score}/100\n"
        f"Heuristic Findings:\n{heuristic_reasons}\n\n"
        f"Extracted URLs:\n{urls_summary}\n\n"
        f"Email Body (stripped text):\n{body_excerpt}"
    )


def _fallback_result(reason_detail: str) -> AIClassificationResult:
    """Return a safe fallback result when the AI layer is skipped."""
    return AIClassificationResult(
        verdict="Suspicious",
        confidence=0.0,
        reasons=[],
        explanation=f"AI layer skipped ({reason_detail}). Verdict is based on heuristic analysis only.",
        recommended_action="",
        skipped=True,
    )


def classify_email(
    parsed: ParsedEmail,
    heuristic: HeuristicResult,
    client: GeminiClient | None = None,
) -> AIClassificationResult:
    """Classify an email with Gemini, falling back gracefully if unavailable or failing."""
    settings = get_settings()
    active_client = client

    if active_client is None:
        if not settings.gemini_api_key:
            return _fallback_result("GEMINI_API_KEY is not configured")
        try:
            active_client = GeminiClient(
                api_key=settings.gemini_api_key,
                model=settings.gemini_model,
            )
        except Exception:
            return _fallback_result("failed to initialize Gemini client")

    prompt = _build_prompt(parsed, heuristic)
    try:
        result = active_client.generate_structured(
            prompt=prompt,
            response_schema=AIClassificationSchema,
            system_instruction=_SYSTEM_INSTRUCTION,
        )
        return AIClassificationResult(
            verdict=result.verdict,
            confidence=result.confidence,
            reasons=result.reasons,
            explanation=result.explanation,
            recommended_action=result.recommended_action,
            skipped=False,
        )
    except Exception:
        return _fallback_result("Gemini API request failed")

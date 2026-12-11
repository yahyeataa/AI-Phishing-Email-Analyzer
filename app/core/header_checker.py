"""Email header analysis for Reply-To mismatches, auth results, and sender spoofing."""

import re

from pydantic import BaseModel, Field

from app.core.parser import ParsedEmail
from app.utils.text_utils import detect_lookalike_domain

_AUTH_MECHANISMS: tuple[tuple[str, int], ...] = (
    ("spf", 15),
    ("dkim", 15),
    ("dmarc", 20),
)
_FAIL_STATUSES = {"fail", "softfail", "permerror", "temperror"}


class HeaderSignal(BaseModel):
    """A single heuristic signal detected from email headers."""

    code: str
    weight: int
    reason: str


class HeaderCheckResult(BaseModel):
    """Aggregated header analysis output."""

    score: int = 0
    reasons: list[str] = Field(default_factory=list)
    signals: list[HeaderSignal] = Field(default_factory=list)
    reply_to_mismatch: bool = False
    auth_failures: dict[str, str] = Field(default_factory=dict)


def check_headers(parsed: ParsedEmail) -> HeaderCheckResult:
    """Inspect sender/Reply-To domains, Authentication-Results, and sender spoofing."""
    signals: list[HeaderSignal] = []
    auth_failures: dict[str, str] = {}
    reply_to_mismatch = False

    if (
        parsed.sender_domain
        and parsed.reply_to_domain
        and parsed.sender_domain != parsed.reply_to_domain
    ):
        reply_to_mismatch = True
        signals.append(
            HeaderSignal(
                code="reply_to_mismatch",
                weight=20,
                reason=(
                    f"Reply-To domain '{parsed.reply_to_domain}' differs from "
                    f"sender domain '{parsed.sender_domain}'"
                ),
            )
        )

    if parsed.sender_domain:
        imitated = detect_lookalike_domain(parsed.sender_domain)
        if imitated:
            signals.append(
                HeaderSignal(
                    code="sender_lookalike",
                    weight=30,
                    reason=f"Sender domain '{parsed.sender_domain}' imitates '{imitated}'",
                )
            )

    auth_headers = parsed.headers.get("authentication-results", [])
    combined_auth = " ".join(auth_headers).lower()
    if combined_auth:
        for mechanism, weight in _AUTH_MECHANISMS:
            match = re.search(rf"\b{mechanism}\s*=\s*([a-z0-9_-]+)", combined_auth)
            if match:
                status = match.group(1)
                if status in _FAIL_STATUSES:
                    auth_failures[mechanism] = status
                    signals.append(
                        HeaderSignal(
                            code=f"{mechanism}_{status}",
                            weight=weight,
                            reason=f"Email authentication failed: {mechanism.upper()}={status}",
                        )
                    )

    total_score = sum(s.weight for s in signals)
    reasons = [s.reason for s in signals]
    return HeaderCheckResult(
        score=total_score,
        reasons=reasons,
        signals=signals,
        reply_to_mismatch=reply_to_mismatch,
        auth_failures=auth_failures,
    )

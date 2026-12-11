"""Static URL analyzer for phishing indicators (never fetches or visits URLs)."""

import ipaddress
import re
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from app.core.parser import ExtractedLink, ParsedEmail
from app.utils.text_utils import detect_lookalike_domain

_URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
}

_DOMAIN_IN_TEXT_PATTERN = re.compile(
    r"(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)",
    re.IGNORECASE,
)


class UrlSignal(BaseModel):
    """A single suspicious URL indicator."""

    code: str
    url: str
    weight: int
    reason: str


class UrlAnalysisResult(BaseModel):
    """Aggregated URL analysis output."""

    score: int = 0
    reasons: list[str] = Field(default_factory=list)
    signals: list[UrlSignal] = Field(default_factory=list)


def _is_ip_host(hostname: str) -> bool:
    """Return True if hostname is an IPv4 or IPv6 literal."""
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def _extract_anchor_display_host(anchor_text: str | None) -> str | None:
    """Extract a domain if the anchor text itself looks like a URL or domain."""
    if not anchor_text:
        return None
    stripped = anchor_text.strip()
    if " " in stripped and not stripped.lower().startswith(("http://", "https://", "www.")):
        return None
    match = _DOMAIN_IN_TEXT_PATTERN.search(stripped)
    if not match:
        return None
    return match.group(1).lower().lstrip("www.")


def _check_single_link(link: ExtractedLink) -> list[UrlSignal]:
    """Run static phishing checks against a single ExtractedLink."""
    parsed_url = urlparse(link.url)
    hostname = (parsed_url.hostname or "").lower()
    if not hostname:
        return []

    signals: list[UrlSignal] = []

    if _is_ip_host(hostname):
        signals.append(
            UrlSignal(
                code="ip_url",
                url=link.url,
                weight=25,
                reason="Link points to an IP address instead of a known domain",
            )
        )
    else:
        if hostname in _URL_SHORTENERS:
            signals.append(
                UrlSignal(
                    code="url_shortener",
                    url=link.url,
                    weight=15,
                    reason=f"Link uses URL shortener '{hostname}' to hide destination",
                )
            )

        imitated = detect_lookalike_domain(hostname)
        if imitated:
            signals.append(
                UrlSignal(
                    code="lookalike_domain",
                    url=link.url,
                    weight=30,
                    reason=f"Link domain '{hostname}' imitates '{imitated}'",
                )
            )

        if len(hostname.split(".")) >= 4:
            signals.append(
                UrlSignal(
                    code="excessive_subdomains",
                    url=link.url,
                    weight=15,
                    reason=f"Link domain '{hostname}' uses excessive subdomains",
                )
            )

    display_host = _extract_anchor_display_host(link.text)
    clean_href_host = hostname.lstrip("www.")
    if display_host and display_host != clean_href_host and not clean_href_host.endswith(f".{display_host}"):
        signals.append(
            UrlSignal(
                code="mismatched_anchor_url",
                url=link.url,
                weight=25,
                reason=f"Link text displays '{display_host}' but points to '{hostname}'",
            )
        )

    return signals


def analyze_urls(parsed: ParsedEmail) -> UrlAnalysisResult:
    """Analyze all extracted links in a parsed email without fetching them."""
    all_signals: list[UrlSignal] = []
    seen_reasons: set[str] = set()
    reasons: list[str] = []

    for link in parsed.links:
        for signal in _check_single_link(link):
            if signal.reason not in seen_reasons:
                seen_reasons.add(signal.reason)
                all_signals.append(signal)
                reasons.append(signal.reason)

    total_score = sum(s.weight for s in all_signals)
    return UrlAnalysisResult(
        score=total_score,
        reasons=reasons,
        signals=all_signals,
    )

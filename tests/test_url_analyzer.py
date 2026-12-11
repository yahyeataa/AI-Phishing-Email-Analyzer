"""Unit tests for static URL analysis."""

from app.core.parser import ExtractedLink, ParsedEmail
from app.core.url_analyzer import analyze_urls


def _email_with_links(links: list[ExtractedLink]) -> ParsedEmail:
    return ParsedEmail(
        sender="alerts@example.com",
        sender_email="alerts@example.com",
        sender_domain="example.com",
        subject="Test",
        clean_text="Test body",
        links=links,
    )


def test_flags_ip_address_url() -> None:
    """IP-address URLs are flagged."""
    res = analyze_urls(
        _email_with_links([ExtractedLink(url="http://192.168.1.44/login", source="text")])
    )
    assert res.score >= 25
    assert any(s.code == "ip_url" for s in res.signals)


def test_flags_url_shortener() -> None:
    """Known URL shorteners are flagged."""
    res = analyze_urls(
        _email_with_links([ExtractedLink(url="https://bit.ly/3xYzAbc", source="text")])
    )
    assert res.score >= 15
    assert any(s.code == "url_shortener" for s in res.signals)


def test_flags_lookalike_domain() -> None:
    """Lookalike domains like paypa1.com and micros0ft-login.com are flagged."""
    res = analyze_urls(
        _email_with_links(
            [
                ExtractedLink(url="https://paypa1.com/verify", source="text"),
                ExtractedLink(url="https://micros0ft-security.com/auth", source="text"),
            ]
        )
    )
    lookalikes = [s for s in res.signals if s.code == "lookalike_domain"]
    assert len(lookalikes) == 2


def test_flags_mismatched_anchor_text_and_href() -> None:
    """Mismatched display URL in anchor text vs actual href is flagged."""
    res = analyze_urls(
        _email_with_links(
            [
                ExtractedLink(
                    url="https://evil-phish.example/steal",
                    text="https://paypal.com/security",
                    source="html",
                )
            ]
        )
    )
    assert any(s.code == "mismatched_anchor_url" for s in res.signals)


def test_flags_excessive_subdomains() -> None:
    """Domains with 4+ labels are flagged as excessive subdomains."""
    res = analyze_urls(
        _email_with_links(
            [ExtractedLink(url="https://login.verify.account.example.com/auth", source="text")]
        )
    )
    assert any(s.code == "excessive_subdomains" for s in res.signals)


def test_clean_official_url_has_zero_score() -> None:
    """Legitimate official URLs produce no signals."""
    res = analyze_urls(
        _email_with_links(
            [
                ExtractedLink(
                    url="https://www.paypal.com/us/signin",
                    text="Sign in to PayPal",
                    source="html",
                )
            ]
        )
    )
    assert res.score == 0
    assert res.signals == []

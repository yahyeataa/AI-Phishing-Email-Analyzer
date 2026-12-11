"""Unit tests for header checker, keyword detector, and heuristic scorer."""

from app.core.header_checker import check_headers
from app.core.heuristic_scorer import score_email
from app.core.keyword_detector import detect_keywords
from app.core.parser import parse_email
from app.core.url_analyzer import analyze_urls


def test_high_risk_phishing_email_scores_high() -> None:
    """An email with lookalike sender, Reply-To mismatch, IP link, and urgency scores >= 70."""
    raw = (
        "From: PayPal Security <security@paypa1-support.com>\n"
        "Reply-To: attacker@evil-mailer.org\n"
        "Subject: Urgent action required: Account suspended\n"
        "Authentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail\n"
        "\n"
        "Your account will be suspended within 24 hours. "
        "Please verify your password at http://192.168.10.5/login immediately.\n"
    )
    parsed = parse_email(raw)
    header_res = check_headers(parsed)
    url_res = analyze_urls(parsed)
    keyword_res = detect_keywords(parsed)
    result = score_email(header_res, url_res, keyword_res)

    assert header_res.reply_to_mismatch is True
    assert header_res.auth_failures == {"spf": "fail", "dkim": "fail", "dmarc": "fail"}
    assert keyword_res.score > 0
    assert result.risk_score >= 70
    assert result.risk_score <= 100
    assert len(result.reasons) >= 4


def test_legitimate_email_scores_low() -> None:
    """A normal newsletter with passing auth and clean links scores < 40."""
    raw = (
        "From: Engineering Digest <digest@github.com>\n"
        "Subject: Monthly Release Notes\n"
        "Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass\n"
        "\n"
        "Welcome to our monthly release notes. Read the changelog at "
        "https://github.com/features for details.\n"
    )
    parsed = parse_email(raw)
    result = score_email(
        check_headers(parsed),
        analyze_urls(parsed),
        detect_keywords(parsed),
    )

    assert result.risk_score == 0
    assert result.reasons == []

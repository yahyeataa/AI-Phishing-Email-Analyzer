"""Unit tests for the email parser and text utilities."""

import pytest

from app.core.parser import EmailParseError, parse_email


def test_parse_raw_plain_text_email() -> None:
    """Parse a plain text email with headers and URLs."""
    raw = (
        "From: Security Team <security@example.com>\n"
        "Reply-To: support@other-domain.com\n"
        "Subject: Action Required\n"
        "Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass\n"
        "\n"
        "Please visit https://example.com/login for details.\n"
    )
    parsed = parse_email(raw)

    assert parsed.sender_email == "security@example.com"
    assert parsed.sender_domain == "example.com"
    assert parsed.reply_to_email == "support@other-domain.com"
    assert parsed.reply_to_domain == "other-domain.com"
    assert parsed.subject == "Action Required"
    assert "Please visit https://example.com/login for details." in parsed.clean_text
    assert len(parsed.links) == 1
    assert parsed.links[0].url == "https://example.com/login"
    assert parsed.links[0].source == "text"
    assert "authentication-results" in parsed.headers


def test_parse_multipart_eml_bytes() -> None:
    """Parse a multipart .eml byte payload with plain text and HTML parts."""
    eml_bytes = (
        b"From: PayPal Support <alert@paypa1-support.com>\r\n"
        b"To: user@example.org\r\n"
        b"Subject: Account Suspended\r\n"
        b"MIME-Version: 1.0\r\n"
        b'Content-Type: multipart/alternative; boundary="bnd123"\r\n'
        b"\r\n"
        b"--bnd123\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Your account is suspended. Verify at https://192.168.1.50/login\r\n"
        b"--bnd123\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body><p>Click <a href='https://192.168.1.50/login'>https://paypal.com</a></p></body></html>\r\n"
        b"--bnd123--\r\n"
    )
    parsed = parse_email(eml_bytes)

    assert parsed.sender_email == "alert@paypa1-support.com"
    assert parsed.sender_domain == "paypa1-support.com"
    assert parsed.subject == "Account Suspended"
    assert "Your account is suspended." in parsed.body_text
    assert "<a href=" in parsed.body_html
    assert len(parsed.links) == 1
    assert parsed.links[0].url == "https://192.168.1.50/login"
    assert parsed.links[0].text == "https://paypal.com"
    assert parsed.links[0].source == "html"


def test_parse_html_only_strips_scripts_and_tags() -> None:
    """HTML-only emails strip scripts, styles, and tags into clean_text."""
    raw = (
        "From: newsletter@company.com\n"
        "Subject: Weekly Update\n"
        "Content-Type: text/html; charset=utf-8\n"
        "\n"
        "<html><head><style>body{color:red;}</style><script>alert(1)</script></head>"
        "<body><h1>Hello</h1><p>Read <a href='https://company.com/news'>more</a>.</p></body></html>"
    )
    parsed = parse_email(raw)

    assert parsed.body_text == ""
    assert "alert(1)" not in parsed.clean_text
    assert "color:red" not in parsed.clean_text
    assert "Hello" in parsed.clean_text
    assert "Read more ." in parsed.clean_text or "Read more" in parsed.clean_text
    assert parsed.links[0].url == "https://company.com/news"
    assert parsed.links[0].text == "more"


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "   \n\t  ",
        b"",
        b"   ",
        "From: a@b.com\x00\nSubject: Hi\n\nBody",
        b"\x00\x01\x02",
        "Just some random text without any email headers",
        "From: a@b.com\n\n",
    ],
)
def test_parse_empty_or_malformed_raises(bad_input: str | bytes) -> None:
    """Empty or malformed email inputs raise EmailParseError."""
    with pytest.raises(EmailParseError):
        parse_email(bad_input)

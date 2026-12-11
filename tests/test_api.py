"""API integration tests for /api/health and /api/analyze."""

from fastapi.testclient import TestClient

from app.core.ai_classifier import AIClassificationResult
from app.main import app

client = TestClient(app)


def test_health_endpoint() -> None:
    """GET /api/health returns status ok."""
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok"}


def test_analyze_json_with_mocked_ai(monkeypatch) -> None:
    """POST /api/analyze accepts JSON and combines heuristic + mocked AI results."""

    def fake_classify(parsed, heuristic):
        return AIClassificationResult(
            verdict="Phishing",
            confidence=0.92,
            reasons=["Impersonates PayPal login"],
            explanation="This email impersonates PayPal and uses an IP URL.",
            recommended_action="Do not click any links. Report and delete.",
            skipped=False,
        )

    monkeypatch.setattr("app.api.routes.classify_email", fake_classify)

    raw_email = (
        "From: PayPal Security <alert@paypa1-support.com>\n"
        "Subject: Account Suspended\n"
        "\n"
        "Your account will be suspended within 24 hours. "
        "Verify your password at http://192.168.1.50/login\n"
    )
    res = client.post("/api/analyze", json={"raw_email": raw_email})
    assert res.status_code == 200
    body = res.json()
    assert body["verdict"] == "Phishing"
    assert body["risk_score"] >= 70
    assert body["confidence"] == 0.92
    assert len(body["reasons"]) >= 3
    assert "PayPal" in body["ai_explanation"]
    assert body["recommended_action"]


def test_analyze_eml_upload_fallback_without_api_key(monkeypatch) -> None:
    """POST /api/analyze accepts .eml upload and falls back gracefully when AI is skipped."""
    monkeypatch.setenv("GEMINI_API_KEY", "")
    from app.config import get_settings

    get_settings.cache_clear()

    eml_content = (
        b"From: Engineering Digest <digest@github.com>\r\n"
        b"Subject: Monthly Newsletter\r\n"
        b"Authentication-Results: mx.github.com; spf=pass; dkim=pass; dmarc=pass\r\n"
        b"\r\n"
        b"Read our latest engineering blog at https://github.blog\r\n"
    )
    res = client.post(
        "/api/analyze",
        files={"file": ("newsletter.eml", eml_content, "message/rfc822")},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["verdict"] == "Legitimate"
    assert body["risk_score"] == 0
    assert "skipped" in body["ai_explanation"].lower()


def test_analyze_empty_and_malformed_return_400() -> None:
    """Empty or malformed email payloads return HTTP 400."""
    r1 = client.post("/api/analyze", json={"raw_email": "   "})
    assert r1.status_code == 400

    r2 = client.post("/api/analyze", json={"raw_email": "not a valid email at all"})
    assert r2.status_code == 400

    r3 = client.post(
        "/api/analyze",
        files={"file": ("empty.eml", b"   ", "message/rfc822")},
    )
    assert r3.status_code == 400


def test_analyze_oversized_input_rejected() -> None:
    """Inputs exceeding 1 MB are rejected."""
    huge = "From: a@b.com\nSubject: Big\n\n" + ("A" * 1_100_000)
    res = client.post("/api/analyze", json={"raw_email": huge})
    assert res.status_code == 413


import pytest
from pathlib import Path

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "data" / "samples"


@pytest.mark.parametrize(
    ("filename", "expected_verdict"),
    [
        ("phishing_bank_login.eml", "Phishing"),
        ("phishing_invoice_scam.eml", "Phishing"),
        ("legit_newsletter.eml", "Legitimate"),
        ("suspicious_unknown_sender.eml", "Suspicious"),
    ],
)
def test_analyze_sample_eml_files(monkeypatch, filename: str, expected_verdict: str) -> None:
    """Verify sample .eml files produce the expected verdicts."""
    monkeypatch.setenv("GEMINI_API_KEY", "")
    from app.config import get_settings

    get_settings.cache_clear()

    sample_bytes = (SAMPLES_DIR / filename).read_bytes()
    res = client.post(
        "/api/analyze",
        files={"file": (filename, sample_bytes, "message/rfc822")},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["verdict"] == expected_verdict

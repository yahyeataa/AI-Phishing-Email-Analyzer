# API Reference

## `GET /api/health`
Returns service health status.

**Response (`200 OK`):**
```json
{
  "status": "ok"
}
```

---

## `POST /api/analyze`
Analyzes a raw email string or an uploaded `.eml` file (maximum size: 1 MB).

### Request Options

1. **JSON (`Content-Type: application/json`)**
```json
{
  "raw_email": "From: security@paypa1-support.com\nSubject: Account Suspended\n\n..."
}
```

2. **Multipart Form Data (`Content-Type: multipart/form-data`)**
- Field `file`: `.eml` file (`message/rfc822` or `text/plain`).

### Response (`200 OK`)
```json
{
  "verdict": "Phishing",
  "risk_score": 86,
  "confidence": 0.91,
  "reasons": [
    "Sender domain 'paypa1-support.com' imitates 'paypal.com'",
    "Link points to an IP address instead of a known domain",
    "Urgent language: 'within 24 hours'"
  ],
  "ai_explanation": "This email impersonates PayPal and uses urgency and a lookalike domain to push the user into entering credentials.",
  "recommended_action": "Do not click any links or download attachments. Report the email as phishing and delete it."
}
```

### Error Responses
- `400 Bad Request` — Empty input, missing `file` field, unsupported `Content-Type`, or malformed email without recognizable headers/content.
- `413 Content Too Large` — Input exceeds the 1 MB size cap.

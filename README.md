# AI Phishing Email Analyzer

A web application that analyzes an email and classifies it as **Phishing**, **Suspicious**, or **Legitimate**. It combines rule-based checks (sender and header analysis, link inspection, keyword detection) with a Google Gemini AI assessment, and falls back to rule-based analysis if the AI is unavailable.

## Demo

<video src="docs/demo_video.mp4" controls width="100%"></video>

If the video does not render in your viewer, you can [watch or download the demo video](docs/demo_video.mp4).

## Features
- Paste a raw email or upload an `.eml` file
- Three verdicts: **Phishing**, **Suspicious**, **Legitimate**
- Risk score from 0 to 100
- Header checks: Reply-To mismatch, SPF / DKIM / DMARC results
- URL checks: IP-address links, URL shorteners, mismatched link text, lookalike domains
- Keyword detection for urgency, threats, credential requests, and money requests
- AI explanation and recommended action from Gemini
- Graceful fallback to heuristic-only analysis if the API key is missing or the AI call fails
- Links and HTML from analyzed emails are never fetched or rendered

## How It Works

```
Raw email (paste or .eml)
        │
        ▼
    Parser ──► Header checker ─┐
               URL analyzer  ──┼──► Heuristic scorer (0–100)
               Keyword detector┘            │
                                            ▼
                                 Gemini AI classifier
                                            │
                                            ▼
                                 Verdict logic ──► Phishing / Suspicious / Legitimate
```
| Verdict | Condition |
|---|---|
| **Phishing** | Risk score ≥ 70, or AI says Phishing with confidence ≥ 0.8 |
| **Suspicious** | Risk score 40–69, or AI and heuristics disagree |
| **Legitimate** | Risk score < 40 and AI agrees |

## Tech Stack

- **Backend:** Python 3.11+, FastAPI, Pydantic v2, Uvicorn
- **AI:** Google Gemini API (`google-genai`)
- **Frontend:** HTML, CSS, vanilla JavaScript (no build step)
- **Email parsing:** Python standard library `email`
- **Testing:** pytest

## Quick Start

1. **Create and activate a virtual environment:**
   ```bash
   cd phishing-email-analyzer
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Configure environment variables:**
   ```bash
   cp .env.example .env
   # Edit .env and set GEMINI_API_KEY=your_key_here
   ```

3. **Run the server:**
   ```bash
   uvicorn app.main:app --reload
   ```
   Open `http://127.0.0.1:8000` in your browser.

4. **Run tests:**
   ```bash
   python -m pytest -v tests/
   ```

## Documentation
- [Architecture & Pipeline Design](docs/architecture.md)
- [API Reference](docs/api.md)

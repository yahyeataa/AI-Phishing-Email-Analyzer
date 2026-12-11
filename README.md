# AI Phishing Email Analyzer

A FastAPI + vanilla JavaScript web application that analyzes raw emails or `.eml` files using a hybrid pipeline: deterministic security heuristics combined with Google Gemini structured JSON classification.

## Features
- **Input modes:** Paste raw email text (headers + body) or upload/drag-and-drop an `.eml` file (capped at 1 MB).
- **Safe static inspection:** Never renders HTML, executes scripts, or fetches/visits links from analyzed emails.
- **Parallel heuristic checks:**
  - Header checks (`From` vs. `Reply-To` domain mismatch, sender lookalike domains, SPF/DKIM/DMARC `Authentication-Results`)
  - URL analysis (IP-address URLs, URL shorteners, mismatched anchor text vs. `href`, lookalike domains, excessive subdomains)
  - Keyword detection (configurable urgency, threats, credential requests, and financial requests in `data/keywords.json`)
- **AI classification + graceful fallback:** Uses `google-genai` structured JSON output and falls back cleanly to heuristic-only scoring if `GEMINI_API_KEY` is missing or an API call fails.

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

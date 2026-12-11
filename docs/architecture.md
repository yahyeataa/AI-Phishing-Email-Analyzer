# Architecture

## Analysis Pipeline

```
Raw Email / .eml Upload (<= 1 MB)
        │
        ▼
  app/core/parser.py  (Python stdlib email + safe HTML stripping)
        │
        ├──────────────────┬──────────────────┐
        ▼                  ▼                  ▼
header_checker.py   url_analyzer.py   keyword_detector.py   (run in parallel)
        │                  │                  │
        └──────────────────┴──────────────────┘
                           │
                           ▼
                 heuristic_scorer.py  (0–100 risk score + reasons)
                           │
                           ▼
                  ai_classifier.py    (Gemini structured JSON or fallback)
                           │
                           ▼
                    verdict.py        (Phishing / Suspicious / Legitimate)
```

## Design Decisions
1. **Static-only inspection:** `parser.py` and `url_analyzer.py` never fetch remote URLs or execute HTML/JavaScript. HTML `<script>`, `<style>`, and `<noscript>` blocks are stripped via `html.parser.HTMLParser`.
2. **Externalized keywords:** All keyword phrases, categories, and weights live in `data/keywords.json` so security rules can be tuned without code changes.
3. **Resilient AI layer:** `ai_classifier.py` uses `google-genai` with Pydantic `response_schema` for strict JSON output. If `GEMINI_API_KEY` is unset or the API fails, `verdict.py` automatically falls back to heuristic-only classification and explains that the AI layer was skipped.
4. **Verdict combination rules:**
   - **Phishing:** `risk_score >= 70`, OR AI verdict is `Phishing` with `confidence >= 0.8`.
   - **Suspicious:** `risk_score` is `40–69`, OR heuristic and AI labels disagree.
   - **Legitimate:** `risk_score < 40` AND AI agrees.
5. **XSS-safe frontend:** All email-derived fields and reasons are rendered with `textContent` and `createElement` rather than `innerHTML`.

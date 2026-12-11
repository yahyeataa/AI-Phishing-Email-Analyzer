"""Keyword and social-engineering phrase detector backed by data/keywords.json."""

from functools import lru_cache
import json
from pathlib import Path
import re

from pydantic import BaseModel, Field

from app.config import get_settings
from app.core.parser import ParsedEmail


class KeywordMatch(BaseModel):
    """Represents a matched keyword or phrase."""

    category: str
    keyword: str
    weight: int


class KeywordDetectionResult(BaseModel):
    """Aggregated keyword detection output."""

    score: int = 0
    reasons: list[str] = Field(default_factory=list)
    matches: list[KeywordMatch] = Field(default_factory=list)


_CATEGORY_LABELS: dict[str, str] = {
    "urgency": "Urgent language",
    "threats": "Threatening language",
    "credential_requests": "Credential request",
    "money_requests": "Financial/payment request",
}


@lru_cache(maxsize=4)
def _load_keywords_config(path_str: str) -> dict:
    """Load keyword categories and weights from JSON file."""
    path = Path(path_str)
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def detect_keywords(
    parsed: ParsedEmail,
    keywords_path: Path | None = None,
) -> KeywordDetectionResult:
    """Detect weighted phishing keywords in subject and body text."""
    path = keywords_path or get_settings().keywords_path
    config = _load_keywords_config(str(path))
    categories: dict = config.get("categories", {})

    searchable = f"{parsed.subject}\n{parsed.clean_text}".lower()
    matches: list[KeywordMatch] = []
    reasons: list[str] = []
    total_score = 0

    for category, data in categories.items():
        weight = int(data.get("weight", 10))
        max_matches = int(data.get("max_matches", 2))
        keywords: list[str] = data.get("keywords", [])

        category_hits = 0
        for phrase in keywords:
            phrase_lower = phrase.lower().strip()
            if not phrase_lower:
                continue
            pattern = rf"\b{re.escape(phrase_lower)}\b"
            if re.search(pattern, searchable):
                matches.append(
                    KeywordMatch(category=category, keyword=phrase, weight=weight)
                )
                label = _CATEGORY_LABELS.get(category, category.replace("_", " ").title())
                reasons.append(f"{label}: '{phrase}'")
                if category_hits < max_matches:
                    total_score += weight
                category_hits += 1

    return KeywordDetectionResult(
        score=total_score,
        reasons=reasons,
        matches=matches,
    )

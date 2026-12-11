"""Text cleaning, HTML stripping, and email/URL extraction helpers."""

from email.utils import parseaddr
from html import unescape
from html.parser import HTMLParser
import re

_URL_PATTERN = re.compile(
    r"https?://[^\s<>\"'\]\)]+",
    re.IGNORECASE,
)


class _SafeHTMLTextExtractor(HTMLParser):
    """Extract visible text and anchor links from HTML without executing scripts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._text_parts: list[str] = []
        self._skip_depth: int = 0
        self._in_anchor: bool = False
        self._current_href: str = ""
        self._current_anchor_text: list[str] = []
        self.anchors: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in {"script", "style", "noscript"}:
            self._skip_depth += 1
            return
        if tag_lower in {"p", "br", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"}:
            self._text_parts.append(" ")
        if tag_lower == "a" and self._skip_depth == 0:
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            href = attr_map.get("href", "").strip()
            if href:
                self._in_anchor = True
                self._current_href = href
                self._current_anchor_text = []

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower in {"script", "style", "noscript"} and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if tag_lower == "a" and self._in_anchor:
            anchor_text = normalize_whitespace("".join(self._current_anchor_text))
            self.anchors.append((self._current_href, anchor_text))
            self._in_anchor = False
            self._current_href = ""
            self._current_anchor_text = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        self._text_parts.append(data)
        if self._in_anchor:
            self._current_anchor_text.append(data)

    def get_text(self) -> str:
        """Return extracted plain text."""
        return normalize_whitespace(unescape("".join(self._text_parts)))


def normalize_whitespace(text: str) -> str:
    """Collapse repeated whitespace into single spaces and strip ends."""
    return re.sub(r"\s+", " ", text).strip()


def strip_html(html_text: str) -> str:
    """Strip HTML tags, scripts, and styles into clean plain text."""
    if not html_text:
        return ""
    extractor = _SafeHTMLTextExtractor()
    extractor.feed(html_text)
    extractor.close()
    return extractor.get_text()


def extract_anchor_links_from_html(html_text: str) -> list[tuple[str, str]]:
    """Return (href, anchor_text) pairs from HTML anchor tags."""
    if not html_text:
        return []
    extractor = _SafeHTMLTextExtractor()
    extractor.feed(html_text)
    extractor.close()
    return extractor.anchors


def extract_links_from_text(text: str) -> list[str]:
    """Extract HTTP/HTTPS URLs from plain text."""
    if not text:
        return []
    matches = _URL_PATTERN.findall(text)
    return [m.rstrip(".,;:!?") for m in matches]


def extract_email_address(header_value: str) -> str:
    """Extract normalized lowercase email address from a header value."""
    if not header_value:
        return ""
    _, addr = parseaddr(header_value)
    return addr.strip().lower()


def extract_domain(email_or_header: str) -> str:
    """Extract lowercase domain from an email address or header string."""
    addr = extract_email_address(email_or_header)
    if "@" not in addr:
        return ""
    return addr.rsplit("@", 1)[1].strip().lower()


_KNOWN_BRANDS: dict[str, str] = {
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "google": "google.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "chase": "chase.com",
    "bankofamerica": "bankofamerica.com",
    "wellsfargo": "wellsfargo.com",
    "citibank": "citibank.com",
    "dropbox": "dropbox.com",
    "docusign": "docusign.com",
    "linkedin": "linkedin.com",
    "instagram": "instagram.com",
    "facebook": "facebook.com",
}

_LEET_TRANSLATION = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
})


def _levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j] + 1, prev[j + 1] + 1, prev[j] + cost))
        prev = curr
    return prev[-1]


def detect_lookalike_domain(domain: str) -> str | None:
    """Return the imitated official domain if `domain` looks like a brand spoof, else None."""
    clean = domain.strip().lower().rstrip(".")
    if not clean:
        return None

    parts = clean.split(".")
    if len(parts) < 2:
        return None
    registrable = ".".join(parts[-2:])

    for brand, official_domain in _KNOWN_BRANDS.items():
        if clean == official_domain or clean.endswith(f".{official_domain}"):
            continue

        # Check hyphenated or compound impersonation (e.g. paypal-security.com, paypa1-support.com)
        normalized_domain = registrable.replace("-", "").translate(_LEET_TRANSLATION)
        if brand in normalized_domain:
            return official_domain

        # Check homoglyph / 1-char typo on the second-level label (e.g. paypa1.com, micros0ft.com)
        sld = parts[-2]
        normalized_sld = sld.translate(_LEET_TRANSLATION)
        if normalized_sld == brand and sld != brand:
            return official_domain
        if len(brand) >= 5 and _levenshtein(sld, brand) == 1:
            return official_domain
        # Also handle 'rn' -> 'm' substitution (e.g. arnazon -> amazon)
        if "rn" in sld and sld.replace("rn", "m") == brand:
            return official_domain

    return None

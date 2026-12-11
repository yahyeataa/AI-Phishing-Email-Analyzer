"""Email parser for raw text and .eml byte payloads."""

from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from typing import Literal

from pydantic import BaseModel, Field

from app.utils.text_utils import (
    extract_anchor_links_from_html,
    extract_domain,
    extract_email_address,
    extract_links_from_text,
    normalize_whitespace,
    strip_html,
)

_RECOGNIZED_EMAIL_HEADERS = {
    "from",
    "to",
    "subject",
    "date",
    "reply-to",
    "return-path",
    "received",
    "message-id",
    "mime-version",
    "content-type",
    "authentication-results",
}


class EmailParseError(ValueError):
    """Raised when email input is empty or malformed."""


class ExtractedLink(BaseModel):
    """Represents a URL found in the email body."""

    url: str
    text: str | None = None
    source: Literal["text", "html"] = "text"


class ParsedEmail(BaseModel):
    """Structured representation of a parsed email."""

    sender: str = ""
    sender_email: str = ""
    sender_domain: str = ""
    reply_to: str = ""
    reply_to_email: str = ""
    reply_to_domain: str = ""
    subject: str = ""
    body_text: str = ""
    body_html: str = ""
    clean_text: str = ""
    headers: dict[str, list[str]] = Field(default_factory=dict)
    links: list[ExtractedLink] = Field(default_factory=list)


def _decode_part_payload(part: EmailMessage) -> str:
    """Safely decode an email part payload to string."""
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
        if isinstance(content, bytes):
            return content.decode("utf-8", errors="replace")
    except Exception:
        pass

    payload = part.get_payload(decode=True)
    if isinstance(payload, bytes):
        charset = part.get_content_charset() or "utf-8"
        return payload.decode(charset, errors="replace")
    if isinstance(payload, str):
        return payload
    return ""


def _extract_bodies(msg: EmailMessage) -> tuple[str, str]:
    """Extract plain text and HTML bodies from an EmailMessage."""
    text_parts: list[str] = []
    html_parts: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disposition = (part.get_content_disposition() or "").lower()
            if disposition == "attachment":
                continue
            content_type = part.get_content_type().lower()
            if content_type == "text/plain":
                text_parts.append(_decode_part_payload(part))
            elif content_type == "text/html":
                html_parts.append(_decode_part_payload(part))
    else:
        content_type = msg.get_content_type().lower()
        decoded = _decode_part_payload(msg)
        if content_type == "text/html":
            html_parts.append(decoded)
        else:
            text_parts.append(decoded)

    return "\n".join(text_parts).strip(), "\n".join(html_parts).strip()


def _collect_links(body_text: str, body_html: str) -> list[ExtractedLink]:
    """Collect deduplicated links from plain text and HTML bodies."""
    links: list[ExtractedLink] = []
    seen: set[tuple[str, str | None]] = set()

    for href, anchor_text in extract_anchor_links_from_html(body_html):
        if not href.lower().startswith(("http://", "https://")):
            continue
        key = (href, anchor_text or None)
        if key not in seen:
            seen.add(key)
            links.append(ExtractedLink(url=href, text=anchor_text or None, source="html"))

    for url in extract_links_from_text(body_text):
        if any(existing.url == url for existing in links):
            continue
        key = (url, None)
        if key not in seen:
            seen.add(key)
            links.append(ExtractedLink(url=url, text=None, source="text"))

    return links


def parse_email(raw_input: str | bytes) -> ParsedEmail:
    """Parse raw email text or .eml bytes into a structured ParsedEmail."""
    if isinstance(raw_input, str):
        if "\x00" in raw_input:
            raise EmailParseError("Malformed email input: contains null bytes.")
        raw_str = raw_input.strip()
        if not raw_str:
            raise EmailParseError("Email input is empty.")
        raw_bytes = raw_input.lstrip("\ufeff").encode("utf-8", errors="replace")
    elif isinstance(raw_input, bytes):
        if b"\x00" in raw_input:
            raise EmailParseError("Malformed email input: contains null bytes.")
        if not raw_input.strip():
            raise EmailParseError("Email input is empty.")
        raw_bytes = raw_input.lstrip(b"\xef\xbb\xbf")
    else:
        raise EmailParseError("Email input must be string or bytes.")

    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    headers: dict[str, list[str]] = {}
    for key, value in msg.raw_items():
        lower_key = key.lower()
        headers.setdefault(lower_key, []).append(str(value).strip())

    has_recognized_header = any(h in _RECOGNIZED_EMAIL_HEADERS for h in headers)
    if not has_recognized_header:
        raise EmailParseError(
            "Malformed email input: no recognized email headers found (e.g., From, Subject, Date)."
        )

    sender = str(msg.get("From", "") or "").strip()
    reply_to = str(msg.get("Reply-To", "") or "").strip()
    subject = str(msg.get("Subject", "") or "").strip()

    body_text, body_html = _extract_bodies(msg)
    if body_text:
        clean_text = normalize_whitespace(body_text)
    elif body_html:
        clean_text = strip_html(body_html)
    else:
        clean_text = ""

    if not subject and not clean_text:
        raise EmailParseError("Malformed email input: email has no subject or body content.")

    links = _collect_links(body_text, body_html)

    return ParsedEmail(
        sender=sender,
        sender_email=extract_email_address(sender),
        sender_domain=extract_domain(sender),
        reply_to=reply_to,
        reply_to_email=extract_email_address(reply_to),
        reply_to_domain=extract_domain(reply_to),
        subject=subject,
        body_text=body_text,
        body_html=body_html,
        clean_text=clean_text,
        headers=headers,
        links=links,
    )

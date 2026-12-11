"""API route definitions."""

import asyncio

from fastapi import APIRouter, HTTPException, Request, status

from app.api.schemas import AnalyzeEmailRequest, AnalyzeEmailResponse, HealthResponse
from app.config import get_settings
from app.core.ai_classifier import classify_email
from app.core.header_checker import check_headers
from app.core.heuristic_scorer import score_email
from app.core.keyword_detector import detect_keywords
from app.core.parser import EmailParseError, parse_email
from app.core.url_analyzer import analyze_urls
from app.core.verdict import combine_verdict

router = APIRouter(prefix="/api", tags=["api"])


@router.get("/health", response_model=HealthResponse)
async def health_check() -> HealthResponse:
    """Return service health status."""
    return HealthResponse(status="ok")


async def _extract_raw_payload(request: Request, max_bytes: int) -> str | bytes:
    """Extract raw email text or .eml bytes from JSON or multipart form-data."""
    content_type = (request.headers.get("content-type") or "").lower()

    if "multipart/form-data" in content_type:
        form = await request.form()
        upload = form.get("file")
        if upload is None or not hasattr(upload, "read"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Multipart request must include a 'file' field with an .eml file.",
            )
        raw_bytes = await upload.read(max_bytes + 1)
        if len(raw_bytes) > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Uploaded file exceeds maximum allowed size of {max_bytes} bytes.",
            )
        if not raw_bytes.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded .eml file is empty.",
            )
        return raw_bytes

    if "application/json" in content_type:
        body_bytes = await request.body()
        if len(body_bytes) > max_bytes * 2:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Request payload exceeds maximum allowed size of {max_bytes} bytes.",
            )
        try:
            data = await request.json()
            req = AnalyzeEmailRequest.model_validate(data)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid JSON request body: {exc}",
            ) from exc

        if len(req.raw_email.encode("utf-8")) > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Email input exceeds maximum allowed size of {max_bytes} bytes.",
            )
        return req.raw_email

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Unsupported Content-Type. Send application/json or multipart/form-data.",
    )


@router.post("/analyze", response_model=AnalyzeEmailResponse)
async def analyze_email(request: Request) -> AnalyzeEmailResponse:
    """Analyze a raw email or uploaded .eml file and return a phishing verdict."""
    settings = get_settings()
    raw_payload = await _extract_raw_payload(request, settings.max_email_size_bytes)

    try:
        parsed = parse_email(raw_payload)
    except EmailParseError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    header_res, url_res, keyword_res = await asyncio.gather(
        asyncio.to_thread(check_headers, parsed),
        asyncio.to_thread(analyze_urls, parsed),
        asyncio.to_thread(detect_keywords, parsed, settings.keywords_path),
    )

    heuristic = score_email(header_res, url_res, keyword_res)
    ai_result = await asyncio.to_thread(classify_email, parsed, heuristic)
    final = combine_verdict(heuristic, ai_result)

    return AnalyzeEmailResponse(
        verdict=final.verdict,
        risk_score=final.risk_score,
        confidence=final.confidence,
        reasons=final.reasons,
        ai_explanation=final.ai_explanation,
        recommended_action=final.recommended_action,
    )

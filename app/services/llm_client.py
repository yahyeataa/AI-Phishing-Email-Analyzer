"""Wrapper around the Google Gemini API (google-genai SDK)."""

from typing import TypeVar

from google import genai
from google.genai import types
from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)


class LLMClientError(RuntimeError):
    """Raised when the Gemini API call fails or returns invalid structured output."""


class GeminiClient:
    """Thin wrapper for calling Gemini with structured JSON output."""

    def __init__(self, api_key: str, model: str = "gemini-3.5-flash-lite") -> None:
        if not api_key:
            raise LLMClientError("GEMINI_API_KEY is missing.")
        self._model = model
        self._client = genai.Client(api_key=api_key)

    def generate_structured(
        self,
        prompt: str,
        response_schema: type[T],
        system_instruction: str | None = None,
    ) -> T:
        """Send a prompt to Gemini and validate the structured JSON response."""
        try:
            config = types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=response_schema,
                temperature=0.1,
                system_instruction=system_instruction,
            )
            response = self._client.models.generate_content(
                model=self._model,
                contents=prompt,
                config=config,
            )
        except Exception as exc:
            raise LLMClientError(f"Gemini API request failed: {exc}") from exc

        parsed = getattr(response, "parsed", None)
        if parsed is not None:
            try:
                return response_schema.model_validate(parsed)
            except Exception as exc:
                raise LLMClientError(f"Invalid parsed Gemini response: {exc}") from exc

        raw_text = getattr(response, "text", None) or ""
        if not raw_text.strip():
            raise LLMClientError("Gemini returned an empty response.")

        try:
            return response_schema.model_validate_json(raw_text)
        except Exception as exc:
            raise LLMClientError(f"Failed to parse Gemini JSON response: {exc}") from exc

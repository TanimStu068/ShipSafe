"""Gemini provider, built on Google's official ``google-genai`` SDK.

Only the server ever imports this module. ``GEMINI_API_KEY`` and
``GEMINI_MODEL`` are read from the environment, so the key is never in the
browser bundle, never in a log line, and never in git.

What this module does:

- It asks Gemini for a structured answer through **function calling**: one
  function is declared, the model is forced to call it, and the arguments of
  that call are the answer. That is why the chosen model has to support
  function calling, and it is why a reply that arrives as prose instead of a
  call is rejected rather than guessed at.
- It turns every failure into a short, plain message that is safe to show a
  reader: a rate limit, a timeout, and an unusable reply are three different
  messages, and none of them contains the key or the request.

Nothing here decides a verdict, adds a finding, or removes one. It returns
words about a finding that ShipSafe already stored.
"""

from __future__ import annotations

from typing import Any, Protocol

from .config import GeminiSettings

# Read from Google's model documentation when this provider was written
# (https://ai.google.dev/gemini-api/docs/choosing-a-model and
# https://ai.google.dev/gemini-api/docs/models/gemini-3.5-flash-lite):
# `gemini-3.5-flash-lite` is available on the free API tier and supports
# function calling. Model names change, so check those pages before changing
# this value.
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"

# One request only. A retry loop would spend a reader's wait on a quota that
# is already exhausted, so a rate limit is reported instead of retried.
DEFAULT_TIMEOUT_MS = 20_000

FUNCTION_NAME = "record_answer"


class GeminiUnavailable(Exception):
    """Gemini could not answer, with a message that is safe to show."""


RATE_LIMIT_MESSAGE = (
    "Gemini's rate limit was reached, so no model text was produced. "
    "Wait a minute and try again, or read ShipSafe's own built-in text."
)
TIMEOUT_MESSAGE = (
    "Gemini did not answer in time, so no model text was produced. "
    "Try again, or read ShipSafe's own built-in text."
)
INVALID_REPLY_MESSAGE = (
    "Gemini answered in a shape ShipSafe cannot use, so no model text was "
    "produced. ShipSafe's own built-in text is shown instead."
)
UNREACHABLE_MESSAGE = (
    "Gemini could not be reached, so no model text was produced. "
    "Check the server's network connection, or read ShipSafe's own built-in text."
)
REFUSED_MESSAGE = (
    "Gemini refused the request. Check that GEMINI_API_KEY is valid and that "
    "GEMINI_MODEL names a model your project can use."
)


class StructuredModel(Protocol):
    """One model call that must come back as a mapping of named fields."""

    def request(
        self, *, system: str, user: str, schema: dict[str, Any], timeout_ms: int
    ) -> dict[str, Any]: ...


def _field_schema(detail: Any) -> Any:
    """One answer field, described as a Gemini schema."""
    from google.genai import types

    kind = detail.get("type", "string") if isinstance(detail, dict) else "string"
    description = str(detail.get("description", "")) if isinstance(detail, dict) else ""
    if kind == "array":
        return types.Schema(
            type=types.Type.ARRAY,
            description=description,
            items=types.Schema(type=types.Type.STRING),
        )
    return types.Schema(type=types.Type.STRING, description=description)


def _function_declaration(schema: dict[str, Any]) -> Any:
    """Build the one function the model is allowed to call.

    The answer's shape is expressed as the function's parameters, so a reply
    that is not a call to this function is not an answer at all.
    """
    from google.genai import types

    return types.FunctionDeclaration(
        name=FUNCTION_NAME,
        description="Return the answer as structured fields.",
        parameters=types.Schema(
            type=types.Type.OBJECT,
            properties={field: _field_schema(detail) for field, detail in schema.items()},
            required=list(schema),
        ),
    )


class GeminiModel:
    """The real Gemini client, using the official SDK."""

    def __init__(self, settings: GeminiSettings, client: Any | None = None) -> None:
        if not settings.configured:
            raise GeminiUnavailable("Gemini is not configured.")
        self._settings = settings
        self._client = client

    def _client_for_call(self) -> Any:
        if self._client is not None:
            return self._client
        from google import genai

        # The key is passed to the SDK and nowhere else: not into a log, not
        # into an exception message, and never into a response.
        return genai.Client(api_key=self._settings.api_key)

    def request(
        self, *, system: str, user: str, schema: dict[str, Any], timeout_ms: int
    ) -> dict[str, Any]:
        from google.genai import errors as genai_errors
        from google.genai import types

        config = types.GenerateContentConfig(
            system_instruction=system,
            temperature=0,
            tools=[types.Tool(function_declarations=[_function_declaration(schema)])],
            tool_config=types.ToolConfig(
                function_calling_config=types.FunctionCallingConfig(
                    mode=types.FunctionCallingConfigMode.ANY,
                    allowed_function_names=[FUNCTION_NAME],
                )
            ),
            http_options=types.HttpOptions(timeout=timeout_ms),
        )
        client = self._client_for_call()
        try:
            response = client.models.generate_content(
                model=self._settings.model, contents=user, config=config
            )
        except genai_errors.ClientError as error:
            raise GeminiUnavailable(_client_error_message(error)) from None
        except genai_errors.ServerError:
            raise GeminiUnavailable(UNREACHABLE_MESSAGE) from None
        except Exception as error:  # noqa: BLE001 - classified below, never shown raw
            raise GeminiUnavailable(_other_error_message(error)) from None
        finally:
            # The SDK closes a client as soon as nothing refers to it, which
            # would close the connection mid-request. The client built here is
            # closed by hand once the request is over, and a client handed in
            # by a caller is left alone.
            if self._client is None:
                close = getattr(client, "close", None)
                if callable(close):
                    close()
        return _answer_from_response(response)


def _client_error_message(error: Any) -> str:
    code = getattr(error, "code", None)
    if code == 429:
        return RATE_LIMIT_MESSAGE
    if code in (400, 401, 403, 404):
        return REFUSED_MESSAGE
    return UNREACHABLE_MESSAGE


def _other_error_message(error: Exception) -> str:
    # The SDK does not wrap a transport timeout, so the HTTP library's own
    # timeout classes are matched as well as anything named like one.
    name = type(error).__name__.lower()
    if "timeout" in name or "timedout" in name or _is_transport_timeout(error):
        return TIMEOUT_MESSAGE
    return UNREACHABLE_MESSAGE


def _is_transport_timeout(error: Exception) -> bool:
    try:
        import httpx
    except ImportError:  # pragma: no cover - httpx is a pinned dependency
        return False
    return isinstance(error, httpx.TimeoutException)


def _answer_from_response(response: Any) -> dict[str, Any]:
    """Pull the arguments of the one allowed function call out of the reply."""
    calls = getattr(response, "function_calls", None) or []
    if not calls:
        raise GeminiUnavailable(INVALID_REPLY_MESSAGE)
    call = calls[0]
    if getattr(call, "name", "") != FUNCTION_NAME:
        raise GeminiUnavailable(INVALID_REPLY_MESSAGE)
    arguments = getattr(call, "args", None)
    if not isinstance(arguments, dict):
        raise GeminiUnavailable(INVALID_REPLY_MESSAGE)
    return arguments


__all__ = [
    "DEFAULT_GEMINI_MODEL",
    "DEFAULT_TIMEOUT_MS",
    "FUNCTION_NAME",
    "GeminiModel",
    "GeminiSettings",
    "GeminiUnavailable",
    "INVALID_REPLY_MESSAGE",
    "RATE_LIMIT_MESSAGE",
    "REFUSED_MESSAGE",
    "StructuredModel",
    "TIMEOUT_MESSAGE",
    "UNREACHABLE_MESSAGE",
]

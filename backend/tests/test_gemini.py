"""Tests for the Gemini provider.

Three things matter here and are tested directly:

- the provider uses Google's official ``google-genai`` SDK and asks for the
  answer through a forced function call;
- a rate limit, a timeout and an unusable reply each become their own clear
  message, and no message contains the key or the request;
- a scan needs no key: with nothing configured, ShipSafe's own text is returned
  and no SDK client is ever built.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from app.ai import (
    EXPLANATION_SCHEMA,
    SOURCE_AI,
    SOURCE_BUILTIN,
    explain_finding,
    mask_for_request,
)
from app.config import GeminiSettings, load_gemini_settings
from app.fixes import FIX_SCHEMA, plan_code_fix
from app.gemini import (
    BUSY_MESSAGE,
    DEFAULT_GEMINI_MODEL,
    DEFAULT_TIMEOUT_MS,
    FUNCTION_NAME,
    INVALID_REPLY_MESSAGE,
    MAX_ATTEMPTS,
    RATE_LIMIT_MESSAGE,
    REFUSED_MESSAGE,
    TIMEOUT_MESSAGE,
    UNREACHABLE_MESSAGE,
    GeminiModel,
    GeminiUnavailable,
)
from app.models import Finding, ScannerName, Severity, make_fingerprint

GEMINI_KEY = "AIza" + "S" * 35


def finding(rule: str = "python-subprocess-shell-true") -> Finding:
    return Finding(
        scanner=ScannerName.RISKY_CODE,
        rule=rule,
        severity=Severity.HIGH,
        file="app/report.py",
        line=5,
        masked_snippet='return subprocess.check_output("tar " + name, shell=True)',
        fingerprint=make_fingerprint(ScannerName.RISKY_CODE, rule, "app/report.py", "shell"),
    )


def settings(model: str = "gemini-3.5-flash-lite") -> GeminiSettings:
    return GeminiSettings(api_key=GEMINI_KEY, model=model)


# --- A client that stands in for the SDK, with no network -------------------


class FakeCall:
    def __init__(self, name: str, args: Any) -> None:
        self.name = name
        self.args = args


class FakeResponse:
    def __init__(self, calls: list[FakeCall] | None = None) -> None:
        self.function_calls = calls or []


class FakeModels:
    def __init__(self, response: Any = None, error: Exception | None = None) -> None:
        self.response = response
        self.error = error
        self.calls: list[dict[str, Any]] = []

    def generate_content(self, *, model: str, contents: Any, config: Any) -> Any:
        self.calls.append({"model": model, "contents": contents, "config": config})
        if self.error is not None:
            raise self.error
        return self.response


class FakeClient:
    def __init__(self, models: FakeModels) -> None:
        self.models = models
        self.closed = 0

    def close(self) -> None:
        self.closed += 1


def client_for(response: Any = None, error: Exception | None = None) -> tuple[FakeClient, FakeModels]:
    models = FakeModels(response=response, error=error)
    return FakeClient(models), models


def answer_call(**fields: Any) -> FakeResponse:
    return FakeResponse([FakeCall(FUNCTION_NAME, fields)])


def good_answer() -> FakeResponse:
    return answer_call(
        title="A command is run through a shell",
        why="A value from outside can start another command.",
        fix="Pass the command as a list and leave shell off.",
    )


# --- The official SDK is what is used ---------------------------------------


def test_the_default_model_is_the_documented_free_tier_model() -> None:
    # Read from Google's model documentation when this was written: available
    # on the free tier and supports function calling.
    assert DEFAULT_GEMINI_MODEL == "gemini-3.5-flash-lite"


def test_the_sdk_is_asked_for_one_forced_function_call() -> None:
    from google.genai import types

    client, models = client_for(good_answer())
    GeminiModel(settings(), client=client).request(
        system="system", user="user", schema=EXPLANATION_SCHEMA, timeout_ms=DEFAULT_TIMEOUT_MS
    )

    config = models.calls[0]["config"]
    assert isinstance(config, types.GenerateContentConfig)
    declaration = config.tools[0].function_declarations[0]
    assert declaration.name == FUNCTION_NAME
    # Every answer field is a required parameter of that one function.
    assert set(declaration.parameters.required) == {"title", "why", "fix"}
    mode = config.tool_config.function_calling_config
    assert mode.mode == types.FunctionCallingConfigMode.ANY
    assert mode.allowed_function_names == [FUNCTION_NAME]


def test_the_timeout_is_passed_to_the_sdk_in_milliseconds() -> None:
    client, models = client_for(good_answer())
    GeminiModel(settings(), client=client).request(
        system="s", user="u", schema=EXPLANATION_SCHEMA, timeout_ms=1234
    )
    assert models.calls[0]["config"].http_options.timeout == 1234


def test_a_client_handed_in_by_a_caller_is_never_closed() -> None:
    client, _ = client_for(good_answer())
    model = GeminiModel(settings(), client=client)
    model.request(system="s", user="u", schema=EXPLANATION_SCHEMA, timeout_ms=1000)
    model.request(system="s", user="u", schema=EXPLANATION_SCHEMA, timeout_ms=1000)
    assert client.closed == 0


def test_a_client_shipsafe_builds_itself_is_closed_after_each_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The SDK closes a client as soon as nothing refers to it.

    A client created inside a request expression was being collected while the
    request was still running, and every call after the first failed with
    "Cannot send a request, as the client has been closed." Each request now
    holds its own client and closes it when the request is over.
    """
    built: list[FakeClient] = []

    class RecordingModels(FakeModels):
        def generate_content(self, *, model: str, contents: Any, config: Any) -> Any:
            # A closed client cannot send, exactly as the SDK reports it.
            if self.owner.closed:
                raise RuntimeError("Cannot send a request, as the client has been closed.")
            return super().generate_content(model=model, contents=contents, config=config)

    def build(**_: Any) -> FakeClient:
        models = RecordingModels(good_answer())
        client = FakeClient(models)
        models.owner = client  # type: ignore[attr-defined]
        built.append(client)
        return client

    monkeypatch.setattr("google.genai.Client", build)
    gemini = GeminiModel(settings())
    for _ in range(3):
        answer = gemini.request(
            system="s", user="u", schema=EXPLANATION_SCHEMA, timeout_ms=1000
        )
        assert answer["title"] == "A command is run through a shell"
    # One client per request, each closed once it was done.
    assert len(built) == 3
    assert [client.closed for client in built] == [1, 1, 1]


def test_the_model_name_comes_from_settings_and_the_key_never_leaves_the_server() -> None:
    client, models = client_for(good_answer())
    GeminiModel(settings("gemini-3.5-flash-lite"), client=client).request(
        system="s", user="u", schema=EXPLANATION_SCHEMA, timeout_ms=1000
    )
    sent = json.dumps(
        {
            "model": models.calls[0]["model"],
            "contents": models.calls[0]["contents"],
            "system": models.calls[0]["config"].system_instruction,
        }
    )
    assert models.calls[0]["model"] == "gemini-3.5-flash-lite"
    assert GEMINI_KEY not in sent


# --- Settings come from the environment only --------------------------------


def test_settings_come_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", GEMINI_KEY)
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
    loaded = load_gemini_settings()
    assert loaded.configured is True
    assert loaded.model == "gemini-3.5-flash-lite"


def test_the_model_falls_back_to_the_documented_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", GEMINI_KEY)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    assert load_gemini_settings().model == DEFAULT_GEMINI_MODEL


def test_without_a_key_gemini_is_not_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    assert load_gemini_settings().configured is False


def test_an_unconfigured_client_refuses_rather_than_building_an_sdk_client() -> None:
    with pytest.raises(GeminiUnavailable):
        GeminiModel(GeminiSettings(api_key="", model=""))


# --- Failures each get their own clear message ------------------------------


def sdk_error(code: int) -> Exception:
    from google.genai import errors

    return errors.ClientError(code, {"error": {"message": "detail from Google"}})


def test_a_rate_limit_becomes_the_rate_limit_message() -> None:
    client, _ = client_for(error=sdk_error(429))
    with pytest.raises(GeminiUnavailable) as raised:
        GeminiModel(settings(), client=client).request(
            system="s", user="u", schema=EXPLANATION_SCHEMA, timeout_ms=1000
        )
    assert str(raised.value) == RATE_LIMIT_MESSAGE


def test_a_refused_request_names_the_two_settings_to_check() -> None:
    client, _ = client_for(error=sdk_error(403))
    with pytest.raises(GeminiUnavailable) as raised:
        GeminiModel(settings(), client=client).request(
            system="s", user="u", schema=EXPLANATION_SCHEMA, timeout_ms=1000
        )
    assert str(raised.value) == REFUSED_MESSAGE
    assert "GEMINI_API_KEY" in str(raised.value)
    assert GEMINI_KEY not in str(raised.value)


def test_a_transport_timeout_becomes_the_timeout_message() -> None:
    import httpx

    client, _ = client_for(error=httpx.ReadTimeout("timed out"))
    with pytest.raises(GeminiUnavailable) as raised:
        GeminiModel(settings(), client=client).request(
            system="s", user="u", schema=EXPLANATION_SCHEMA, timeout_ms=1000
        )
    assert str(raised.value) == TIMEOUT_MESSAGE


def test_a_server_error_becomes_the_unreachable_message() -> None:
    from google.genai import errors

    client, _ = client_for(error=errors.ServerError(503, {"error": {}}))
    with pytest.raises(GeminiUnavailable) as raised:
        GeminiModel(settings(), client=client).request(
            system="s", user="u", schema=EXPLANATION_SCHEMA, timeout_ms=1000
        )
    assert str(raised.value) == UNREACHABLE_MESSAGE


def busy_error() -> Exception:
    """Google's own answer to a model that is too busy to answer now."""
    from google.genai import errors

    return errors.ServerError(
        503,
        {
            "error": {
                "code": 503,
                "message": (
                    "This model is currently experiencing high demand. Spikes in "
                    "demand are usually temporary. Please try again later."
                ),
                "status": "UNAVAILABLE",
            }
        },
    )


def test_a_busy_model_is_asked_again_and_the_second_answer_is_used(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Google says the spike is temporary, so a busy answer is retried."""
    monkeypatch.setattr("app.gemini.time.sleep", lambda _seconds: None)

    class BusyThenGood(FakeModels):
        def generate_content(self, *, model: str, contents: Any, config: Any) -> Any:
            self.calls.append({"model": model, "contents": contents, "config": config})
            if len(self.calls) == 1:
                raise busy_error()
            return good_answer()

    models = BusyThenGood()
    answer = GeminiModel(settings(), client=FakeClient(models)).request(
        system="s", user="u", schema=EXPLANATION_SCHEMA, timeout_ms=1000
    )

    assert answer["title"] == "A command is run through a shell"
    assert len(models.calls) == 2


def test_a_model_that_stays_busy_says_so_rather_than_blaming_the_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.gemini.time.sleep", lambda _seconds: None)
    client, models = client_for(error=busy_error())

    with pytest.raises(GeminiUnavailable) as raised:
        GeminiModel(settings(), client=client).request(
            system="s", user="u", schema=EXPLANATION_SCHEMA, timeout_ms=1000
        )

    assert str(raised.value) == BUSY_MESSAGE
    assert "network" not in str(raised.value)
    # A request that keeps failing is reported, never retried forever.
    assert len(models.calls) == MAX_ATTEMPTS


def test_a_rate_limit_is_never_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    """A quota that is already spent would only be spent again."""
    monkeypatch.setattr("app.gemini.time.sleep", lambda _seconds: None)
    client, models = client_for(error=sdk_error(429))

    with pytest.raises(GeminiUnavailable) as raised:
        GeminiModel(settings(), client=client).request(
            system="s", user="u", schema=EXPLANATION_SCHEMA, timeout_ms=1000
        )

    assert str(raised.value) == RATE_LIMIT_MESSAGE
    assert len(models.calls) == 1


def test_a_busy_model_still_falls_back_to_shipsafes_own_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.gemini.time.sleep", lambda _seconds: None)
    client, _ = client_for(error=busy_error())

    result = explain_finding(
        finding(), "en", gemini=settings(), model=GeminiModel(settings(), client)
    )

    assert result.source == SOURCE_BUILTIN
    assert result.notice == BUSY_MESSAGE
    assert result.why


@pytest.mark.parametrize(
    "response",
    [
        FakeResponse([]),  # prose instead of a call
        FakeResponse([FakeCall("some_other_function", {"title": "t"})]),
        FakeResponse([FakeCall(FUNCTION_NAME, "not a mapping")]),
    ],
)
def test_an_invalid_reply_is_rejected(response: FakeResponse) -> None:
    client, _ = client_for(response)
    with pytest.raises(GeminiUnavailable) as raised:
        GeminiModel(settings(), client=client).request(
            system="s", user="u", schema=EXPLANATION_SCHEMA, timeout_ms=1000
        )
    assert str(raised.value) == INVALID_REPLY_MESSAGE


def test_no_message_ever_contains_the_key() -> None:
    messages = [
        RATE_LIMIT_MESSAGE,
        TIMEOUT_MESSAGE,
        INVALID_REPLY_MESSAGE,
        UNREACHABLE_MESSAGE,
        REFUSED_MESSAGE,
    ]
    assert all(GEMINI_KEY not in message for message in messages)


# --- The explainer uses it, and still never depends on it -------------------


def test_a_gemini_answer_is_used_and_the_story_stays_shipsafes_own() -> None:
    client, models = client_for(good_answer())
    result = explain_finding(finding(), "en", gemini=settings(), model=GeminiModel(settings(), client))

    assert result.source == SOURCE_AI
    assert result.title == "A command is run through a shell"
    assert result.notice == ""
    # The fixed story is ShipSafe's own text, never the model's.
    assert result.story.wrong
    # The snippet went out masked and wrapped as data.
    assert "<<<CODE" in models.calls[0]["contents"]


def test_a_secret_in_the_snippet_is_masked_before_gemini_is_asked() -> None:
    secret = "AKIA" + "ZXCVBNMASDFGHJKL"
    assert secret not in mask_for_request(f'key = "{secret}"')

    client, models = client_for(good_answer())
    model = GeminiModel(settings(), client=client)
    explain_finding(finding(), "en", gemini=settings(), model=model)
    assert "AKIA" not in json.dumps(models.calls[0]["contents"])


def test_a_rate_limit_falls_back_to_builtin_text_and_says_why() -> None:
    client, _ = client_for(error=sdk_error(429))
    result = explain_finding(
        finding(), "en", gemini=settings(), model=GeminiModel(settings(), client)
    )
    assert result.source == SOURCE_BUILTIN
    assert result.notice == RATE_LIMIT_MESSAGE
    assert result.why


def test_a_timeout_falls_back_to_builtin_text_and_says_why() -> None:
    import httpx

    client, _ = client_for(error=httpx.ReadTimeout("timed out"))
    result = explain_finding(
        finding(), "bn", gemini=settings(), model=GeminiModel(settings(), client)
    )
    assert result.source == SOURCE_BUILTIN
    assert result.language == "bn"
    assert result.notice == TIMEOUT_MESSAGE


def test_an_invalid_reply_falls_back_to_builtin_text_and_says_why() -> None:
    client, _ = client_for(FakeResponse([]))
    result = explain_finding(
        finding(), "en", gemini=settings(), model=GeminiModel(settings(), client)
    )
    assert result.source == SOURCE_BUILTIN
    assert result.notice == INVALID_REPLY_MESSAGE


def test_an_answer_that_claims_the_code_is_safe_is_not_shown() -> None:
    client, _ = client_for(answer_call(title="This code is safe", why="w", fix="f"))
    result = explain_finding(
        finding(), "en", gemini=settings(), model=GeminiModel(settings(), client)
    )
    assert result.source == SOURCE_BUILTIN
    assert "safe" not in result.title.lower()
    assert result.notice


def test_scanning_and_builtin_text_need_no_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    result = explain_finding(finding(), "en")
    assert result.source == SOURCE_BUILTIN
    assert result.notice == ""


# --- Generate fix uses the same provider ------------------------------------


def test_a_gemini_answer_can_propose_a_replacement_line() -> None:
    text = (
        "import subprocess\n"
        "\n"
        "\n"
        "def export(name):\n"
        '    return subprocess.check_output("tar " + name, shell=True)\n'
    )
    record = {
        "rule": "python-subprocess-shell-true",
        "severity": "high",
        "file": "app/report.py",
        "line": 5,
    }
    client, models = client_for(
        answer_call(
            replacement_lines=['    return subprocess.check_output(["tar", name])'],
            why="The command is passed as a list.",
        )
    )
    from app.config import AiSettings

    new_text, note = plan_code_fix(
        record,
        text,
        AiSettings("", "", ""),
        gemini=settings(),
        model=GeminiModel(settings(), client),
    )
    assert 'subprocess.check_output(["tar", name])' in new_text
    assert "The model rewrote this one line." in note
    declaration = models.calls[0]["config"].tools[0].function_declarations[0]
    assert set(declaration.parameters.required) == set(FIX_SCHEMA)


def test_generate_fix_refuses_without_any_model_and_names_both_ways_to_set_one() -> None:
    from app.config import AiSettings
    from app.fixes import FixUnavailable

    with pytest.raises(FixUnavailable) as raised:
        plan_code_fix(
            {"rule": "r", "severity": "high", "file": "app/report.py", "line": 1},
            "print(1)\n",
            AiSettings("", "", ""),
        )
    assert "GEMINI_API_KEY" in str(raised.value)
    assert "Fix with Puku" in str(raised.value)


def test_generate_fix_reports_a_rate_limit_clearly() -> None:
    from app.config import AiSettings
    from app.fixes import FixUnavailable

    client, _ = client_for(error=sdk_error(429))
    with pytest.raises(FixUnavailable) as raised:
        plan_code_fix(
            {
                "rule": "python-subprocess-shell-true",
                "severity": "high",
                "file": "app/report.py",
                "line": 1,
            },
            "subprocess.check_output(name, shell=True)\n",
            AiSettings("", "", ""),
            gemini=settings(),
            model=GeminiModel(settings(), client),
        )
    assert str(raised.value) == RATE_LIMIT_MESSAGE
    assert GEMINI_KEY not in str(raised.value)

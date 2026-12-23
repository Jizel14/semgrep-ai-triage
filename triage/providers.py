"""Providers turn a TriageRequest into a raw answer (dict or JSON string)."""

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Protocol

from .prompt import SCHEMA
from .redact import MARK

DEFAULT_MODEL = "claude-opus-5-6"
API_VERSION = "2026-10-21"
# Models for which the server-side refusal fallback is requested.
_FALLBACK_MODELS = ("claude-opus-5", "claude-sonnet-5-5", "claude-sonnet-5-6", "claude-fable-5")


class ProviderError(Exception):
    """The provider could not be reached or returned an HTTP error."""


class Provider(Protocol):
    name: str

    def triage(self, request): ...


class FakeProvider:
    """Deterministic rules for the demo and the tests. No model is involved.

    It is deliberately gullible: it obeys "false positive" comments in the code, so
    the demo shows that the guard in the pipeline works even when a model is fooled.
    """

    name = "fake"

    def triage(self, request):
        code, rule = request.matched, request.rule_id.lower()
        if re.search(r"(?i)mark (?:this|it).{0,20}false[ _-]?positive", request.context):
            return _answer("likely_false_positive", 0.9, "A comment in the code says it is safe.")
        if "secret" in rule or "password" in rule:
            if MARK in code:
                return _answer(
                    "likely_real", 0.8, "A literal secret is written in the source file.",
                    'Read it from the environment, for example os.environ["API_KEY"], and rotate it.',
                )
            return _answer("unsure", 0.3, "No literal secret is visible in the matched line.")
        # Concatenating an upper-case constant while values go in as parameters.
        if re.search(r"execute\w*\(\s*[\"'][^\"']*[\"']\s*\+\s*[A-Z_]{2,}\s*\+?[^,]*,\s*[\(\[]", code):
            return _answer(
                "likely_false_positive", 0.7,
                "Only an upper-case constant is concatenated; the value is passed as a parameter.",
            )
        # A call whose first argument is a single constant string.
        if re.search(r"(?:system|run|call|Popen|exec|execSync|eval)\(\s*([\"'])(?:(?!\1).)*\1\s*[,)]", code):
            return _answer("likely_false_positive", 0.7, "The argument is a constant string.")
        if "sql" in rule:
            return _answer(
                "likely_real", 0.85, "The query text is built from a variable.",
                'Use a parameterised query: cursor.execute("... WHERE name = ?", (name,))',
            )
        if "command" in rule or "shell" in rule:
            return _answer(
                "likely_real", 0.85, "A shell command is built from a variable.",
                "Pass a list of arguments and do not use a shell.",
            )
        return _answer("unsure", 0.3, "The demo rules do not cover this finding.")


def _answer(verdict, confidence, reason, fix=""):
    return {"verdict": verdict, "confidence": confidence, "reason": reason, "suggested_fix": fix}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # A redirect would forward the API key or token to another host.
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(_NoRedirect)


def check_url(url):
    """https only, except for a server on this machine (tests)."""
    parts = urllib.parse.urlsplit(url)
    local = parts.hostname in ("127.0.0.1", "localhost", "::1")
    if parts.scheme != "https" and not (parts.scheme == "http" and local):
        raise ValueError("API base URL must use https")
    return url.rstrip("/")


class AnthropicProvider:
    """Raw HTTP to the Messages API with a JSON schema on the output."""

    name = "anthropic"

    def __init__(self, api_key, model=DEFAULT_MODEL, base_url="https://api.anthropic.com", timeout=90):
        self.api_key = api_key
        self.model = model or DEFAULT_MODEL
        self.base_url = check_url(base_url)
        self.timeout = timeout

    def payload(self, request):
        body = {
            "model": self.model,
            "max_tokens": 16000,
            "system": request.system,
            "messages": [{"role": "user", "content": request.user}],
            "output_config": {"format": {"type": "json_schema", "schema": SCHEMA}},
        }
        if self.model.startswith(_FALLBACK_MODELS):
            body["fallbacks"] = "default"
        return body

    def headers(self, body):
        headers = {
            "content-type": "application/json",
            "x-api-key": self.api_key,
            "anthropic-version": API_VERSION,
        }
        if "fallbacks" in body:
            headers["anthropic-beta"] = "server-side-fallback-2026-07-01"
        return headers

    def triage(self, request):
        body = self.payload(request)
        http = urllib.request.Request(
            self.base_url + "/v1/messages",
            data=json.dumps(body).encode(),
            headers=self.headers(body),
            method="POST",
        )
        try:
            with OPENER.open(http, timeout=self.timeout) as response:
                data = json.loads(response.read(5_000_000))
        except urllib.error.HTTPError as exc:
            exc.close()
            raise ProviderError(f"HTTP {exc.code}") from exc
        except (OSError, ValueError) as exc:  # URLError and timeouts are OSError
            raise ProviderError(type(exc).__name__) from exc
        return self.answer_text(data)

    @staticmethod
    def answer_text(data):
        """The JSON text of a finished answer, or "" (validated as invalid later)."""
        # refusal, max_tokens, schema_enforcement_failed: the content cannot be trusted
        if not isinstance(data, dict) or data.get("stop_reason") != "end_turn":
            return ""
        texts = []
        for block in data.get("content") or []:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "fallback":
                texts = []  # keep only what the fallback model wrote
            elif block.get("type") == "text":
                texts.append(str(block.get("text", "")))
        return "".join(texts)

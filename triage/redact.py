"""Replace secret-looking strings. Line count is preserved."""

import re

MARK = "[REDACTED]"

_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S
)
_TOKENS = [
    re.compile(p)
    for p in (
        r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        r"\bgh[pousr]_[A-Za-z0-9]{20,}",
        r"\bgithub_pat_[A-Za-z0-9_]{20,}",
        r"\bsk-[A-Za-z0-9_\-]{16,}",
        r"\bxox[abposr]-[A-Za-z0-9\-]{10,}",
        r"\bAIza[0-9A-Za-z_\-]{30,}",
        r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{5,}",
    )
]
_URL_PASSWORD = re.compile(r"((?<![a-z0-9+.\-])[a-z][a-z0-9+.\-]*://[^\s/:@'\"]*:)[^\s/@'\"]+(@)", re.I)
_BEARER = re.compile(r"(\b(?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=\-]{12,}")
# Lookbehinds and bounded repeats keep matching fast on hostile files.
_NAME = (
    r"(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{0,60}(?:passw(?:or)?d|passwd|pwd|secret|token|api[_\-]?key"
    r"|access[_\-]?key|private[_\-]?key|credential)[A-Za-z0-9_\-]{0,60}"
)
# name = "value", "name": "value", name := 'value'
_QUOTED = re.compile(
    rf"(?P<head>{_NAME}[\"']?\]?\s*(?::=|=>|[:=])\s*[bru]?)(?P<q>[\"'`])(?P<value>(?:\\.|(?!(?P=q))[^\\\n]){{4,}})(?P=q)",
    re.I,
)
# NAME=value without quotes (.env, yaml); only for upper-case names to spare normal code
_BARE = re.compile(
    r"^([ \t]*(?:export[ \t]+)?[A-Z0-9_]{0,60}(?:PASSWORD|SECRET|TOKEN|API_KEY|ACCESS_KEY)[A-Z0-9_]{0,60}"
    r"[ \t]*[=:][ \t]*)([^\s\"'#(){}\[\]$]{6,})[ \t]*$",
    re.M,
)


def redact(text):
    text = _PRIVATE_KEY.sub(lambda m: MARK + "\n" * m.group(0).count("\n"), text)
    for pattern in _TOKENS:
        text = pattern.sub(MARK, text)
    text = _URL_PASSWORD.sub(rf"\g<1>{MARK}\g<2>", text)
    text = _BEARER.sub(rf"\g<1>{MARK}", text)
    text = _QUOTED.sub(lambda m: f"{m['head']}{m['q']}{MARK}{m['q']}", text)
    return _BARE.sub(rf"\g<1>{MARK}", text)

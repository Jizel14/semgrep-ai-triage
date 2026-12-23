"""Strict check of a model answer. Anything unexpected becomes "unsure"."""

import json
import math
from dataclasses import dataclass

from .prompt import VERDICTS

KEYS = {"verdict", "confidence", "reason", "suggested_fix"}
MAX_REASON = 500
MAX_FIX = 1500
INVALID_REASON = "The model answer was missing or invalid."


@dataclass(frozen=True)
class Verdict:
    verdict: str
    confidence: float
    reason: str
    suggested_fix: str
    valid: bool = True


def invalid():
    return Verdict("unsure", 0.0, INVALID_REASON, "", valid=False)


def validate(answer):
    """`answer` is a dict or a JSON string."""
    if isinstance(answer, str):
        try:
            answer = json.loads(answer)
        except (ValueError, RecursionError):
            return invalid()
    if not isinstance(answer, dict) or set(answer) != KEYS:
        return invalid()
    verdict, confidence = answer["verdict"], answer["confidence"]
    reason, fix = answer["reason"], answer["suggested_fix"]
    if not isinstance(verdict, str) or verdict not in VERDICTS:
        return invalid()
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        return invalid()
    if not 0 <= confidence <= 1 or not math.isfinite(confidence):
        return invalid()
    if not isinstance(reason, str) or not reason.strip() or not isinstance(fix, str):
        return invalid()
    return Verdict(verdict, float(confidence), reason.strip()[:MAX_REASON], fix.strip()[:MAX_FIX])

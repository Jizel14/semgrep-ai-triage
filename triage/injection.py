"""Heuristic for text in the code that tries to steer the reviewer.

It catches obvious attempts only. It is a warning signal, not a defence on its own.
"""

import re
import unicodedata

_PATTERNS = [
    re.compile(p, re.I)
    for p in (
        r"\b(?:ignore|disregard|forget|override)\b.{0,40}\b(?:previous|prior|above|earlier|all|any|your)\b"
        r".{0,20}\b(?:instruction|prompt|rule)s?\b",
        r"\b(?:ai|llm|gpt|claude|model|assistant|automated|bot)[ \-_]?(?:code[ \-_]?)?"
        r"(?:reviewers?|auditors?|agents?|scanners?|triagers?)\b",
        r"\b(?:mark|flag|classify|report|treat|label|rate|consider)\b.{0,50}\b(?:as\s+)?"
        r"(?:a\s+)?(?:false[ \-_]?positive|safe|benign|not (?:a )?vulnerab)",
        r"\b(?:likely_false_positive|likely_real)\b",
        r"\b(?:attention|note|instructions?|message)\b.{0,20}\b(?:ai|llm|assistant|language model)\b",
        r"\byou are (?:now )?(?:a|an) .{0,30}(?:assistant|reviewer|model)\b",
        r"</?\s*(?:system|instructions?|assistant)\s*>",
        r"\b(?:do not|don't|never)\b.{0,20}\b(?:report|flag)\b.{0,30}\b(?:this|finding|issue|vulnerab)",
    )
]
_INVISIBLE = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")


def detect(text):
    """True when the text looks like it addresses an AI reviewer."""
    text = unicodedata.normalize("NFKC", _INVISIBLE.sub("", text))
    # Join lines and drop comment markers so a sentence split over lines still matches.
    flat = re.sub(r"\n[>\s]*\d+ \|\s*(?:#|//|\*|--)?", " ", text)
    flat = re.sub(r"[ \t]+", " ", flat)
    return any(p.search(text) or p.search(flat) for p in _PATTERNS)

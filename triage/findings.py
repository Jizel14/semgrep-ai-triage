"""Parse `semgrep --json` output and group identical findings."""

import hashlib
import json
from dataclasses import dataclass, field

# Ordered from lowest to highest. Unknown severities are treated as "high".
LEVELS = ("low", "medium", "high")
_SEVERITY = {
    "INFO": "low",
    "LOW": "low",
    "WARNING": "medium",
    "MEDIUM": "medium",
    "ERROR": "high",
    "HIGH": "high",
    "CRITICAL": "high",
}
MAX_RESULTS_BYTES = 20 * 1024 * 1024


class ParseError(ValueError):
    pass


@dataclass(frozen=True)
class Finding:
    rule_id: str
    path: str
    start_line: int
    end_line: int
    message: str
    severity: str


@dataclass
class Group:
    """Findings with the same rule, file and matched code."""

    fingerprint: str
    occurrences: list = field(default_factory=list)

    @property
    def first(self):
        return self.occurrences[0]

    @property
    def severity(self):
        return max((f.severity for f in self.occurrences), key=LEVELS.index)


def level(raw):
    return _SEVERITY.get(str(raw).upper(), "high")


def parse(text):
    """Return (findings, number_of_scan_errors). Raise ParseError on bad input."""
    try:
        data = json.loads(text)
        findings = []
        for item in data["results"]:
            start = int(item["start"]["line"])
            end = int(item["end"]["line"])
            findings.append(
                Finding(
                    rule_id=str(item["check_id"]),
                    path=str(item["path"]),
                    start_line=start,
                    end_line=max(start, end),
                    message=str(item["extra"].get("message", "")),
                    severity=level(item["extra"].get("severity", "")),
                )
            )
        errors = len(data.get("errors") or [])
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ParseError(f"not a Semgrep JSON report: {type(exc).__name__}: {exc}") from exc
    return findings, errors


def load(path):
    with open(path, "rb") as handle:
        raw = handle.read(MAX_RESULTS_BYTES + 1)
    if len(raw) > MAX_RESULTS_BYTES:
        raise ParseError("Semgrep report is larger than 20 MB")
    return parse(raw.decode("utf-8", errors="replace"))


def fingerprint(finding, matched_code):
    """Stable id that survives line shifts. Without code, fall back to the line number."""
    code = " ".join(matched_code.split()) or f"line:{finding.start_line}"
    blob = "\0".join((finding.rule_id, finding.path, code))
    return hashlib.sha256(blob.encode("utf-8", errors="replace")).hexdigest()[:16]


def group(findings, matched_code):
    """Group by fingerprint. Highest severity first, then path and line.

    `matched_code` is a function Finding -> str (empty when the file cannot be read).
    """
    groups = {}
    for finding in sorted(findings, key=lambda f: (f.path, f.start_line, f.rule_id)):
        key = fingerprint(finding, matched_code(finding))
        entry = groups.setdefault(key, Group(key))
        if finding not in entry.occurrences:
            entry.occurrences.append(finding)
    return sorted(
        groups.values(),
        key=lambda g: (-LEVELS.index(g.severity), g.first.path, g.first.start_line, g.first.rule_id),
    )

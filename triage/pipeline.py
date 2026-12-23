"""Findings in, triaged items out. The safety rules live here, not in the prompt."""

from dataclasses import dataclass, replace

from . import context, findings, injection, prompt
from .providers import ProviderError
from .redact import redact
from .validate import validate

MAX_PROVIDER_FAILURES = 3
HUMAN_REASON = (
    "The code near this finding contains text aimed at AI reviewers, "
    "so the model's false-positive answer was rejected."
)
PARTIAL_REASON = "Not every occurrence was shown to the model."


@dataclass
class Item:
    group: findings.Group
    status: str = "untriaged"  # "triaged" or "untriaged"
    note: str = ""  # why it was not triaged
    verdict: object = None
    injection: bool = False


def apply_policy(verdict, injected, complete):
    """A false-positive answer is only kept when nothing casts doubt on it."""
    if verdict.verdict != "likely_false_positive":
        return verdict
    if injected:
        # the fix comes from the same suspect answer, so it is dropped too
        return replace(verdict, verdict="unsure", confidence=0.0, reason=HUMAN_REASON, suggested_fix="")
    if not complete:
        return replace(verdict, verdict="unsure", confidence=0.0, reason=PARTIAL_REASON)
    return verdict


def run(found, repo, provider, context_lines=10, max_findings=20):
    """Every finding comes back as exactly one Item. `provider` may be None."""
    files = {}
    groups = findings.group(found, lambda f: context.matched_code(repo, f, files))
    items, failures, asked = [], 0, 0
    for group in groups:
        item = Item(group)
        items.append(item)
        first = group.first
        try:
            code, matched, complete = context.extract(repo, group, context_lines)
        except (context.ContextError, OSError) as exc:
            item.note = f"code could not be read ({type(exc).__name__}: {exc})"
            continue
        message = redact(first.message)[:1000]
        item.injection = injection.detect("\n".join((first.path, message, code)))
        if provider is None:
            item.note = "no model provider is configured"
        elif asked >= max_findings:
            item.note = f"over the max-findings limit of {max_findings}"
        elif failures >= MAX_PROVIDER_FAILURES:
            item.note = "model provider unavailable"
        else:
            asked += 1
            request = prompt.build(first.rule_id, first.path, group.severity, message, matched, code)
            try:
                answer = provider.triage(request)
            except ProviderError as exc:
                failures += 1
                item.note = f"model provider failed ({exc})"
                continue
            except Exception as exc:  # a provider bug must not drop findings
                failures += 1
                item.note = f"model provider failed ({type(exc).__name__})"
                continue
            failures = 0
            item.status = "triaged"
            item.verdict = apply_policy(validate(answer), item.injection, complete)
    return items


def exit_code(found, fail_on):
    """Decided by Semgrep severity only. The model has no say."""
    if fail_on == "none":
        return 0
    threshold = findings.LEVELS.index(fail_on)
    return int(any(findings.LEVELS.index(f.severity) >= threshold for f in found))


def to_json(items):
    out = []
    for item in items:
        verdict = item.verdict
        out.append(
            {
                "fingerprint": item.group.fingerprint,
                "rule_id": item.group.first.rule_id,
                "path": item.group.first.path,
                "lines": [f.start_line for f in item.group.occurrences],
                "severity": item.group.severity,
                "status": item.status,
                "note": item.note,
                "verdict": verdict.verdict if verdict else None,
                "confidence": verdict.confidence if verdict else None,
                "reason": redact(verdict.reason) if verdict else None,
                "suggested_fix": redact(verdict.suggested_fix) if verdict else None,
                "injection_warning": item.injection,
            }
        )
    return out

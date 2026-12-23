"""Markdown for the PR comment. Every value that is not ours is escaped."""

import re

from .redact import redact

MARKER = "<!-- semgrep-ai-triage -->"
MAX_COMMENT = 60000  # GitHub rejects comments over 65536 characters
LABEL = {
    "likely_real": "likely real",
    "likely_false_positive": "likely false positive",
    "unsure": "unsure - needs a human",
}
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]")
_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+\-.!|~=])")
ZWSP = "\u200b"


def clean(text):
    return redact(_CONTROL.sub("", str(text)))


def escape(text):
    """Plain inline text: no HTML, no formatting, no links, no mentions or references."""
    text = " ".join(clean(text).split())
    text = _SPECIAL.sub(r"\\\1", text)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace("@", "@" + ZWSP).replace("://", ":" + ZWSP + "//")
    text = text.replace("www\\.", "www" + ZWSP + "\\.")
    return text.replace("\\#", "\\#" + ZWSP).replace("GH\\-", "GH" + ZWSP + "\\-")


def code_span(text):
    text = " ".join(clean(text).split()) or " "
    ticks = "`"
    while ticks in text:
        ticks += "`"
    pad = " " if "`" in text else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def fence(text):
    """Code block with a fence longer than any backtick run inside it."""
    text = clean(text.replace("\r\n", "\n"))
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}\n{text}\n{ticks}"


def _location(item):
    lines = [str(f.start_line) for f in item.group.occurrences]
    shown = ", ".join(lines[:10]) + (f", and {len(lines) - 10} more" if len(lines) > 10 else "")
    return f"{code_span(item.group.first.path)} line {shown}"


def _state(item):
    if item.status == "untriaged":
        return "untriaged"
    return LABEL[item.verdict.verdict]


def _warning(item):
    if not item.injection:
        return ""
    return (
        "> **Warning:** text in this code looks like it is addressed to an AI reviewer. "
        "Read the code yourself.\n"
    )


def _full(item):
    group = item.group
    out = [
        f"#### {group.severity.upper()} - {_state(item)} - {code_span(group.first.rule_id)}",
        "",
        _location(item),
        "",
    ]
    if item.injection:
        out += [_warning(item)]
    out.append(f"Semgrep: {escape(group.first.message[:400])}")
    if item.status == "untriaged":
        out += ["", f"Not triaged: {escape(item.note)}."]
    else:
        verdict = item.verdict
        confidence = f" (confidence {verdict.confidence:.0%})" if verdict.confidence else ""
        out += ["", f"Model: {escape(verdict.reason)}{confidence}"]
        if verdict.suggested_fix:
            out += ["", "Suggested fix (not verified, not applied):", "", fence(verdict.suggested_fix)]
    return "\n".join(out) + "\n"


def _compact(item):
    flag = " - **injection warning**" if item.injection else ""
    return (
        f"- {item.group.severity.upper()} - {_state(item)}{flag} - "
        f"{code_span(item.group.first.rule_id)} - {_location(item)}"
    )


def _collapsible(item):
    """Only non-high findings the model calls false positive may be folded away."""
    return (
        item.status == "triaged"
        and item.group.severity != "high"
        and item.verdict.verdict == "likely_false_positive"
        and not item.injection
    )


def _header(items, provider_name, scan_errors, notes):
    total = sum(len(i.group.occurrences) for i in items)
    high = sum(i.group.severity == "high" for i in items)
    untriaged = sum(i.status == "untriaged" for i in items)
    out = [
        MARKER,
        "## Semgrep triage",
        "",
        f"{total} finding(s) in {len(items)} group(s): {high} high severity, {untriaged} untriaged.",
        "",
        "Verdicts are a model's opinion, not a review. Nothing was committed or dismissed.",
    ]
    if provider_name == "fake":
        out += ["", "**FAKE provider: rule-based demo verdicts, no model was called.**"]
    if scan_errors:
        out += ["", f"**Semgrep reported {scan_errors} scan error(s): some code may not be scanned.**"]
    for note in notes:
        out += ["", f"**{escape(note)}**"]
    injected = sum(i.injection for i in items)
    if injected:
        out += ["", f"**Possible prompt injection near {injected} finding group(s).**"]
    return "\n".join(out) + "\n"


def render(items, provider_name, scan_errors=0, notes=()):
    head = _header(items, provider_name, scan_errors, notes)
    if not items:
        return head + "\nNo findings in the changed files.\n"
    main = [i for i in items if not _collapsible(i)]
    folded = [i for i in items if _collapsible(i)]
    text = head + "\n" + "\n".join(_full(i) for i in main)
    if folded:
        text += (
            f"\n<details><summary>{len(folded)} lower-severity finding group(s) the model "
            "calls likely false positive</summary>\n\n"
            + "\n".join(_full(i) for i in folded)
            + "\n</details>\n"
        )
    if len(text) <= MAX_COMMENT:
        return text
    return _short(head, items)


def _short(head, items):
    """One line per group. `items` is already sorted with high severity first."""
    text = head + "\nThe full report is too long for one comment; details are left out.\n\n"
    for index, item in enumerate(items):
        line = _compact(item) + "\n"
        if len(text) + len(line) > MAX_COMMENT - 300:
            rest = items[index:]
            high = sum(i.group.severity == "high" for i in rest)
            return text + (
                f"\n**{len(rest)} more finding group(s) do not fit, {high} of them high severity. "
                "See the job log or the JSON output.**\n"
            )
        text += line
    return text

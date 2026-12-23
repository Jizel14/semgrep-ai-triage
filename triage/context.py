"""Read code around a finding. Paths come from untrusted input."""

import os
from pathlib import Path

from .redact import redact

MAX_FILE_BYTES = 1_000_000
MAX_LINE_CHARS = 400
MAX_CONTEXT_CHARS = 8000
MAX_WINDOWS = 5


class ContextError(ValueError):
    pass


def safe_path(repo, relative):
    """Resolve `relative` inside `repo`. Refuse anything that could leave it."""
    if not relative or "\0" in relative:
        raise ContextError("empty or invalid path")
    candidate = Path(relative)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise ContextError("path leaves the repository")
    if ".git" in candidate.parts:
        raise ContextError("path is inside .git")
    root = Path(os.path.realpath(repo))
    resolved = Path(os.path.realpath(root / candidate))  # follows symlinks
    if root not in resolved.parents:
        raise ContextError("path leaves the repository")
    if ".git" in resolved.relative_to(root).parts:
        raise ContextError("path is inside .git")
    if not resolved.is_file():
        raise ContextError("not a regular file")
    return resolved


def read_lines(repo, relative):
    """Return the raw lines of a text file inside the repository."""
    path = safe_path(repo, relative)
    with open(path, "rb") as handle:
        raw = handle.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ContextError("file is too large")
    if b"\0" in raw:
        raise ContextError("binary file")
    return raw.decode("utf-8", errors="replace").replace("\r\n", "\n").split("\n")


def matched_code(repo, finding, cache):
    """Raw matched lines, used only for hashing. Never sent anywhere."""
    if finding.path not in cache:
        try:
            cache[finding.path] = read_lines(repo, finding.path)
        except (ContextError, OSError):
            cache[finding.path] = []
    return "\n".join(cache[finding.path][max(finding.start_line, 1) - 1 : finding.end_line])


def _clip(line):
    return line if len(line) <= MAX_LINE_CHARS else line[:MAX_LINE_CHARS] + " [cut]"


def extract(repo, group, context_lines):
    """Return (context_text, matched_text, complete).

    Both texts are redacted. `complete` is False when some occurrence did not fit,
    so a verdict cannot be assumed to cover it.
    """
    # redact the whole file first, so a secret block cut by the window is still caught
    lines = redact("\n".join(read_lines(repo, group.first.path))).split("\n")
    chunks, matched, used, complete = [], [], 0, True
    for index, finding in enumerate(group.occurrences):
        if finding.start_line < 1 or finding.start_line > len(lines):
            raise ContextError("line number is outside the file")
        start = max(1, finding.start_line - context_lines)
        end = min(len(lines), finding.end_line + context_lines)
        rows = []
        for number in range(start, end + 1):
            flag = ">" if finding.start_line <= number <= finding.end_line else " "
            rows.append(f"{flag}{number:>5} | {_clip(lines[number - 1])}")
        chunk = "\n".join(rows)
        if index >= MAX_WINDOWS or used + len(chunk) > MAX_CONTEXT_CHARS:
            complete = False
            if chunks:
                continue
            chunk = chunk[:MAX_CONTEXT_CHARS]
        chunks.append(chunk)
        used += len(chunk)
        matched.extend(_clip(line) for line in lines[finding.start_line - 1 : finding.end_line])
    return "\n...\n".join(chunks), "\n".join(matched)[:MAX_CONTEXT_CHARS], complete

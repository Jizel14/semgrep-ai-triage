"""Entry point inside GitHub Actions: list changed files, scan, triage, comment."""

import json
import os
import re
import subprocess
from pathlib import Path

from . import findings
from .context import ContextError, safe_path
from .github import GitHub, GitHubError

SEMGREP_IMAGE = "semgrep/semgrep:1.95.0"
_REGISTRY = re.compile(r"(?:p|r)/[A-Za-z0-9_.\-/]+")
BATCH = 500


class ScanError(Exception):
    pass


def semgrep_command(workspace, config, files):
    """The docker command line. No shell is involved."""
    local = not _REGISTRY.fullmatch(config)
    if local:
        try:
            safe_path(workspace, config)
        except ContextError as exc:
            raise ScanError("semgrep-config must be p/..., r/... or a file in the repository") from exc
    command = ["docker", "run", "--rm", "--cap-drop=ALL", "--security-opt=no-new-privileges"]
    if local:
        command.append("--network=none")
    command += ["-v", f"{workspace}:/src:ro", "-w", "/src", SEMGREP_IMAGE]
    command += [
        "semgrep", "scan", "--json", "--metrics=off", "--disable-version-check",
        "--disable-nosem",  # a "nosemgrep" comment added by the PR must not hide findings
        f"--config={config}", "--", *files,
    ]
    return command


def scan(workspace, config, files, runner=subprocess.run):
    """Return (findings, scan_errors)."""
    present = []
    for name in files:
        try:
            safe_path(workspace, name)
        except ContextError:
            continue  # submodules, symlinks leaving the tree
        present.append(name)
    found, errors = [], 0
    for start in range(0, len(present), BATCH):
        command = semgrep_command(workspace, config, present[start : start + BATCH])
        try:
            result = runner(command, capture_output=True, timeout=900)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ScanError(f"Semgrep could not run: {type(exc).__name__}") from exc
        if result.returncode not in (0, 1):
            tail = result.stderr.decode("utf-8", errors="replace")[-2000:]
            raise ScanError(f"Semgrep exited with {result.returncode}: {tail}")
        try:
            batch, batch_errors = findings.parse(result.stdout.decode("utf-8", errors="replace"))
        except findings.ParseError as exc:
            raise ScanError(str(exc)) from exc
        found += batch
        errors += batch_errors
    return found, errors


def pull_request(env):
    """(number, is_fork) from the event payload."""
    if env.get("GITHUB_EVENT_NAME") != "pull_request":
        raise ScanError("this action only supports the pull_request event")
    event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    pr = event["pull_request"]
    head = ((pr.get("head") or {}).get("repo") or {}).get("full_name")
    return int(pr["number"]), head != env.get("GITHUB_REPOSITORY")


def write_summary(env, text):
    path = env.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text + "\n")


def publish(env, client, number, is_fork, body, has_findings, log=print):
    """Always write the job summary. Comment when the token allows it."""
    write_summary(env, body)
    try:
        log(f"comment: {client.upsert_comment(number, body, create=has_findings)}")
    except GitHubError as exc:
        reason = "read-only token on a fork PR" if is_fork and exc.status == 403 else str(exc)
        log(f"::warning::comment not written ({reason}); see the job summary")


def client_from(env):
    return GitHub(
        env.get("TRIAGE_GITHUB_TOKEN", ""),
        env.get("GITHUB_REPOSITORY", ""),
        env.get("GITHUB_API_URL") or "https://api.github.com",
    )


def workspace_of(env):
    return os.path.realpath(env.get("GITHUB_WORKSPACE") or os.getcwd())

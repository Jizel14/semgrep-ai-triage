"""Command line: `python -m triage run` (local) and `python -m triage action` (CI).

Exit codes: 0 ok, 1 a finding reached fail-on, 2 the tool itself failed.
"""

import argparse
import json
import os
import sys

from . import action, findings, pipeline
from .github import GitHubError
from .providers import DEFAULT_MODEL, AnthropicProvider, FakeProvider
from .render import render

FAIL_ON = ("none", *findings.LEVELS)


def _bounded(low, high):
    def parse(value):
        number = int(value)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return number

    return parse


def make_provider(name, env, model):
    """Return (provider or None, note for the report)."""
    if name == "fake":
        return FakeProvider(), None
    key = env.get("ANTHROPIC_API_KEY", "").strip()
    if not key:
        return None, "No Anthropic API key (normal on fork PRs): findings are listed untriaged."
    base = env.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com"
    return AnthropicProvider(key, model or DEFAULT_MODEL, base), None


def _common(parser):
    parser.add_argument("--provider", choices=("fake", "anthropic"), default="anthropic")
    parser.add_argument("--model", default="")
    parser.add_argument("--fail-on", choices=FAIL_ON, default="none")
    parser.add_argument("--max-findings", type=_bounded(0, 200), default=20)
    parser.add_argument("--context-lines", type=_bounded(0, 50), default=10)


def build_parser():
    parser = argparse.ArgumentParser(prog="triage", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="triage a saved Semgrep JSON report")
    run.add_argument("--semgrep", required=True, help="semgrep --json output")
    run.add_argument("--repo", default=".", help="directory the report paths are relative to")
    run.add_argument("--out", help="write the Markdown comment here (default: stdout)")
    run.add_argument("--json", dest="json_out", help="write the verdicts as JSON here")
    _common(run)
    sub.add_parser("action", help="run inside GitHub Actions; settings come from INPUT_* variables")
    return parser


def _report(found, errors, repo, args, env, notes=()):
    provider, note = make_provider(args.provider, env, args.model)
    items = pipeline.run(found, repo, provider, args.context_lines, args.max_findings)
    name = provider.name if provider else "none"
    body = render(items, name, errors, [*notes, *([note] if note else [])])
    return items, body


def run_local(args, env):
    found, errors = findings.load(args.semgrep)
    items, body = _report(found, errors, args.repo, args, env)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(body)
    else:
        print(body)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            json.dump(pipeline.to_json(items), handle, indent=2)
    return pipeline.exit_code(found, args.fail_on)


def action_args(env):
    """Turn INPUT_* variables into the same validated options as the CLI."""
    argv = ["run", "--semgrep", "unused"]
    for option in ("provider", "model", "fail-on", "max-findings", "context-lines"):
        value = env.get("INPUT_" + option.upper().replace("-", "_"), "").strip()
        if value:
            argv.append(f"--{option}={value}")
    return build_parser().parse_args(argv)


def run_action(env):
    args = action_args(env)
    workspace = action.workspace_of(env)
    number, is_fork = action.pull_request(env)
    client = action.client_from(env)
    files = client.changed_files(number)
    config = env.get("INPUT_SEMGREP_CONFIG", "").strip() or "p/default"
    found, errors = action.scan(workspace, config, files)
    notes = []
    if len(files) >= 3000:
        notes.append("GitHub lists at most 3000 changed files: some were not scanned.")
    items, body = _report(found, errors, workspace, args, env, notes)
    print(json.dumps(pipeline.to_json(items), indent=2).replace("::", ": :"))
    action.publish(env, client, number, is_fork, body, bool(found or errors))
    return pipeline.exit_code(found, args.fail_on)


def main(argv=None, env=None):
    env = os.environ if env is None else env
    args = build_parser().parse_args(argv)
    try:
        return run_local(args, env) if args.command == "run" else run_action(env)
    except (findings.ParseError, action.ScanError, GitHubError, OSError, ValueError, KeyError) as exc:
        print(f"triage: error: {type(exc).__name__}: {exc}".replace("::", ": :"), file=sys.stderr)
        return 2

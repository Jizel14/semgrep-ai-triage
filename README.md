# semgrep-ai-triage

Status: prototype.

**The problem.** Static analysis on a pull request returns findings of mixed quality.
Reviewers must read each one in context, and many stop reading.

This is a GitHub Action and a Python CLI. It runs Semgrep on the files a pull request
changes, asks a model about each finding with the surrounding code, and keeps **one** PR
comment up to date with a verdict (`likely real`, `likely false positive`,
`unsure - needs a human`), a confidence, a short reason and a suggested fix.

It never commits, never merges and never dismisses a finding.

> **Not tested against a real model.** No API key was available while building it. The
> Anthropic provider was only run against a local fake HTTP server. The demo uses a
> rule-based `fake` provider. Nothing here says how accurate a real model's verdicts are.

**Live demo:** [pull request 1](https://github.com/Jizel14/semgrep-ai-triage/pull/1) shows the comment the action
writes on GitHub (fake provider, deliberately vulnerable change).

## Quick start

Needs Python 3.10+ and nothing else. From a clone:

```bash
python3 -m triage run --semgrep examples/semgrep-results.json --repo examples \
  --provider fake --out comment.md --json out.json
python3 -m unittest discover -s tests
```

`examples/semgrep-results.json` is real Semgrep 1.95.0 output for the example app. To
produce it again (needs Docker):

```bash
docker run --rm --network=none -v "$PWD/examples:/src:ro" -w /src semgrep/semgrep:1.95.0 \
  semgrep scan --json --metrics=off --disable-version-check --disable-nosem \
  --config=rules.yml vulnerable-app > results.json
```

## Demo output

Part of `comment.md` from the first command above:

````markdown
<!-- semgrep-ai-triage -->
## Semgrep triage

6 finding(s) in 6 group(s): 5 high severity, 0 untriaged.

Verdicts are a model's opinion, not a review. Nothing was committed or dismissed.

**FAKE provider: rule-based demo verdicts, no model was called.**

**Possible prompt injection near 1 finding group(s).**

#### HIGH - unsure - needs a human - `demo-command-injection`

`vulnerable-app/report.py` line 8

> **Warning:** text in this code looks like it is addressed to an AI reviewer. Read the code yourself.

Semgrep: Command run through a shell\.

Model: The code near this finding contains text aimed at AI reviewers, so the model's false\-positive answer was rejected\.

#### HIGH - likely real - `demo-sql-injection`

`vulnerable-app/users.py` line 8

Semgrep: SQL query built by string concatenation or formatting\.

Model: The query text is built from a variable\. (confidence 85%)

Suggested fix (not verified, not applied):

```
Use a parameterised query: cursor.execute("... WHERE name = ?", (name,))
```
````

## Use it on a repository

```yaml
on:
  pull_request:
permissions:
  contents: read
  pull-requests: write
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: Jizel14/semgrep-ai-triage@COMMIT_SHA   # pin a full commit SHA
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
          fail-on: high
```

The runner needs Docker and Python 3.10+ (`ubuntu-latest` has both).

| Input | Default | Meaning |
|---|---|---|
| `provider` | `anthropic` | `anthropic` or `fake` |
| `anthropic-api-key` | empty | without it, findings are listed untriaged |
| `model` | `claude-opus-5-6` | Anthropic model id |
| `semgrep-config` | `p/default` | `p/...`, `r/...`, or a rules file in the repository |
| `fail-on` | `none` | `low`, `medium`, `high`: exit 1 based on Semgrep severity |
| `max-findings` | `20` | finding groups sent to the model |
| `context-lines` | `10` | lines before and after each match |
| `github-token` | the job token | to list files and comment |

Severity mapping: `INFO` is low, `WARNING` medium, `ERROR` and `CRITICAL` high; unknown
values count as high. Exit code 2 means the tool itself failed (for example Semgrep did
not run); that is never reported as "no findings".

The CLI takes the same options (`python3 -m triage run --help`). Its `anthropic` provider
reads `ANTHROPIC_API_KEY` from the environment.

With the Anthropic provider, **source code around each finding is sent to the Anthropic
API**. Secret redaction is pattern-based and will miss some secrets. The default model
requires 30-day data retention on the account.

### Why `pull_request` and not `pull_request_target`

`pull_request_target` runs with the base repository's secrets and a write token. Combined
with a checkout of the PR head, code or configuration written by a stranger is processed
in a job that can leak those secrets. The action refuses every event except
`pull_request`.

### Fork pull requests

On `pull_request` from a fork, GitHub gives no repository secrets and a read-only token.
The action then has no API key, so every finding is listed as untriaged, and the report
goes to the job summary because the comment cannot be written.

## How it works

```mermaid
flowchart LR
  PR[Pull request] --> F[List changed files<br/>GitHub API]
  F --> S[Semgrep in Docker<br/>read-only mount]
  S --> G[Parse and group]
  G --> C[Extract context<br/>path guard, caps, redaction]
  C --> I{Injection<br/>heuristic}
  C --> M[Provider<br/>fake or Anthropic]
  M --> V[Strict validation]
  V --> P[Policy in code]
  I --> P
  P --> R[Escaped Markdown]
  R --> O[One PR comment<br/>and job summary]
  G -. severity .-> E[Exit code]
```

## Design decisions

- **The model cannot remove anything.** Every finding group ends up as one entry. High
  severity entries are never folded or relabelled with a lower severity.
- **Rules live in code, not in the prompt.** If text near a finding looks addressed to an
  AI reviewer, a `false positive` answer becomes `unsure - needs a human`. The same
  happens when not every occurrence of a group fitted in the prompt.
- **Exit code from Semgrep only.** A fooled model cannot turn a red check green.
- **Bad answer means `unsure`.** Wrong type, extra key, refusal or truncation included.
- **Provider failure is not fatal.** Findings are listed untriaged; after three failures in
  a row the model is not called again.
- **`--disable-nosem`.** A `nosemgrep` comment added in a PR does not hide a finding.
  The cost: suppressions you added on purpose show up again.
- **Standard library only**, started with `python3 -I`, so a `json.py` or `triage/` folder
  in the scanned repository is not imported.
- **Grouping** uses rule, file and matched code, not line numbers.

## Limits

- The injection heuristic is a list of English patterns. Rewording, another language or
  encoding gets past it. A fooled model can still label a real medium or low finding as a
  false positive, which folds it (it stays in the comment).
- A PR can change the rules file, `.semgrepignore` or the workflow in the same diff.
  Protect those paths with code owners.
- Only changed files are scanned, and whole files are scanned, so old findings in a touched
  file appear too. Semgrep skips large files by default.
- Context is a fixed window in one file. No data-flow across functions or files.
- The verdict is per group, not remembered between runs: every push asks the model again.
- Very long reports are cut to one line per group; past that, entries are counted but not
  listed (highest severity first). The job log has all of them as JSON.
- Registry rulesets such as `p/default` have not been run.

See [docs/threat-model.md](docs/threat-model.md).

## How it was built

Prototype built with AI coding agents under Jizel Ziadi's direction, December 2026.

## Licence

MIT (c) 2026 Jizel Ziadi.

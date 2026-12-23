# Threat model

## Assets

- The Anthropic API key and the job's GitHub token.
- The integrity of the review signal: a real finding must not disappear or look safe.
- Source code and any secrets inside it.
- The CI runner.

## Trust boundaries

| Source | Trust |
|---|---|
| Workflow file and action code pinned to a commit | trusted |
| Semgrep image, pinned by tag | trusted (a digest pin would be stronger) |
| PR source code, file names, comments | untrusted |
| Rules file or `.semgrepignore` in the repository | untrusted on a PR |
| Model answer | untrusted |
| Existing PR comments | untrusted |

## Attacks and mitigations

| Attack | Mitigation |
|---|---|
| Code comment tells the model to say "safe" | data between random markers; instructions to ignore orders; heuristic overrides a false-positive answer and warns |
| Model is fooled anyway | cannot drop findings, change severity or change the exit code; high severity is always shown in full |
| `nosemgrep` comment added in the PR | `--disable-nosem` |
| `../` path or symlink to read a runner file into the prompt | realpath check inside the workspace, `.git` refused, size cap, read-only container |
| Secret in code sent to the model or echoed in the comment | pattern redaction before prompting and before rendering |
| HTML, links, `@mentions`, issue references or marker spoofing in model output | escaping; fixes go into a code block with a long enough fence |
| Another user posts the hidden marker | only a comment written by `github-actions[bot]` is updated |
| Repository contains `json.py` or `triage/` to run code with secrets | `python3 -I` with only the action directory added |
| Shell injection through file names or inputs | no shell for Semgrep; inputs passed through env; `--` before file names |
| Semgrep container abused | no capabilities, `no-new-privileges`, read-only mount, no network with a local rules file |
| Token sent to another host by a redirect | redirects are refused; base URLs must be https (localhost excepted) |
| Secrets exposed to fork PRs | only `pull_request` is accepted |
| Cost abuse with thousands of findings | `max-findings`, context caps, stop after repeated failures |
| Scan fails and looks clean | exit code 2; partial scan errors are printed in the comment |

## Not covered

- Injection that the heuristic does not recognise (paraphrase, other languages, encodings,
  text outside the English patterns). There is no measurement of how often a real model
  follows such text.
- Secrets that do not match the patterns. They are sent to the model provider.
- A PR that edits the rules file, `.semgrepignore`, the workflow, or (with `uses: ./`, as
  in the demo workflow) the action itself. For same-repository PRs, whoever can push a
  branch can already change the workflow. Use a pinned commit and code owners.
- Bugs Semgrep does not find. No finding is not proof of safety.
- Wrong or harmful suggested fixes. They are never applied; a human must check them.
- A custom token with another login: the comment is then created again on each run
  unless the bot name in `triage/github.py` is changed.
- Denial of service inside Semgrep itself.

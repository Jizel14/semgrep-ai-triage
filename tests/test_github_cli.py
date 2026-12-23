"""Comment create and update, fork fallback, changed files, CLI and action flow."""

import contextlib
import io
import json
import os
import subprocess
import unittest
from unittest import mock

from tests.helpers import EXAMPLES, REPORT, ROOT, FakeServer, temp_repo
from triage import action, cli
from triage.github import GitHub, GitHubError
from triage.render import MARKER

BOT = {"login": "github-actions[bot]"}


class FakeGitHub:
    def __init__(self, test, comments=(), files=(), write_status=None):
        self.comments, self.files = list(comments), list(files)
        self.write_status = write_status
        self.server = FakeServer(test, self.respond)

    def respond(self, method, path, body):
        if method == "GET":
            data = self.files if "/files" in path else self.comments
            page = int(path.rsplit("page=", 1)[1])
            return 200, data[(page - 1) * 100 : page * 100]
        if self.write_status:
            return self.write_status, {"message": "Resource not accessible by integration"}
        return (201 if method == "POST" else 200), {"id": 99}

    def writes(self):
        return [(m, p) for m, p, _, _ in self.server.requests if m != "GET"]

    def client(self):
        return GitHub("test-token", "me/repo", self.server.url)


class CommentTests(unittest.TestCase):
    def test_creates_when_there_is_no_comment(self):
        fake = FakeGitHub(self)
        self.assertEqual(fake.client().upsert_comment(7, MARKER + "\nhi"), "created")
        self.assertEqual(fake.writes(), [("POST", "/repos/me/repo/issues/7/comments")])

    def test_updates_our_comment_found_on_page_two(self):
        others = [{"id": i, "body": "x", "user": BOT} for i in range(100)]
        fake = FakeGitHub(self, others + [{"id": 555, "body": MARKER + "\nold", "user": BOT}])
        self.assertEqual(fake.client().upsert_comment(7, MARKER + "\nnew"), "updated")
        self.assertEqual(fake.writes(), [("PATCH", "/repos/me/repo/issues/comments/555")])

    def test_marker_pasted_by_a_user_is_ignored(self):
        fake = FakeGitHub(self, [{"id": 1, "body": MARKER, "user": {"login": "mallory"}}])
        self.assertEqual(fake.client().upsert_comment(7, MARKER), "created")

    def test_no_findings_does_not_create(self):
        fake = FakeGitHub(self)
        self.assertEqual(fake.client().upsert_comment(7, MARKER, create=False), "skipped")
        self.assertEqual(fake.writes(), [])

    def test_changed_files_skip_removed(self):
        fake = FakeGitHub(self, files=[{"filename": "a.py", "status": "added"},
                                       {"filename": "b.py", "status": "removed"}])
        self.assertEqual(fake.client().changed_files(7), ["a.py"])

    def test_bad_repository_name(self):
        for name in ("", "a", "a/b/c", "../x"):
            with self.assertRaises(ValueError):
                GitHub("t", name)

    def test_http_error_carries_status(self):
        fake = FakeGitHub(self, write_status=403)
        with self.assertRaises(GitHubError) as caught:
            fake.client().upsert_comment(7, MARKER)
        self.assertEqual(caught.exception.status, 403)


class CliTests(unittest.TestCase):
    def run_cli(self, *extra, env=None):
        out = temp_repo(self, {})
        argv = ["run", "--semgrep", str(REPORT), "--repo", str(EXAMPLES),
                "--out", str(out / "c.md"), "--json", str(out / "o.json"), *extra]
        code = cli.main(argv, env=env or {})
        return code, (out / "c.md").read_text(), json.loads((out / "o.json").read_text())

    def test_run_and_exit_codes(self):
        code, body, data = self.run_cli("--provider", "fake")
        self.assertEqual(code, 0)
        self.assertTrue(body.startswith(MARKER))
        self.assertEqual(len(data), 6)
        self.assertEqual(self.run_cli("--provider", "fake", "--fail-on", "high")[0], 1)

    def test_no_key_and_dead_provider_list_everything_untriaged(self):
        envs = [{}, {"ANTHROPIC_API_KEY": "test", "ANTHROPIC_BASE_URL": "http://127.0.0.1:1"}]
        for env in envs:
            code, body, data = self.run_cli("--fail-on", "high", env=env)
            self.assertEqual(code, 1)
            self.assertEqual({d["status"] for d in data}, {"untriaged"})
            self.assertIn("6 untriaged", body)

    def test_bad_input_is_exit_2(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["run", "--semgrep", "/nonexistent"], env={}), 2)
            with self.assertRaises(SystemExit) as caught:
                cli.main(["run", "--semgrep", "x", "--context-lines", "9999"], env={})
        self.assertEqual(caught.exception.code, 2)


class ScanTests(unittest.TestCase):
    def test_docker_command(self):
        repo = temp_repo(self, {"rules.yml": "rules: []\n"})
        command = action.semgrep_command(str(repo), "rules.yml", ["-rf.py"])
        self.assertIn("--network=none", command)
        self.assertIn("--disable-nosem", command)
        self.assertIn(f"{repo}:/src:ro", command)
        self.assertEqual(command[-2:], ["--", "-rf.py"])
        self.assertNotIn("--network=none", action.semgrep_command(str(repo), "p/default", ["a"]))
        for config in ("auto", "https://evil.test/r.yml", "../rules.yml", "--x"):
            with self.subTest(config=config), self.assertRaises(action.ScanError):
                action.semgrep_command(str(repo), config, ["a"])

    def test_semgrep_failure_is_an_error_not_an_empty_result(self):
        repo = temp_repo(self, {"a.py": "x"})

        def runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 7, b"", b"invalid config")

        with self.assertRaises(action.ScanError):
            action.scan(str(repo), "p/default", ["a.py"], runner)


class ActionFlowTests(unittest.TestCase):
    def run_action(self, fake, head="me/repo", **extra):
        event = {"pull_request": {"number": 7, "head": {"repo": {"full_name": head}}}}
        temp = temp_repo(self, {"event.json": json.dumps(event)})
        env = {
            "GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(temp / "event.json"),
            "GITHUB_REPOSITORY": "me/repo", "GITHUB_API_URL": fake.server.url,
            "GITHUB_WORKSPACE": str(EXAMPLES), "GITHUB_STEP_SUMMARY": str(temp / "summary.md"),
            "TRIAGE_GITHUB_TOKEN": "test-token", "INPUT_SEMGREP_CONFIG": "rules.yml", **extra,
        }
        report = REPORT.read_bytes()

        def runner(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, report, b"")

        real_scan = action.scan
        output = io.StringIO()
        with mock.patch.object(action, "scan", lambda w, c, f: real_scan(w, c, f, runner)), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = cli.main(["action"], env=env)
        summary = temp / "summary.md"
        return code, summary.read_text() if summary.exists() else "", output.getvalue()

    FILES = [{"filename": "vulnerable-app/users.py", "status": "modified"}]

    def test_comment_and_summary(self):
        fake = FakeGitHub(self, files=self.FILES)
        code, summary, _ = self.run_action(fake, INPUT_PROVIDER="fake", INPUT_FAIL_ON="high")
        self.assertEqual(code, 1)
        self.assertIn(MARKER, summary)
        self.assertEqual(len(fake.writes()), 1)

    def test_fork_without_key_writes_the_summary(self):
        fake = FakeGitHub(self, files=self.FILES, write_status=403)
        code, summary, log = self.run_action(fake, head="someone/fork", INPUT_PROVIDER="anthropic",
                                             ANTHROPIC_API_KEY="")
        self.assertEqual(code, 0)
        self.assertIn("6 untriaged", summary)
        self.assertIn("read-only token on a fork PR", log)

    def test_pull_request_target_is_refused(self):
        fake = FakeGitHub(self)
        code, _, log = self.run_action(fake, GITHUB_EVENT_NAME="pull_request_target")
        self.assertEqual(code, 2)
        self.assertIn("only supports the pull_request event", log)
        self.assertEqual(fake.server.requests, [])

    def test_entry_point_ignores_modules_in_the_scanned_repository(self):
        repo = temp_repo(self, {"json.py": "raise SystemExit(99)", "triage/__init__.py": "raise SystemExit(99)"})
        result = subprocess.run(
            ["python3", "-I", str(ROOT / "action_entry.py")], cwd=repo, capture_output=True,
            env={"PATH": os.environ["PATH"], "PYTHONPATH": str(repo)},
        )
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_action_yml_never_puts_expressions_in_a_script(self):
        lines = (ROOT / "action.yml").read_text().splitlines()
        runs = [line for line in lines if line.strip().startswith("run:")]
        self.assertTrue(runs)
        self.assertFalse(any("${{" in line or line.strip() == "run: |" for line in runs))


if __name__ == "__main__":
    unittest.main()

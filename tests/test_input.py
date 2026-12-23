"""Parsing, grouping, redaction, path safety."""

import os
import time
import unittest

from tests.helpers import EXAMPLES, REPORT, finding, temp_repo
from triage import context, findings, redact


class ParsingTests(unittest.TestCase):
    def test_real_semgrep_report(self):
        found, errors = findings.load(REPORT)
        self.assertEqual(errors, 0)
        self.assertEqual(
            {f.rule_id for f in found},
            {"demo-sql-injection", "demo-command-injection", "demo-js-command-injection",
             "demo-hardcoded-secret"},
        )
        self.assertTrue(all((EXAMPLES / f.path).is_file() for f in found))

    def test_bad_reports_are_rejected(self):
        for text in ("", "[]", '{"results": [{}]}', '{"results": 3}', "null"):
            with self.subTest(text=text), self.assertRaises(findings.ParseError):
                findings.parse(text)

    def test_unknown_severity_counts_as_high(self):
        self.assertEqual(findings.level("SOMETHING_NEW"), "high")
        self.assertEqual(findings.level("warning"), "medium")


class GroupingTests(unittest.TestCase):
    def test_same_code_twice_is_one_group_and_lines_do_not_matter(self):
        repo = temp_repo(self, {"app.py": "eval(x)\ny = 1\neval(x)\n"})
        found = [finding(line=1), finding(line=3), finding(line=3)]
        groups = findings.group(found, lambda f: context.matched_code(repo, f, {}))
        self.assertEqual(len(groups), 1)
        self.assertEqual([f.start_line for f in groups[0].occurrences], [1, 3])
        self.assertEqual(
            findings.fingerprint(finding(line=1), "eval(x)"),
            findings.fingerprint(finding(line=90), "  eval(x)  "),
        )

    def test_different_files_rules_or_unreadable_code_stay_separate(self):
        found = [finding(line=1), finding(line=2), finding(path="b.py"), finding(rule="other")]
        self.assertEqual(len(findings.group(found, lambda f: "")), 4)

    def test_high_severity_first(self):
        found = [finding(severity="low", rule="a"), finding(severity="high", rule="b")]
        self.assertEqual(findings.group(found, lambda f: "")[0].severity, "high")


class RedactionTests(unittest.TestCase):
    SECRETS = [
        "AKIA" + "ABCDEFGHIJKLMNOP",
        "ghp_" + "a1B2" * 9,
        "sk-" + "ant-" + "x" * 30,
        "eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.SflKxwRJSMeKKF2Q",
    ]

    def test_known_token_shapes(self):
        for secret in self.SECRETS:
            with self.subTest(secret=secret[:4]):
                self.assertNotIn(secret, redact.redact(f"x = call({secret!r})"))

    def test_assignments_urls_and_env_lines(self):
        cases = [
            'DB_PASSWORD = "hunter2hunter2"',
            "{'api_key': 'hunter2hunter2'}",
            'config["secret"] = "hunter2hunter2"',
            "url = 'postgres://admin:hunter2hunter2@db:5432/app'",
            "API_TOKEN=hunter2hunter2",
            "headers = 'Bearer hunter2hunter2hunter2'",
        ]
        for case in cases:
            with self.subTest(case=case):
                self.assertNotIn("hunter2", redact.redact(case))

    def test_private_key_keeps_line_count(self):
        text = "a\n-----BEGIN RSA PRIVATE KEY-----\nMIIEdata\n-----END RSA PRIVATE KEY-----\nb"
        cleaned = redact.redact(text)
        self.assertNotIn("MIIE", cleaned)
        self.assertEqual(cleaned.count("\n"), text.count("\n"))

    def test_hostile_long_input_does_not_hang(self):
        started = time.monotonic()
        for text in ("a" * 300_000, "a." * 150_000, "-eyJ" * 75_000, "password" * 40_000, "PASSWORD" * 40_000, "\n" * 300_000):
            redact.redact(text)
        self.assertLess(time.monotonic() - started, 20)

    def test_normal_code_is_untouched(self):
        for code in ("token = request.args.get('t')", "TABLE = 'orders'", "password = input()"):
            self.assertEqual(redact.redact(code), code)


class ContextTests(unittest.TestCase):
    def test_path_traversal_is_refused(self):
        repo = temp_repo(self, {"in/app.py": "x\n", "outside.txt": "secret\n", "in/.git/config": "c\n"})
        inside = repo / "in"
        os.symlink(repo / "outside.txt", inside / "link.py")
        os.symlink(inside / ".git", inside / "gitlink")
        for path in ("../outside.txt", "/etc/passwd", "link.py", "a/../../outside.txt",
                     ".git/config", "gitlink/config", "", "a\0b", "."):
            with self.subTest(path=path), self.assertRaises(context.ContextError):
                context.safe_path(inside, path)
        self.assertTrue(context.safe_path(inside, "app.py").is_file())

    def test_binary_and_huge_files_are_refused(self):
        repo = temp_repo(self, {"bin.py": "a\0b", "big.py": "x" * (context.MAX_FILE_BYTES + 1)})
        for name in ("bin.py", "big.py"):
            with self.assertRaises(context.ContextError):
                context.read_lines(repo, name)

    def test_window_is_capped_and_redacted(self):
        lines = [f"line{i}" for i in range(1, 30)]
        lines[11] = 'PASSWORD = "hunter2hunter2"'
        lines[12] = "y" * 5000
        repo = temp_repo(self, {"app.py": "\n".join(lines)})
        group = findings.Group("x", [finding(line=12)])
        code, matched, complete = context.extract(repo, group, 2)
        self.assertTrue(complete)
        self.assertIn("line10", code)
        self.assertNotIn("line9\n", code)
        self.assertNotIn("hunter2", code + matched)
        self.assertLess(len(code), 1000)

    def test_too_many_occurrences_is_incomplete(self):
        repo = temp_repo(self, {"app.py": "eval(x)\n" * 20})
        group = findings.Group("x", [finding(line=i) for i in range(1, 9)])
        self.assertFalse(context.extract(repo, group, 1)[2])


if __name__ == "__main__":
    unittest.main()

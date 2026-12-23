"""The few GitHub REST calls this tool needs."""

import json
import urllib.error
import urllib.request

from .providers import OPENER, check_url
from .render import MARKER

MAX_PAGES = 30


class GitHubError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class GitHub:
    def __init__(self, token, repository, base_url="https://api.github.com", bot="github-actions[bot]"):
        owner, _, name = repository.partition("/")
        if not owner or not name or "/" in name or ".." in repository:
            raise ValueError("repository must be owner/name")
        self.token = token
        self.repo = f"{check_url(base_url)}/repos/{owner}/{name}"
        self.bot = bot

    def _call(self, method, path, body=None):
        request = urllib.request.Request(
            self.repo + path,
            data=None if body is None else json.dumps(body).encode(),
            method=method,
            headers={
                "authorization": f"Bearer {self.token}",
                "accept": "application/vnd.github+json",
                "content-type": "application/json",
                "user-agent": "semgrep-ai-triage",
                "x-github-api-version": "2022-11-28",
            },
        )
        try:
            with OPENER.open(request, timeout=30) as response:
                return json.loads(response.read() or b"null")
        except urllib.error.HTTPError as exc:
            exc.close()
            raise GitHubError(f"GitHub {method} returned HTTP {exc.code}", exc.code) from exc
        except (OSError, ValueError) as exc:
            raise GitHubError(f"GitHub {method} failed: {type(exc).__name__}") from exc

    def _pages(self, path):
        for page in range(1, MAX_PAGES + 1):
            batch = self._call("GET", f"{path}?per_page=100&page={page}")
            yield from batch
            if len(batch) < 100:
                return

    def changed_files(self, number):
        """Files added or modified by the pull request (GitHub lists at most 3000)."""
        return [
            f["filename"]
            for f in self._pages(f"/pulls/{int(number)}/files")
            if f.get("status") != "removed"
        ]

    def find_comment(self, number):
        """Our own earlier comment. A marker pasted by another user does not count."""
        for comment in self._pages(f"/issues/{int(number)}/comments"):
            user = comment.get("user") or {}
            if user.get("login") == self.bot and str(comment.get("body", "")).startswith(MARKER):
                return comment["id"]
        return None

    def upsert_comment(self, number, body, create=True):
        """Return "updated", "created" or "skipped"."""
        existing = self.find_comment(number)
        if existing is not None:
            self._call("PATCH", f"/issues/comments/{int(existing)}", {"body": body})
            return "updated"
        if not create:
            return "skipped"
        self._call("POST", f"/issues/{int(number)}/comments", {"body": body})
        return "created"

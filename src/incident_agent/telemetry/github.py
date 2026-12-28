"""Read-only GitHub change source: recent merged PRs and commits for a service's repo.

Everything returned here is attacker-controllable text (PR titles, bodies, commit
messages). This module does not try to clean it. It is returned through the
`list_recent_deployments` tool, so the ToolGateway redacts secrets and wraps it as
<untrusted_data> before it can reach the model, the same as fixture telemetry.
"""

from __future__ import annotations

import re
from typing import Any, Protocol

import httpx

_REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
MAX_TEXT_CHARS = 500


class ChangeSource(Protocol):
    def handles(self, service: str) -> bool: ...

    def recent_changes(self, service: str, limit: int = 5) -> dict[str, Any]: ...


class GitHubChangeSource:
    """Fetch recent merged PRs and commits via the public REST API. GET requests only."""

    def __init__(
        self,
        *,
        repos: dict[str, str],
        token: str | None = None,
        base_url: str = "https://api.github.com",
        timeout_seconds: float = 4.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        for service, repo in repos.items():
            if not _REPO_RE.match(repo):
                raise ValueError(f"invalid GitHub repo {repo!r} for service {service!r}; expected owner/name")
        self.repos = dict(repos)
        self._token = token
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.transport = transport

    def __repr__(self) -> str:  # never show the token
        return f"GitHubChangeSource(repos={self.repos!r}, token={'set' if self._token else 'unset'})"

    def handles(self, service: str) -> bool:
        return service in self.repos

    def recent_changes(self, service: str, limit: int = 5) -> dict[str, Any]:
        repo = self.repos.get(service)
        if repo is None:
            return {"source": "github", "repo": None, "changes": []}
        try:
            with httpx.Client(
                base_url=self.base_url,
                headers=self._headers(),
                timeout=self.timeout_seconds,
                transport=self.transport,
                follow_redirects=False,
            ) as client:
                pulls = self._get_list(
                    client,
                    f"/repos/{repo}/pulls",
                    {"state": "closed", "sort": "updated", "direction": "desc", "per_page": str(limit * 2)},
                )
                commits = self._get_list(client, f"/repos/{repo}/commits", {"per_page": str(limit)})
        except httpx.HTTPStatusError as exc:
            return _error(repo, f"GitHub returned HTTP {exc.response.status_code}")
        except httpx.HTTPError as exc:
            return _error(repo, f"GitHub request failed: {type(exc).__name__}")
        merged = [_pull_summary(pr) for pr in pulls if isinstance(pr, dict) and pr.get("merged_at")][:limit]
        recent_commits = [_commit_summary(item) for item in commits if isinstance(item, dict)][:limit]
        return {"source": "github", "repo": repo, "merged_pull_requests": merged, "commits": recent_commits}

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "incident-agent-readonly",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    @staticmethod
    def _get_list(client: httpx.Client, path: str, params: dict[str, str]) -> list[Any]:
        response = client.get(path, params=params)
        response.raise_for_status()
        body = response.json()
        return body if isinstance(body, list) else []


def _error(repo: str, message: str) -> dict[str, Any]:
    return {"source": "github", "repo": repo, "error": message, "merged_pull_requests": [], "commits": []}


def _clip(value: object) -> str:
    text = str(value or "")
    return text if len(text) <= MAX_TEXT_CHARS else text[:MAX_TEXT_CHARS] + "...[truncated]"


def _login(value: object) -> str | None:
    if isinstance(value, dict):
        login = value.get("login")
        return str(login) if login else None
    return None


def _pull_summary(pr: dict[str, Any]) -> dict[str, Any]:
    return {
        "number": pr.get("number"),
        "title": _clip(pr.get("title")),
        "body": _clip(pr.get("body")),
        "author": _login(pr.get("user")),
        "merge_commit_sha": pr.get("merge_commit_sha"),
        "merged_at": pr.get("merged_at"),
    }


def _commit_summary(item: dict[str, Any]) -> dict[str, Any]:
    commit = item.get("commit")
    commit = commit if isinstance(commit, dict) else {}
    author_block = commit.get("author")
    author_block = author_block if isinstance(author_block, dict) else {}
    message = str(commit.get("message") or "")
    return {
        "sha": str(item.get("sha") or "")[:12],
        "message": _clip(message.splitlines()[0] if message else ""),
        "author": _login(item.get("author")) or author_block.get("name"),
        "committed_at": author_block.get("date"),
    }

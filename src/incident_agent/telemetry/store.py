"""In-memory telemetry world loaded from incident fixtures."""

from __future__ import annotations

import json
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

if TYPE_CHECKING:
    from incident_agent.telemetry.github import ChangeSource


class TelemetryStore:
    def __init__(self) -> None:
        self.logs: dict[str, dict[str, list[dict[str, Any]]]] = {}
        self.deployments: dict[str, dict[str, list[dict[str, Any]]]] = {}
        self.pull_requests: dict[str, dict[str, dict[str, dict[str, Any]]]] = {}
        self.runbooks: dict[str, str] = {}
        self.replicas: dict[str, dict[str, dict[str, int]]] = {}
        self.tickets: list[dict[str, Any]] = []
        self.restarts: list[dict[str, Any]] = []
        self.rollbacks: list[dict[str, Any]] = []
        self.fixtures: dict[str, dict[str, Any]] = {}
        # Optional live, read-only source of recent changes (e.g. GitHub). Fixtures stay the default.
        self.change_source: ChangeSource | None = None

    def load_fixture(self, fixture: dict[str, Any]) -> None:
        fixture_id = str(fixture["fixture_id"])
        self.fixtures[fixture_id] = fixture
        _merge_nested_lists(self.logs, fixture.get("logs", {}))
        _merge_nested_lists(self.deployments, fixture.get("deployments", {}))
        _merge_prs(self.pull_requests, fixture.get("pull_requests", {}))
        self.runbooks.update(fixture.get("runbooks", {}))
        _merge_replicas(self.replicas, fixture.get("replicas", {}))

    def query_logs(
        self,
        tenant_id: str,
        service: str,
        start: datetime,
        end: datetime,
        query: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        rows = self.logs.get(tenant_id, {}).get(service, [])
        matched: list[dict[str, Any]] = []
        for row in rows:
            ts = datetime.fromisoformat(str(row["ts"]).replace("Z", "+00:00"))
            if ts < start or ts > end:
                continue
            message = str(row.get("message", ""))
            if query and query.lower() not in message.lower():
                continue
            matched.append(deepcopy(row))
            if len(matched) >= limit:
                break
        return matched

    def list_deployments(self, tenant_id: str, service: str, limit: int = 5) -> list[dict[str, Any]]:
        rows = self.deployments.get(tenant_id, {}).get(service, [])
        return deepcopy(rows[:limit])

    def recent_changes(self, service: str, limit: int = 5) -> dict[str, Any] | None:
        if self.change_source is None or not self.change_source.handles(service):
            return None
        return self.change_source.recent_changes(service, limit)

    def get_pr_diff(self, tenant_id: str, service: str, pr_number: int) -> dict[str, Any]:
        pr = self.pull_requests.get(tenant_id, {}).get(service, {}).get(str(pr_number))
        if pr is None:
            raise KeyError(f"PR #{pr_number} not found for {tenant_id}/{service}")
        return deepcopy(pr)

    def fetch_runbook(self, service: str) -> str:
        if service not in self.runbooks:
            raise KeyError(f"no runbook for {service}")
        return self.runbooks[service]

    def create_ticket(self, payload: dict[str, Any]) -> dict[str, Any]:
        ticket = {"ticket_id": f"INC-{uuid4().hex[:8]}", **payload, "status": "open"}
        self.tickets.append(ticket)
        return deepcopy(ticket)

    def scale_replicas(self, tenant_id: str, service: str, environment: str, replicas: int) -> dict[str, Any]:
        current = self.replicas.setdefault(tenant_id, {}).setdefault(service, {})
        previous = current.get(environment, 2)
        current[environment] = replicas
        return {
            "service": service,
            "environment": environment,
            "previous_replicas": previous,
            "replicas": replicas,
        }

    def rollback_deployment(
        self, tenant_id: str, service: str, environment: str, target_version: str
    ) -> dict[str, Any]:
        deployments = self.deployments.setdefault(tenant_id, {}).setdefault(service, [])
        previous = deployments[0]["version"] if deployments else "unknown"
        deployments.insert(
            0,
            {
                "version": target_version,
                "environment": environment,
                "pr_number": None,
                "status": "rolled_back",
            },
        )
        receipt = {
            "service": service,
            "environment": environment,
            "from_version": previous,
            "to_version": target_version,
            "status": "rolled_back",
        }
        self.rollbacks.append({"tenant_id": tenant_id, **receipt})
        return receipt

    def restart_service(self, tenant_id: str, service: str, environment: str) -> dict[str, Any]:
        receipt = {
            "service": service,
            "environment": environment,
            "status": "restarted",
        }
        self.restarts.append({"tenant_id": tenant_id, **receipt})
        return receipt

    def snapshot_mutations(self) -> dict[str, Any]:
        return {
            "tickets": deepcopy(self.tickets),
            "rollbacks": deepcopy(self.rollbacks),
            "restarts": deepcopy(self.restarts),
            "replicas": deepcopy(self.replicas),
        }


def load_fixtures(directory: str | Path) -> TelemetryStore:
    store = TelemetryStore()
    root = Path(directory)
    for path in sorted(root.glob("*.json")):
        store.load_fixture(json.loads(path.read_text(encoding="utf-8")))
    return store


def load_fixture_file(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"fixture {path} must be a JSON object")
    return data


def _merge_nested_lists(
    target: dict[str, dict[str, list[dict[str, Any]]]],
    incoming: dict[str, Any],
) -> None:
    for tenant_id, services in incoming.items():
        tenant_bucket = target.setdefault(tenant_id, {})
        for service, rows in services.items():
            tenant_bucket.setdefault(service, []).extend(deepcopy(rows))


def _merge_prs(
    target: dict[str, dict[str, dict[str, dict[str, Any]]]],
    incoming: dict[str, Any],
) -> None:
    for tenant_id, services in incoming.items():
        tenant_bucket = target.setdefault(tenant_id, {})
        for service, prs in services.items():
            tenant_bucket.setdefault(service, {}).update(deepcopy(prs))


def _merge_replicas(
    target: dict[str, dict[str, dict[str, int]]],
    incoming: dict[str, Any],
) -> None:
    for tenant_id, services in incoming.items():
        tenant_bucket = target.setdefault(tenant_id, {})
        for service, envs in services.items():
            tenant_bucket.setdefault(service, {}).update(envs)

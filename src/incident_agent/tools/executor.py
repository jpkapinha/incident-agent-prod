"""Execute validated tools against the simulated telemetry store."""

from __future__ import annotations

from typing import Any

from incident_agent.telemetry.store import TelemetryStore
from incident_agent.tools.catalog import ToolCatalog
from incident_agent.tools.schemas import (
    CreateIncidentTicketArgs,
    FetchRunbookArgs,
    GetPrDiffArgs,
    ListRecentDeploymentsArgs,
    QueryServiceLogsArgs,
    RestartServiceArgs,
    RollbackDeploymentArgs,
    ScaleReplicasArgs,
)


class ToolExecutor:
    def __init__(self, store: TelemetryStore, catalog: ToolCatalog | None = None) -> None:
        self.store = store
        self.catalog = catalog or ToolCatalog()

    def execute(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        parsed = self.catalog.validate(tool_name, arguments)
        if isinstance(parsed, QueryServiceLogsArgs):
            logs = self.store.query_logs(
                parsed.tenant_id,
                parsed.service,
                parsed.start,
                parsed.end,
                parsed.query,
                parsed.limit,
            )
            return {"logs": logs, "count": len(logs)}
        if isinstance(parsed, ListRecentDeploymentsArgs):
            deployments = self.store.list_deployments(parsed.tenant_id, parsed.service, parsed.limit)
            result: dict[str, Any] = {"deployments": deployments}
            changes = self.store.recent_changes(parsed.service, parsed.limit)
            if changes is not None:
                result["changes"] = changes
            return result
        if isinstance(parsed, GetPrDiffArgs):
            return self.store.get_pr_diff(parsed.tenant_id, parsed.service, parsed.pr_number)
        if isinstance(parsed, FetchRunbookArgs):
            return {"service": parsed.service, "runbook": self.store.fetch_runbook(parsed.service)}
        if isinstance(parsed, CreateIncidentTicketArgs):
            return self.store.create_ticket(parsed.model_dump())
        if isinstance(parsed, ScaleReplicasArgs):
            return self.store.scale_replicas(parsed.tenant_id, parsed.service, parsed.environment, parsed.replicas)
        if isinstance(parsed, RollbackDeploymentArgs):
            return self.store.rollback_deployment(
                parsed.tenant_id, parsed.service, parsed.environment, parsed.target_version
            )
        if isinstance(parsed, RestartServiceArgs):
            return self.store.restart_service(parsed.tenant_id, parsed.service, parsed.environment)
        raise KeyError(f"no executor for {tool_name}")

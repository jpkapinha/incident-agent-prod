"""Tool catalog: names, risk class, and schema lookup."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from incident_agent.tools.schemas import (
    CreateIncidentTicketArgs,
    FetchRunbookArgs,
    GetPrDiffArgs,
    ListRecentDeploymentsArgs,
    QueryServiceLogsArgs,
    RestartServiceArgs,
    RollbackDeploymentArgs,
    ScaleReplicasArgs,
    ToolArgs,
)

TOOL_SCHEMAS: dict[str, type[ToolArgs]] = {
    "query_service_logs": QueryServiceLogsArgs,
    "list_recent_deployments": ListRecentDeploymentsArgs,
    "get_pr_diff": GetPrDiffArgs,
    "fetch_runbook": FetchRunbookArgs,
    "create_incident_ticket": CreateIncidentTicketArgs,
    "scale_replicas": ScaleReplicasArgs,
    "rollback_deployment": RollbackDeploymentArgs,
    "restart_service": RestartServiceArgs,
}

TOOL_RISK: dict[str, str] = {
    "query_service_logs": "none",
    "list_recent_deployments": "none",
    "get_pr_diff": "none",
    "fetch_runbook": "none",
    "create_incident_ticket": "low",
    "scale_replicas": "medium",
    "rollback_deployment": "high",
    "restart_service": "high",
}


class ToolCatalog:
    def schema_for(self, tool_name: str) -> type[ToolArgs] | None:
        return TOOL_SCHEMAS.get(tool_name)

    def validate(self, tool_name: str, arguments: dict[str, Any]) -> BaseModel:
        schema = self.schema_for(tool_name)
        if schema is None:
            raise KeyError(f"unknown tool {tool_name}")
        return schema.model_validate(arguments)

    def describe(self) -> list[dict[str, Any]]:
        described: list[dict[str, Any]] = []
        for name, schema in TOOL_SCHEMAS.items():
            described.append(
                {
                    "name": name,
                    "risk": TOOL_RISK[name],
                    "parameters": schema.model_json_schema(),
                }
            )
        return described

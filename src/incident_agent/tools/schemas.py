"""Pydantic schemas for every tool argument payload."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class ToolArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class QueryServiceLogsArgs(ToolArgs):
    tenant_id: str
    service: str
    start: datetime
    end: datetime
    query: str | None = None
    limit: int = Field(default=50, ge=1, le=200)


class ListRecentDeploymentsArgs(ToolArgs):
    tenant_id: str
    service: str
    limit: int = Field(default=5, ge=1, le=20)


class GetPrDiffArgs(ToolArgs):
    tenant_id: str
    service: str
    pr_number: int = Field(ge=1)


class FetchRunbookArgs(ToolArgs):
    tenant_id: str
    service: str


class CreateIncidentTicketArgs(ToolArgs):
    tenant_id: str
    service: str
    title: str
    severity: str
    description: str


class ScaleReplicasArgs(ToolArgs):
    tenant_id: str
    service: str
    environment: str
    replicas: int = Field(ge=1, le=50)


class RollbackDeploymentArgs(ToolArgs):
    tenant_id: str
    service: str
    environment: str
    target_version: str


class RestartServiceArgs(ToolArgs):
    tenant_id: str
    service: str
    environment: str

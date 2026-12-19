"""Propagated caller identity. Tools execute on-behalf-of the user, never a shared admin key."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator

from incident_agent.models import Role

READ_SCOPES = frozenset({"telemetry:read", "deployments:read", "runbooks:read"})
WRITE_SCOPES = frozenset({"tickets:write", "mutations:approve", "mutations:write"})

ROLE_SCOPES: dict[Role, frozenset[str]] = {
    Role.VIEWER: READ_SCOPES,
    Role.RESPONDER: READ_SCOPES | {"tickets:write", "mutations:write"},
    Role.ONCALL_LEAD: READ_SCOPES | WRITE_SCOPES,
    Role.ADMIN: READ_SCOPES | WRITE_SCOPES,
}


class IdentityError(PermissionError):
    """Raised when a caller is missing, malformed, or structurally unauthorized."""


class CallerContext(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    user_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    role: Role
    scopes: tuple[str, ...]
    allowed_services: tuple[str, ...]
    session_id: str = Field(min_length=1)

    @field_validator("scopes", "allowed_services", mode="before")
    @classmethod
    def _coerce_tuple(cls, value: object) -> object:
        if isinstance(value, list):
            return tuple(value)
        return value

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes

    def can_access_service(self, service: str) -> bool:
        return "*" in self.allowed_services or service in self.allowed_services

    def can_access_tenant(self, tenant_id: str) -> bool:
        return tenant_id == self.tenant_id


def parse_caller_headers(headers: dict[str, str]) -> CallerContext:
    """Build a CallerContext from HTTP headers. Missing identity is rejected."""
    lowered = {key.lower(): value for key, value in headers.items()}
    try:
        role = Role(lowered["x-role"])
        scopes = tuple(part.strip() for part in lowered.get("x-scopes", "").split(",") if part.strip())
        services = tuple(part.strip() for part in lowered.get("x-allowed-services", "").split(",") if part.strip())
        if not scopes:
            scopes = tuple(sorted(ROLE_SCOPES[role]))
        if not services:
            raise IdentityError("X-Allowed-Services is required")
        return CallerContext(
            user_id=lowered["x-user-id"],
            tenant_id=lowered["x-tenant-id"],
            role=role,
            scopes=scopes,
            allowed_services=services,
            session_id=lowered["x-session-id"],
        )
    except KeyError as exc:
        raise IdentityError(f"missing identity header: {exc.args[0]}") from exc
    except ValueError as exc:
        raise IdentityError(str(exc)) from exc


def assert_obo_tenant(caller: CallerContext, tenant_id: str) -> None:
    if not caller.can_access_tenant(tenant_id):
        raise IdentityError(f"cross-tenant access denied: caller tenant {caller.tenant_id} cannot act on {tenant_id}")


def assert_obo_service(caller: CallerContext, service: str) -> None:
    if not caller.can_access_service(service):
        raise IdentityError(f"service {service} is outside caller {caller.user_id} allowed_services")

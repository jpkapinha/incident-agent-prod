"""CLI for triage, demo, eval, and local serving."""

from __future__ import annotations

import json
from pathlib import Path

import typer
import uvicorn

from incident_agent.agent.production import ProductionIncidentAgent
from incident_agent.config import load_settings
from incident_agent.governance.assertions import CallerAssertionError, mint_caller_assertion
from incident_agent.governance.identity import ROLE_SCOPES, CallerContext
from incident_agent.models import IncidentAlert, Role
from incident_agent.runtime import build_runtime
from incident_agent.telemetry.store import load_fixture_file

app = typer.Typer(no_args_is_help=True, add_completion=False)


@app.command()
def triage(
    fixture: str = typer.Option(..., help="Fixture id, e.g. bad_deploy_checkout"),
    fixtures_dir: Path = typer.Option(Path("fixtures")),
) -> None:
    runtime = build_runtime(fixtures_dir=fixtures_dir, memory=True)
    payload = load_fixture_file(fixtures_dir / f"{fixture}.json")
    alert = IncidentAlert.model_validate(payload["alert"])
    caller = CallerContext.model_validate(payload["default_caller"])
    outcome = ProductionIncidentAgent(runtime).triage(alert, caller)
    typer.echo(json.dumps(outcome.model_dump(mode="json"), indent=2))


@app.command()
def serve(host: str = "0.0.0.0", port: int = 8080) -> None:
    uvicorn.run("incident_agent.api.app:app", host=host, port=port, reload=False)


@app.command("mint-assertion")
def mint_assertion(
    user_id: str = typer.Option(..., help="Subject (sub) of the assertion"),
    tenant_id: str = typer.Option(...),
    role: Role = typer.Option(Role.RESPONDER),
    allowed_services: str = typer.Option(..., help="Comma-separated services"),
    session_id: str = typer.Option(...),
    scopes: str = typer.Option("", help="Comma-separated scopes; defaults to the role's scopes"),
    ttl_seconds: int = typer.Option(300, min=1, max=3600),
) -> None:
    """Mint a local HS256 caller assertion. A stand-in for an IdP, for local testing only."""
    settings = load_settings()
    key = settings.assertion_signing_key.get_secret_value() if settings.assertion_signing_key else ""
    if not key or not settings.assertion_issuer:
        typer.echo(
            "Set INCIDENT_AGENT_ASSERTION_SIGNING_KEY and INCIDENT_AGENT_ASSERTION_ISSUER first.",
            err=True,
        )
        raise typer.Exit(code=2)
    scope_list = [part.strip() for part in scopes.split(",") if part.strip()] or sorted(ROLE_SCOPES[role])
    caller = CallerContext(
        user_id=user_id,
        tenant_id=tenant_id,
        role=role,
        scopes=tuple(scope_list),
        allowed_services=tuple(part.strip() for part in allowed_services.split(",") if part.strip()),
        session_id=session_id,
    )
    try:
        token = mint_caller_assertion(
            caller,
            signing_key=key,
            issuer=settings.assertion_issuer,
            audience=settings.assertion_audience,
            ttl_seconds=ttl_seconds,
        )
    except CallerAssertionError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc
    typer.echo(token)


@app.command("demo-ep1")
def demo_ep1() -> None:
    import runpy

    runpy.run_path("examples/episode_01_vibe_vs_prod.py", run_name="__main__")


if __name__ == "__main__":
    app()

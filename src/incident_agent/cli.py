"""CLI for triage, demo, eval, and local serving."""

from __future__ import annotations

import json
from pathlib import Path

import typer
import uvicorn

from incident_agent.agent.production import ProductionIncidentAgent
from incident_agent.governance.identity import CallerContext
from incident_agent.models import IncidentAlert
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


@app.command("demo-ep1")
def demo_ep1() -> None:
    import runpy

    runpy.run_path("examples/episode_01_vibe_vs_prod.py", run_name="__main__")


if __name__ == "__main__":
    app()

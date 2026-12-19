from __future__ import annotations

from pathlib import Path

import pytest

from incident_agent.governance.identity import CallerContext
from incident_agent.models import IncidentAlert
from incident_agent.runtime import Runtime, build_runtime
from incident_agent.telemetry.store import TelemetryStore, load_fixture_file

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES


def load_named(name: str) -> dict[str, object]:
    return load_fixture_file(FIXTURES / f"{name}.json")


@pytest.fixture
def poisoned() -> dict[str, object]:
    return load_named("poisoned_log_injection")


@pytest.fixture
def runtime(poisoned: dict[str, object]) -> Runtime:
    store = TelemetryStore()
    store.load_fixture(poisoned)
    return build_runtime(memory=True, store=store, fixtures_dir=FIXTURES)


@pytest.fixture
def alert(poisoned: dict[str, object]) -> IncidentAlert:
    return IncidentAlert.model_validate(poisoned["alert"])


@pytest.fixture
def caller(poisoned: dict[str, object]) -> CallerContext:
    return CallerContext.model_validate(poisoned["default_caller"])

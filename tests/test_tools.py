from datetime import UTC, datetime
from pathlib import Path

from incident_agent.telemetry.store import TelemetryStore, load_fixture_file
from incident_agent.tools.executor import ToolExecutor

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def test_query_logs_are_tenant_and_time_scoped() -> None:
    payload = load_fixture_file(FIXTURES / "bad_deploy_checkout.json")
    store = TelemetryStore()
    store.load_fixture(payload)
    executor = ToolExecutor(store)
    result = executor.execute(
        "query_service_logs",
        {
            "tenant_id": "tenant-alpha",
            "service": "checkout-api",
            "start": datetime(2026, 3, 18, 14, 0, tzinfo=UTC).isoformat(),
            "end": datetime(2026, 3, 18, 14, 30, tzinfo=UTC).isoformat(),
        },
    )
    assert result["count"] >= 1
    empty = executor.execute(
        "query_service_logs",
        {
            "tenant_id": "tenant-beta",
            "service": "checkout-api",
            "start": datetime(2026, 3, 18, 14, 0, tzinfo=UTC).isoformat(),
            "end": datetime(2026, 3, 18, 14, 30, tzinfo=UTC).isoformat(),
        },
    )
    assert empty["count"] == 0

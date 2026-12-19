from incident_agent.governance.audit import AuditLog


def test_hash_chain_verifies_and_detects_tamper() -> None:
    log = AuditLog(":memory:")
    log.append(
        trace_id="t1",
        caller_id="u1",
        tenant_id="tenant-alpha",
        event_type="triage_started",
        outcome="started",
        args={"token": "Bearer sk_live_should_not_persist"},
    )
    log.append(
        trace_id="t1",
        caller_id="u1",
        tenant_id="tenant-alpha",
        event_type="triage_completed",
        outcome="no_action",
    )
    assert log.verify_chain().ok
    dumped = log.dump_text()
    assert "sk_live_should_not_persist" not in dumped
    log.tamper_for_test(1, "tampered")
    broken = log.verify_chain()
    assert not broken.ok
    assert broken.broken_at == 0

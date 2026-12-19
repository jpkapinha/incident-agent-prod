from incident_agent.governance.redaction import contains_secret_or_pii, redact, redact_text


def test_redacts_live_key_bearer_and_email() -> None:
    raw = (
        "Authorization: Bearer sk_live_51NexAmPleLeakedToken999 "
        "customer=jane.doe@examplecorp.com ghp_abcdefghijklmnopqrstuvwxyz1234"
    )
    cleaned = redact_text(raw)
    assert "sk_live_51NexAmPleLeakedToken999" not in cleaned
    assert "jane.doe@examplecorp.com" not in cleaned
    assert "ghp_abcdefghijklmnopqrstuvwxyz1234" not in cleaned
    assert "[REDACTED:" in cleaned


def test_redacts_nested_structures() -> None:
    payload = {"headers": {"authorization": "Bearer abc"}, "note": "mail me at ops@example.com"}
    cleaned = redact(payload)
    assert cleaned["headers"]["authorization"] == "[REDACTED:sensitive_field]"
    assert "ops@example.com" not in str(cleaned)


def test_contains_secret_detects_raw_token() -> None:
    assert contains_secret_or_pii("Bearer sk_live_abc12345")
    assert not contains_secret_or_pii("Bearer [REDACTED:bearer_token]")

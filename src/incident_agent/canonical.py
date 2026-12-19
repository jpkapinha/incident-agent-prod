"""Canonical serialization and hashing helpers."""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def sha256_hex(material: str) -> str:
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def parameter_hash(tool_name: str, arguments: dict[str, Any], tenant_id: str) -> str:
    payload = {"arguments": arguments, "tenant_id": tenant_id, "tool_name": tool_name}
    return sha256_hex(canonical_json(payload))


GENESIS_HASH = "0" * 64

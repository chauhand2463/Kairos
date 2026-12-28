"""An honest event must verify, whatever time zone its sender used."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from evidence.audit import build_audit_event, verify_audit_chain
from pydantic import ValidationError

from contracts.audit import GENESIS_HASH
from contracts.proxy import ProxyAuditEvent

LOCAL_TIME = datetime(2026, 12, 1, 12, 0, tzinfo=timezone(timedelta(hours=5)))


def test_an_event_in_another_time_zone_keeps_the_chain_valid() -> None:
    event = build_audit_event(
        prev_hash=GENESIS_HASH,
        event_id="aud_001",
        assessment_id=None,
        event_type="POLICY_DECISION",
        actor="egress-proxy",
        action="forward",
        timestamp=LOCAL_TIME,
    )

    assert verify_audit_chain([event]) == (True, None, None)
    changed = event.model_copy(update={"actor": "someone-else"})
    assert verify_audit_chain([changed])[0] is False


def test_an_event_without_a_time_zone_is_refused() -> None:
    with pytest.raises(ValidationError, match="timezone-aware"):
        ProxyAuditEvent(
            timestamp=LOCAL_TIME.replace(tzinfo=None), event_type="X", actor="a", action="b"
        )

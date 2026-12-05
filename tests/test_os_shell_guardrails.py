from __future__ import annotations

import pytest

from jarvis.os_shell.guardrails import GuardrailBoundary, GuardrailError
from jarvis.services import ApprovalService


def test_tier_zero_authorizes_without_creating_approval(database, audit) -> None:
    approvals = ApprovalService(database, audit)
    boundary = GuardrailBoundary(approvals, audit)

    result = boundary.request("telemetry.read", {"scope": "cpu"})

    assert result == {"status": "authorized", "action": "telemetry.read", "tier": 0}
    assert approvals.list() == []


def test_tier_one_is_exact_and_consumed_once(database, audit) -> None:
    approvals = ApprovalService(database, audit)
    boundary = GuardrailBoundary(approvals, audit)
    request = boundary.request("cleanup.apply", {"plan_id": "plan-1"})
    called: list[tuple[str, dict[str, object]]] = []

    result = boundary.execute_approval(
        request["approval"]["id"],
        actor="human",
        confirmation_channel="hud",
        handler=lambda action, arguments: called.append((action, arguments))
        or {"verified": True},
    )

    assert result == {"verified": True}
    assert called == [("cleanup.apply", {"plan_id": "plan-1"})]
    with pytest.raises(ValueError, match="already approved"):
        boundary.execute_approval(
            request["approval"]["id"],
            actor="human",
            confirmation_channel="hud",
            handler=lambda _action, _arguments: {"verified": True},
        )


def test_tier_two_requires_explicit_hud_or_voice_channel(database, audit) -> None:
    boundary = GuardrailBoundary(ApprovalService(database, audit), audit)
    request = boundary.request("security.quarantine", {"sha256": "a" * 64})

    with pytest.raises(GuardrailError, match="HUD or voice"):
        boundary.execute_approval(
            request["approval"]["id"],
            actor="human",
            confirmation_channel="remote",
            handler=lambda _action, _arguments: {"verified": True},
        )

    assert request["approval"]["id"] == boundary.approvals.list(status="pending")[0]["id"]


def test_unknown_action_fails_closed(database, audit) -> None:
    boundary = GuardrailBoundary(ApprovalService(database, audit), audit)

    with pytest.raises(GuardrailError, match="allowlist"):
        boundary.request("shell.execute", {"command": "whoami"})

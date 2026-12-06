"""Approval boundaries for desktop-shell actions."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

from ..audit import AuditLog
from ..services import ApprovalService


class GuardrailError(RuntimeError):
    """Raised when an action or approval does not match the fixed policy."""


class ActionTier(IntEnum):
    AUTO = 0
    CONFIRM = 1
    STRICT = 2


@dataclass(frozen=True, slots=True)
class ActionPolicy:
    tier: ActionTier
    description: str


ACTION_POLICIES: dict[str, ActionPolicy] = {
    "telemetry.read": ActionPolicy(ActionTier.AUTO, "Read bounded local telemetry"),
    "wallpaper.rotate": ActionPolicy(ActionTier.AUTO, "Select the next configured wallpaper"),
    "window.route": ActionPolicy(
        ActionTier.AUTO,
        "Move one visible window between active displays",
    ),
    "cleanup.preview": ActionPolicy(ActionTier.AUTO, "Calculate a non-mutating cleanup preview"),
    "workspace.open": ActionPolicy(ActionTier.CONFIRM, "Open a configured workspace"),
    "cleanup.apply": ActionPolicy(ActionTier.CONFIRM, "Apply an exact reviewed cleanup plan"),
    "shell.taskbar.set": ActionPolicy(ActionTier.CONFIRM, "Change primary taskbar visibility"),
    "sandbox.run": ActionPolicy(ActionTier.CONFIRM, "Launch an isolated simulation"),
    "security.quarantine": ActionPolicy(ActionTier.STRICT, "Quarantine an exact reviewed target"),
    "security.firewall_lockdown": ActionPolicy(ActionTier.STRICT, "Change firewall lockdown state"),
    "ollama.model.delete": ActionPolicy(ActionTier.STRICT, "Delete an exact local model"),
    "cicero.live_mutation": ActionPolicy(ActionTier.STRICT, "Mutate live Cicero state"),
}


class GuardrailBoundary:
    """Request and consume exact one-shot approvals before state changes."""

    APPROVAL_TOOL = "os_shell.action"

    def __init__(self, approvals: ApprovalService, audit: AuditLog) -> None:
        self.approvals = approvals
        self.audit = audit

    def catalog(self) -> dict[str, dict[str, Any]]:
        return {
            name: {"tier": int(policy.tier), "description": policy.description}
            for name, policy in ACTION_POLICIES.items()
        }

    def request(
        self, action: str, arguments: dict[str, Any], *, actor: str = "assistant"
    ) -> dict[str, Any]:
        policy = ACTION_POLICIES.get(action)
        if policy is None:
            raise GuardrailError("Action is not in the JARVIS-OS capability allowlist")
        if not isinstance(arguments, dict):
            raise GuardrailError("Action arguments must be a JSON object")
        if policy.tier is ActionTier.AUTO:
            self.audit.append(
                actor,
                "os_shell.action_authorized",
                f"os_shell:{action}",
                {"tier": int(policy.tier)},
            )
            return {"status": "authorized", "action": action, "tier": int(policy.tier)}
        request = self.approvals.create(
            actor,
            self.APPROVAL_TOOL,
            {"action": action, "arguments": arguments, "tier": int(policy.tier)},
            f"{policy.description}; exact arguments require human confirmation",
        )
        return {
            "status": "approval_required",
            "action": action,
            "tier": int(policy.tier),
            "approval": request,
        }

    def _claim_approval(
        self,
        request_id: str,
        *,
        actor: str,
        confirmation_channel: str,
    ) -> tuple[str, dict[str, Any]]:
        pending = self.approvals.get(request_id)
        if pending is None:
            raise GuardrailError("Approval request not found")
        if pending.get("tool_name") != self.APPROVAL_TOOL:
            raise GuardrailError("Approval belongs to a different capability")
        payload = pending.get("arguments")
        if not isinstance(payload, dict):
            raise GuardrailError("Approval payload is invalid")
        action = payload.get("action")
        arguments = payload.get("arguments")
        policy = ACTION_POLICIES.get(action) if isinstance(action, str) else None
        if (
            policy is None
            or not isinstance(arguments, dict)
            or payload.get("tier") != int(policy.tier)
        ):
            raise GuardrailError("Approval no longer matches the fixed action policy")
        if policy.tier is ActionTier.STRICT and confirmation_channel not in {"hud", "voice"}:
            raise GuardrailError("Strict actions require an explicit HUD or voice confirmation")
        claimed = self.approvals.claim_for_execution(request_id, actor)
        if claimed.get("arguments") != payload:
            raise GuardrailError("Claimed approval arguments changed")
        return action, arguments

    def _finish_execution(
        self,
        request_id: str,
        *,
        action: str,
        actor: str,
        confirmation_channel: str,
        result: dict[str, Any],
    ) -> dict[str, Any]:
        self.approvals.record_execution(
            request_id,
            succeeded=True,
            actor=actor,
            result=result,
        )
        self.audit.append(
            actor,
            "os_shell.action_executed",
            f"os_shell:{action}",
            {"approval_id": request_id, "confirmation_channel": confirmation_channel},
        )
        return result

    def _fail_execution(self, request_id: str, *, actor: str, exc: BaseException) -> None:
        self.approvals.record_execution(
            request_id,
            succeeded=False,
            actor=actor,
            result={"error": str(exc), "error_type": type(exc).__name__},
        )

    def execute_approval(
        self,
        request_id: str,
        *,
        actor: str,
        confirmation_channel: str,
        handler: Callable[[str, dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        """Consume one pending approval, execute once, and persist its result."""
        action, arguments = self._claim_approval(
            request_id, actor=actor, confirmation_channel=confirmation_channel
        )
        try:
            result = handler(action, arguments)
            if not isinstance(result, dict):
                raise GuardrailError("Action handler must return verification evidence")
        except (Exception, asyncio.CancelledError) as exc:
            self._fail_execution(request_id, actor=actor, exc=exc)
            raise
        return self._finish_execution(
            request_id,
            action=action,
            actor=actor,
            confirmation_channel=confirmation_channel,
            result=result,
        )

    async def execute_approval_async(
        self,
        request_id: str,
        *,
        actor: str,
        confirmation_channel: str,
        handler: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]:
        """Async variant of execute_approval for async subsystem bridges."""
        action, arguments = self._claim_approval(
            request_id, actor=actor, confirmation_channel=confirmation_channel
        )
        try:
            result = await handler(action, arguments)
            if not isinstance(result, dict):
                raise GuardrailError("Action handler must return verification evidence")
        except (Exception, asyncio.CancelledError) as exc:
            self._fail_execution(request_id, actor=actor, exc=exc)
            raise
        return self._finish_execution(
            request_id,
            action=action,
            actor=actor,
            confirmation_channel=confirmation_channel,
            result=result,
        )

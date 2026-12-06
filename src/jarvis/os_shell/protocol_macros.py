"""Guarded protocol macros with preview, approval binding, cancellation, and rollback."""

from __future__ import annotations

import copy
import hashlib
import json
import threading
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from ..audit import AuditLog
from .guardrails import ACTION_POLICIES, ActionTier, GuardrailBoundary, GuardrailError
from .maintenance import (
    DEFAULT_CLEANUP_PATTERNS,
    DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_TOTAL_BYTES,
    CleanupPartialRollback,
    MaintenanceCancelled,
    MaintenanceService,
    WorkspaceManager,
)

MAX_MACRO_STEPS = 16


class MacroError(RuntimeError):
    """Raised when a protocol macro definition, approval, or execution fails."""

    def __init__(self, message: str, *, evidence: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.evidence = dict(evidence) if evidence is not None else {}


class MacroCancelled(MacroError):
    """Raised when a protocol macro preview or run is cancelled and rolled back."""


def _partial_cleanup(exc: BaseException) -> CleanupPartialRollback | None:
    """Find a retained partial cleanup batch anywhere in an exception chain."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, CleanupPartialRollback):
            return current
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return None


StepHandler = Callable[[str, dict[str, Any], threading.Event | None], dict[str, Any]]
RollbackHandler = Callable[[str, dict[str, Any], str, str], dict[str, Any]]


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _canonical_json(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise MacroError("Macro step arguments must be strict JSON values") from exc


@dataclass(frozen=True, slots=True)
class MacroStep:
    """One allowlisted action inside a protocol macro."""

    step_id: str
    action: str
    arguments: dict[str, Any] = field(default_factory=dict)
    description: str = ""
    reversible: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.step_id, str) or not self.step_id.strip():
            raise MacroError("step_id must be a non-empty string")
        clean_id = self.step_id.strip()
        if len(clean_id) > 80:
            raise MacroError("step_id must be at most 80 characters")
        if self.action not in ACTION_POLICIES:
            raise GuardrailError(f"Macro action '{self.action}' is not in the capability allowlist")
        if not isinstance(self.arguments, dict):
            raise MacroError("Macro step arguments must be a JSON object")
        normalized_args = json.loads(_canonical_json(self.arguments))
        object.__setattr__(self, "step_id", clean_id)
        object.__setattr__(self, "arguments", normalized_args)
        object.__setattr__(self, "description", str(self.description).strip()[:300])

    @property
    def tier(self) -> ActionTier:
        return ACTION_POLICIES[self.action].tier

    def to_mapping(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "action": self.action,
            "tier": int(self.tier),
            "arguments": copy.deepcopy(self.arguments),
            "description": self.description,
            "reversible": self.reversible,
        }


@dataclass(frozen=True, slots=True)
class ProtocolMacro:
    """Bounded, deterministic sequence of allowlisted JARVIS-OS actions."""

    macro_id: str
    name: str
    steps: tuple[MacroStep, ...]
    description: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.macro_id, str) or not self.macro_id.strip():
            raise MacroError("macro_id must be a non-empty string")
        if not isinstance(self.name, str) or not self.name.strip():
            raise MacroError("name must be a non-empty string")
        if not self.steps or len(self.steps) > MAX_MACRO_STEPS:
            raise MacroError(f"Protocol macros must contain 1 to {MAX_MACRO_STEPS} steps")
        step_ids = [step.step_id for step in self.steps]
        if len(step_ids) != len(set(step_ids)):
            raise MacroError("Macro step_ids must be unique")
        object.__setattr__(self, "macro_id", self.macro_id.strip())
        object.__setattr__(self, "name", self.name.strip())
        object.__setattr__(self, "description", str(self.description).strip()[:500])

    @property
    def macro_sha256(self) -> str:
        payload = {
            "macro_id": self.macro_id,
            "name": self.name,
            "steps": [step.to_mapping() for step in self.steps],
        }
        return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class MacroStepPreview:
    step_id: str
    action: str
    tier: int
    requires_approval: bool
    reversible: bool
    description: str
    preview_result: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class MacroPreview:
    macro_id: str
    macro_sha256: str
    name: str
    max_tier: int
    approval_step_ids: tuple[str, ...]
    reversible_step_ids: tuple[str, ...]
    steps: tuple[MacroStepPreview, ...]
    created_at: datetime

    def summary(self) -> dict[str, Any]:
        return {
            "macro_id": self.macro_id,
            "macro_sha256": self.macro_sha256,
            "name": self.name,
            "max_tier": self.max_tier,
            "approval_step_ids": list(self.approval_step_ids),
            "reversible_step_ids": list(self.reversible_step_ids),
            "steps": [
                {
                    "step_id": step.step_id,
                    "action": step.action,
                    "tier": step.tier,
                    "requires_approval": step.requires_approval,
                    "reversible": step.reversible,
                    "description": step.description,
                    "preview_result": step.preview_result,
                }
                for step in self.steps
            ],
            "created_at": self.created_at.isoformat(),
        }


@dataclass(slots=True)
class MacroStepRecord:
    step_id: str
    action: str
    tier: int
    reversible: bool
    result: dict[str, Any]


@dataclass(slots=True)
class MacroRun:
    run_id: str
    macro: ProtocolMacro
    macro_sha256: str
    approvals_by_step: dict[str, str]
    status: str
    created_at: datetime
    completed_steps: list[MacroStepRecord] = field(default_factory=list)
    rolled_back_steps: list[str] = field(default_factory=list)
    rollback_errors: list[str] = field(default_factory=list)
    error: str | None = None
    finished_at: datetime | None = None

    def evidence(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "macro_id": self.macro.macro_id,
            "macro_sha256": self.macro_sha256,
            "status": self.status,
            "approvals_by_step": dict(self.approvals_by_step),
            "completed_steps": [
                {
                    "step_id": item.step_id,
                    "action": item.action,
                    "tier": item.tier,
                    "reversible": item.reversible,
                    "result": copy.deepcopy(item.result),
                }
                for item in self.completed_steps
            ],
            "rolled_back_steps": list(self.rolled_back_steps),
            "rollback_errors": list(self.rollback_errors),
            "error": self.error,
            "created_at": self.created_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
        }


def maintenance_macro_handlers(
    maintenance: MaintenanceService,
    workspaces: WorkspaceManager,
) -> tuple[dict[str, StepHandler], dict[str, RollbackHandler]]:
    """Build step and rollback handlers connecting maintenance and workspace actions."""

    def handle_cleanup_preview(
        _action: str,
        arguments: dict[str, Any],
        cancel_event: threading.Event | None,
    ) -> dict[str, Any]:
        target_dir = arguments.get("root")
        if not isinstance(target_dir, str):
            raise MacroError("cleanup.preview requires a string 'root' argument")
        patterns = arguments.get("patterns", list(DEFAULT_CLEANUP_PATTERNS))
        max_entries = arguments.get("max_entries", DEFAULT_MAX_ENTRIES)
        max_total_bytes = arguments.get("max_total_bytes", DEFAULT_MAX_TOTAL_BYTES)
        plan = maintenance.preview_cleanup(
            target_dir,
            patterns=patterns,
            max_entries=max_entries,
            max_total_bytes=max_total_bytes,
            actor="macro",
            cancel_event=cancel_event,
        )
        return plan.summary()

    def handle_cleanup_apply(
        _action: str,
        arguments: dict[str, Any],
        cancel_event: threading.Event | None,
    ) -> dict[str, Any]:
        plan_id = arguments.get("plan_id")
        plan_sha256 = arguments.get("plan_sha256")
        if not isinstance(plan_id, str) or not isinstance(plan_sha256, str):
            raise MacroError("cleanup.apply requires plan_id and plan_sha256")
        batch = maintenance._execute_cleanup_plan(
            plan_id=plan_id,
            expected_sha256=plan_sha256,
            actor="macro",
            cancel_event=cancel_event,
        )
        return batch.evidence()

    def rollback_cleanup_apply(
        _action: str,
        result: dict[str, Any],
        actor: str,
        reason: str,
    ) -> dict[str, Any]:
        batch_id = result.get("batch_id")
        if not isinstance(batch_id, str):
            raise MacroError("cleanup.apply step result is missing batch_id")
        return maintenance.rollback_cleanup(batch_id, actor=actor, reason=reason)

    def handle_workspace_open(
        _action: str,
        arguments: dict[str, Any],
        cancel_event: threading.Event | None,
    ) -> dict[str, Any]:
        workspace = arguments.get("workspace")
        label = arguments.get("label", "")
        if not isinstance(workspace, str) or not isinstance(label, str):
            raise MacroError("workspace.open requires string workspace and label arguments")
        session = workspaces._execute_open(
            workspace=workspace,
            label=label,
            actor="macro",
            cancel_event=cancel_event,
        )
        return session.evidence()

    def rollback_workspace_open(
        _action: str,
        result: dict[str, Any],
        actor: str,
        reason: str,
    ) -> dict[str, Any]:
        session_id = result.get("session_id")
        if not isinstance(session_id, str):
            raise MacroError("workspace.open step result is missing session_id")
        return workspaces.close_workspace(session_id, actor=actor, reason=reason)

    return (
        {
            "cleanup.preview": handle_cleanup_preview,
            "cleanup.apply": handle_cleanup_apply,
            "workspace.open": handle_workspace_open,
        },
        {
            "cleanup.apply": rollback_cleanup_apply,
            "workspace.open": rollback_workspace_open,
        },
    )


class ProtocolMacroEngine:
    """Preview, approve, execute, cancel, and roll back bounded protocol macros."""

    def __init__(
        self,
        boundary: GuardrailBoundary,
        audit: AuditLog,
        *,
        handlers: Mapping[str, StepHandler] | None = None,
        rollback_handlers: Mapping[str, RollbackHandler] | None = None,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self.boundary = boundary
        self.audit = audit
        self._handlers = dict(handlers or {})
        self._rollback_handlers = dict(rollback_handlers or {})
        self._clock = clock
        self._lock = threading.RLock()
        self._runs: dict[str, MacroRun] = {}

    def get_run(self, run_id: str) -> MacroRun | None:
        with self._lock:
            return self._runs.get(run_id)

    def preview(
        self,
        macro: ProtocolMacro,
        *,
        actor: str = "assistant",
        run_auto_previews: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> MacroPreview:
        """Compute a non-mutating macro preview, tiers, and approval requirements."""
        if cancel_event is not None and cancel_event.is_set():
            self.audit.append(
                actor,
                "os_shell.macro_preview_cancelled",
                f"macro:{macro.macro_id}",
                {"macro_sha256": macro.macro_sha256},
            )
            raise MacroCancelled("Macro preview was cancelled")

        step_previews: list[MacroStepPreview] = []
        approval_steps: list[str] = []
        reversible_steps: list[str] = []
        max_tier = 0

        for step in macro.steps:
            if cancel_event is not None and cancel_event.is_set():
                self.audit.append(
                    actor,
                    "os_shell.macro_preview_cancelled",
                    f"macro:{macro.macro_id}",
                    {"macro_sha256": macro.macro_sha256, "stopped_before_step": step.step_id},
                )
                raise MacroCancelled("Macro preview was cancelled")

            tier_value = int(step.tier)
            max_tier = max(max_tier, tier_value)
            requires_approval = step.tier is not ActionTier.AUTO
            if requires_approval:
                approval_steps.append(step.step_id)
            if step.reversible:
                reversible_steps.append(step.step_id)

            preview_result: dict[str, Any] | None = None
            if run_auto_previews and step.tier is ActionTier.AUTO and step.action in self._handlers:
                try:
                    preview_result = self._handlers[step.action](
                        step.action,
                        copy.deepcopy(step.arguments),
                        cancel_event,
                    )
                except MaintenanceCancelled as exc:
                    self.audit.append(
                        actor,
                        "os_shell.macro_preview_cancelled",
                        f"macro:{macro.macro_id}",
                        {"macro_sha256": macro.macro_sha256, "step_id": step.step_id},
                    )
                    raise MacroCancelled("Macro preview was cancelled") from exc

            step_previews.append(
                MacroStepPreview(
                    step_id=step.step_id,
                    action=step.action,
                    tier=tier_value,
                    requires_approval=requires_approval,
                    reversible=step.reversible,
                    description=step.description or ACTION_POLICIES[step.action].description,
                    preview_result=preview_result,
                )
            )

        macro_preview = MacroPreview(
            macro_id=macro.macro_id,
            macro_sha256=macro.macro_sha256,
            name=macro.name,
            max_tier=max_tier,
            approval_step_ids=tuple(approval_steps),
            reversible_step_ids=tuple(reversible_steps),
            steps=tuple(step_previews),
            created_at=self._clock(),
        )
        self.audit.append(
            actor,
            "os_shell.macro_previewed",
            f"macro:{macro.macro_id}",
            {
                "macro_sha256": macro.macro_sha256,
                "step_count": len(macro.steps),
                "max_tier": max_tier,
                "approval_steps": approval_steps,
            },
        )
        return macro_preview

    def prepare_run(self, macro: ProtocolMacro, *, actor: str = "assistant") -> MacroRun:
        """Create one-shot guardrail approvals for all mutating/strict steps in the macro."""
        approvals_by_step: dict[str, str] = {}
        for step in macro.steps:
            if step.tier is ActionTier.AUTO:
                continue
            response = self.boundary.request(
                step.action,
                copy.deepcopy(step.arguments),
                actor=actor,
            )
            approval = response.get("approval")
            if not isinstance(approval, dict) or not isinstance(approval.get("id"), str):
                raise MacroError(f"Approval request missing for macro step {step.step_id}")
            approvals_by_step[step.step_id] = approval["id"]

        run_id = str(uuid.uuid4())
        run = MacroRun(
            run_id=run_id,
            macro=macro,
            macro_sha256=macro.macro_sha256,
            approvals_by_step=approvals_by_step,
            status="prepared",
            created_at=self._clock(),
        )
        with self._lock:
            self._runs[run_id] = run

        self.audit.append(
            actor,
            "os_shell.macro_prepared",
            f"macro_run:{run_id}",
            {
                "macro_id": macro.macro_id,
                "macro_sha256": macro.macro_sha256,
                "approval_steps": list(approvals_by_step),
            },
        )
        return run

    def _record_partial_step(self, run: MacroRun, step: MacroStep, exc: BaseException) -> None:
        """Keep a failed step's retained quarantine batch reachable by rollback_run."""
        partial = _partial_cleanup(exc)
        if partial is None:
            return
        result = copy.deepcopy(partial.evidence)
        result.setdefault("batch_id", partial.batch_id)
        result["partial"] = True
        run.completed_steps.append(
            MacroStepRecord(
                step_id=step.step_id,
                action=step.action,
                tier=int(step.tier),
                # Files are still quarantined, so this step must stay reversible.
                reversible=True,
                result=result,
            )
        )

    def _rollback_completed(
        self,
        run: MacroRun,
        *,
        actor: str,
        reason: str,
    ) -> tuple[list[str], list[str]]:
        already_rolled_back = set(run.rolled_back_steps)
        rolled_back: list[str] = []
        errors: list[str] = []
        for record in reversed(run.completed_steps):
            if not record.reversible or record.step_id in already_rolled_back:
                continue
            handler = self._rollback_handlers.get(record.action)
            if handler is None:
                errors.append(
                    f"{record.step_id}: no rollback handler registered for {record.action}"
                )
                continue
            try:
                handler(record.action, copy.deepcopy(record.result), actor, reason)
                rolled_back.append(record.step_id)
                already_rolled_back.add(record.step_id)
            except Exception as exc:  # noqa: BLE001 - continue reversing remaining completed steps
                errors.append(f"{record.step_id}: {exc}")
        run.rolled_back_steps.extend(rolled_back)
        run.rollback_errors = errors
        return rolled_back, errors

    def execute_run(
        self,
        run_id: str,
        *,
        actor: str,
        confirmation_channel: str = "hud",
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Execute a prepared macro once; roll back completed reversible steps on error/cancel."""
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                raise MacroError("Macro run was not found")
            if run.status != "prepared":
                raise MacroError(f"Macro run cannot execute from status '{run.status}'")
            run.status = "running"

        self.audit.append(
            actor,
            "os_shell.macro_started",
            f"macro_run:{run_id}",
            {"macro_id": run.macro.macro_id, "macro_sha256": run.macro_sha256},
        )

        def abort_and_rollback(reason: str, exc: Exception | None, *, cancelled: bool) -> None:
            rolled_back, rollback_errors = self._rollback_completed(
                run,
                actor=actor,
                reason=reason,
            )
            run.finished_at = self._clock()
            if rollback_errors:
                run.status = "rollback_partial"
            elif cancelled:
                run.status = "cancelled"
            else:
                run.status = "rolled_back"
            run.error = str(exc) if exc is not None else reason
            self.audit.append(
                actor,
                "os_shell.macro_cancelled" if cancelled else "os_shell.macro_failed",
                f"macro_run:{run_id}",
                {
                    "macro_id": run.macro.macro_id,
                    "reason": reason,
                    "completed_steps": [item.step_id for item in run.completed_steps],
                    "rolled_back_steps": rolled_back,
                    "rollback_errors": rollback_errors,
                },
            )

        for step in run.macro.steps:
            if cancel_event is not None and cancel_event.is_set():
                abort_and_rollback("cancelled_before_step", None, cancelled=True)
                raise MacroCancelled(
                    f"Macro run cancelled before step '{step.step_id}'",
                    evidence=run.evidence(),
                )

            handler = self._handlers.get(step.action)
            if handler is None:
                err = MacroError(f"No handler registered for macro action '{step.action}'")
                abort_and_rollback("missing_handler", err, cancelled=False)
                raise MacroError(str(err), evidence=run.evidence()) from err

            try:
                if step.tier is ActionTier.AUTO:
                    self.boundary.request(
                        step.action,
                        copy.deepcopy(step.arguments),
                        actor=actor,
                    )
                    result = handler(step.action, copy.deepcopy(step.arguments), cancel_event)
                else:
                    approval_id = run.approvals_by_step.get(step.step_id)
                    if not approval_id:
                        raise MacroError(f"Missing approval binding for step '{step.step_id}'")
                    result = self.boundary.execute_approval(
                        approval_id,
                        actor=actor,
                        confirmation_channel=confirmation_channel,
                        handler=lambda action, args, _fn=handler: _fn(action, args, cancel_event),
                    )
                if not isinstance(result, dict):
                    raise MacroError(f"Step '{step.step_id}' did not return verification evidence")
            except (MacroCancelled, MaintenanceCancelled) as exc:
                self._record_partial_step(run, step, exc)
                abort_and_rollback("step_cancelled", exc, cancelled=True)
                raise MacroCancelled(str(exc), evidence=run.evidence()) from exc
            except Exception as exc:
                self._record_partial_step(run, step, exc)
                abort_and_rollback(type(exc).__name__, exc, cancelled=False)
                raise MacroError(
                    f"Macro step '{step.step_id}' failed: {exc}",
                    evidence=run.evidence(),
                ) from exc

            run.completed_steps.append(
                MacroStepRecord(
                    step_id=step.step_id,
                    action=step.action,
                    tier=int(step.tier),
                    reversible=step.reversible,
                    result=result,
                )
            )
            self.audit.append(
                actor,
                "os_shell.macro_step_completed",
                f"macro_run:{run_id}",
                {"step_id": step.step_id, "action": step.action, "reversible": step.reversible},
            )

            if cancel_event is not None and cancel_event.is_set():
                abort_and_rollback("cancelled_after_step", None, cancelled=True)
                raise MacroCancelled(
                    f"Macro run cancelled after step '{step.step_id}'",
                    evidence=run.evidence(),
                )

        run.status = "completed"
        run.finished_at = self._clock()
        evidence = run.evidence()
        self.audit.append(
            actor,
            "os_shell.macro_completed",
            f"macro_run:{run_id}",
            {
                "macro_id": run.macro.macro_id,
                "macro_sha256": run.macro_sha256,
                "completed_steps": [item.step_id for item in run.completed_steps],
            },
        )
        return evidence

    def rollback_run(
        self,
        run_id: str,
        *,
        actor: str,
        reason: str = "operator_rollback",
    ) -> dict[str, Any]:
        """Reverse completed reversible steps of a finished macro run in reverse order."""
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                raise MacroError("Macro run was not found")
            if run.status in {"rolled_back", "cancelled"}:
                raise MacroError(f"Macro run is already {run.status}")
            if run.status not in {"completed", "rollback_partial"}:
                raise MacroError(
                    f"Only completed or partially rolled back macro runs can be rolled back "
                    f"(got {run.status})"
                )

        rolled_back, errors = self._rollback_completed(run, actor=actor, reason=reason)
        with self._lock:
            run.status = "rolled_back" if not errors else "rollback_partial"
            run.finished_at = self._clock()
            evidence = run.evidence()
        self.audit.append(
            actor,
            "os_shell.macro_rolled_back",
            f"macro_run:{run_id}",
            {
                "macro_id": run.macro.macro_id,
                "reason": reason,
                "rolled_back_steps": rolled_back,
                "rollback_errors": errors,
            },
        )
        if errors:
            raise MacroError(
                f"Macro rollback had {len(errors)} error(s): {errors[0]}",
                evidence=evidence,
            )
        return evidence

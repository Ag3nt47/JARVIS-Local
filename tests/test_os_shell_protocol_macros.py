from __future__ import annotations

import threading

import pytest

from jarvis.os_shell.guardrails import GuardrailBoundary, GuardrailError
from jarvis.os_shell.maintenance import MaintenanceService, WorkspaceManager
from jarvis.os_shell.protocol_macros import (
    MAX_MACRO_STEPS,
    MacroCancelled,
    MacroError,
    MacroStep,
    ProtocolMacro,
    ProtocolMacroEngine,
    maintenance_macro_handlers,
)
from jarvis.services import ApprovalService


def _setup_stack(settings, database, audit):
    boundary = GuardrailBoundary(ApprovalService(database, audit), audit)
    maintenance = MaintenanceService(
        boundary,
        audit,
        allowed_roots=settings.allowed_roots,
        quarantine_root=settings.data_dir / "maintenance_quarantine",
        deny_hidden_paths=settings.deny_hidden_paths,
    )
    opened: list[str] = []
    closed: list[str] = []
    workspaces = WorkspaceManager(
        boundary,
        audit,
        allowed_roots=settings.allowed_roots,
        deny_hidden_paths=settings.deny_hidden_paths,
        opener=lambda path, _label: opened.append(str(path)) or {"opened": True},
        closer=lambda session: closed.append(session.session_id) or {"closed": True},
    )
    handlers, rollbacks = maintenance_macro_handlers(maintenance, workspaces)
    return boundary, maintenance, workspaces, handlers, rollbacks, opened, closed


def test_macro_definition_rejects_unknown_actions_and_invalid_shapes() -> None:
    with pytest.raises(GuardrailError, match="allowlist"):
        MacroStep(step_id="bad", action="shell.exec", arguments={"cmd": "id"})

    step = MacroStep(step_id="read", action="telemetry.read", arguments={"scope": "cpu"})
    with pytest.raises(MacroError, match="1 to 16"):
        ProtocolMacro(macro_id="empty", name="Empty", steps=())

    with pytest.raises(MacroError, match="1 to 16"):
        ProtocolMacro(
            macro_id="too-big",
            name="Too Big",
            steps=tuple(
                MacroStep(step_id=f"s-{i}", action="telemetry.read", arguments={})
                for i in range(MAX_MACRO_STEPS + 1)
            ),
        )

    with pytest.raises(MacroError, match="unique"):
        ProtocolMacro(macro_id="dup", name="Dup", steps=(step, step))


def test_macro_preview_execute_and_explicit_reverse_rollback(settings, database, audit) -> None:
    workspace = settings.allowed_roots[0]
    project_dir = workspace / "repo"
    project_dir.mkdir()
    stale = project_dir / "build.tmp"
    stale.write_bytes(b"temporary")

    boundary, maintenance, workspaces, handlers, rollbacks, opened, closed = _setup_stack(
        settings, database, audit
    )
    handlers["telemetry.read"] = lambda _action, _args, _cancel: {"cpu": 12.0}
    engine = ProtocolMacroEngine(
        boundary,
        audit,
        handlers=handlers,
        rollback_handlers=rollbacks,
    )

    plan = maintenance.preview_cleanup(project_dir, patterns=("*.tmp",))
    macro = ProtocolMacro(
        macro_id="clean-and-open",
        name="Clean and open workspace",
        steps=(
            MacroStep(step_id="tel", action="telemetry.read", arguments={"scope": "cpu"}),
            MacroStep(
                step_id="clean",
                action="cleanup.apply",
                arguments={"plan_id": plan.plan_id, "plan_sha256": plan.plan_sha256},
                reversible=True,
            ),
            MacroStep(
                step_id="open",
                action="workspace.open",
                arguments={"workspace": str(project_dir), "label": "Repo"},
                reversible=True,
            ),
        ),
    )

    preview = engine.preview(macro, actor="assistant", run_auto_previews=True)
    assert preview.max_tier == 1
    assert preview.approval_step_ids == ("clean", "open")
    assert preview.reversible_step_ids == ("clean", "open")
    assert preview.steps[0].preview_result == {"cpu": 12.0}
    assert stale.is_file()

    run = engine.prepare_run(macro, actor="assistant")
    assert set(run.approvals_by_step) == {"clean", "open"}

    evidence = engine.execute_run(run.run_id, actor="human", confirmation_channel="hud")
    assert evidence["status"] == "completed"
    assert [step["step_id"] for step in evidence["completed_steps"]] == ["tel", "clean", "open"]
    assert not stale.exists()
    assert opened == [str(project_dir.resolve())]

    with pytest.raises(MacroError, match="cannot execute"):
        engine.execute_run(run.run_id, actor="human")

    rolled = engine.rollback_run(run.run_id, actor="human", reason="operator_undo")
    assert rolled["status"] == "rolled_back"
    assert rolled["rolled_back_steps"] == ["open", "clean"]
    assert stale.read_bytes() == b"temporary"
    assert len(closed) == 1
    assert workspaces.list_sessions()[0].status == "closed"

    with pytest.raises(MacroError, match="already rolled_back"):
        engine.rollback_run(run.run_id, actor="human")

    actions = [entry["action"] for entry in audit.list(limit=30)]
    assert "os_shell.macro_previewed" in actions
    assert "os_shell.macro_prepared" in actions
    assert "os_shell.macro_completed" in actions
    assert "os_shell.macro_rolled_back" in actions
    assert audit.verify()["valid"] is True


def test_macro_cancellation_mid_run_rolls_back_completed_steps(settings, database, audit) -> None:
    workspace = settings.allowed_roots[0]
    project_dir = workspace / "proj"
    project_dir.mkdir()
    stale = project_dir / "old.bak"
    stale.write_bytes(b"backup-data")

    boundary, maintenance, _workspaces, handlers, rollbacks, opened, _closed = _setup_stack(
        settings, database, audit
    )
    cancel = threading.Event()
    original_apply = handlers["cleanup.apply"]

    def apply_then_cancel(action, args, cancel_event):
        result = original_apply(action, args, cancel_event)
        cancel.set()
        return result

    handlers["cleanup.apply"] = apply_then_cancel
    engine = ProtocolMacroEngine(
        boundary,
        audit,
        handlers=handlers,
        rollback_handlers=rollbacks,
    )

    plan = maintenance.preview_cleanup(project_dir, patterns=("*.bak",))
    macro = ProtocolMacro(
        macro_id="cancel-mid-run",
        name="Cancel mid run",
        steps=(
            MacroStep(
                step_id="clean",
                action="cleanup.apply",
                arguments={"plan_id": plan.plan_id, "plan_sha256": plan.plan_sha256},
                reversible=True,
            ),
            MacroStep(
                step_id="open",
                action="workspace.open",
                arguments={"workspace": str(project_dir), "label": "Proj"},
                reversible=True,
            ),
        ),
    )

    run = engine.prepare_run(macro, actor="assistant")
    with pytest.raises(MacroCancelled) as caught:
        engine.execute_run(
            run.run_id,
            actor="human",
            confirmation_channel="hud",
            cancel_event=cancel,
        )

    assert caught.value.evidence["status"] == "cancelled"
    assert caught.value.evidence["rolled_back_steps"] == ["clean"]
    assert opened == []
    assert stale.read_bytes() == b"backup-data"
    assert audit.list(limit=1)[0]["action"] == "os_shell.macro_cancelled"
    assert audit.verify()["valid"] is True


def test_macro_strict_channel_failure_rolls_back_prior_steps(settings, database, audit) -> None:
    workspace = settings.allowed_roots[0]
    stale = workspace / "temp.tmp"
    stale.write_bytes(b"temp")

    boundary, maintenance, _workspaces, handlers, rollbacks, _opened, _closed = _setup_stack(
        settings, database, audit
    )
    handlers["security.quarantine"] = lambda _action, args, _cancel: {"quarantined": args}
    engine = ProtocolMacroEngine(
        boundary,
        audit,
        handlers=handlers,
        rollback_handlers=rollbacks,
    )

    plan = maintenance.preview_cleanup(workspace, patterns=("*.tmp",))
    macro = ProtocolMacro(
        macro_id="strict-gate",
        name="Strict gate check",
        steps=(
            MacroStep(
                step_id="clean",
                action="cleanup.apply",
                arguments={"plan_id": plan.plan_id, "plan_sha256": plan.plan_sha256},
                reversible=True,
            ),
            MacroStep(
                step_id="strict",
                action="security.quarantine",
                arguments={"sha256": "a" * 64},
            ),
        ),
    )

    run = engine.prepare_run(macro, actor="assistant")
    with pytest.raises(MacroError, match="HUD or voice"):
        engine.execute_run(run.run_id, actor="human", confirmation_channel="remote")

    stored = engine.get_run(run.run_id)
    assert stored is not None
    assert stored.status == "rolled_back"
    assert stored.rolled_back_steps == ["clean"]
    assert stale.read_bytes() == b"temp"
    assert audit.verify()["valid"] is True


def test_macro_rollback_continues_past_individual_rollback_error(settings, database, audit) -> None:
    boundary = GuardrailBoundary(ApprovalService(database, audit), audit)
    events: list[str] = []
    engine = ProtocolMacroEngine(
        boundary,
        audit,
        handlers={
            "telemetry.read": lambda _a, _args, _c: events.append("run:1") or {"ok": 1},
            "wallpaper.rotate": lambda _a, _args, _c: events.append("run:2") or {"ok": 2},
            "window.route": lambda _a, _args, _c: (_ for _ in ()).throw(RuntimeError("boom")),
        },
        rollback_handlers={
            "telemetry.read": lambda _a, _r, _actor, _reason: events.append("rb:1") or {"rb": 1},
            "wallpaper.rotate": lambda _a, _r, _actor, _reason: (_ for _ in ()).throw(
                RuntimeError("rb2-fail")
            ),
        },
    )

    macro = ProtocolMacro(
        macro_id="partial-rb",
        name="Partial rollback",
        steps=(
            MacroStep(step_id="s1", action="telemetry.read", reversible=True),
            MacroStep(step_id="s2", action="wallpaper.rotate", reversible=True),
            MacroStep(step_id="s3", action="window.route"),
        ),
    )
    run = engine.prepare_run(macro, actor="assistant")
    with pytest.raises(MacroError, match="boom") as caught:
        engine.execute_run(run.run_id, actor="human")

    assert caught.value.evidence["status"] == "rollback_partial"
    assert caught.value.evidence["rolled_back_steps"] == ["s1"]
    assert len(caught.value.evidence["rollback_errors"]) == 1
    assert events == ["run:1", "run:2", "rb:1"]

    # Retry from rollback_partial runs only the failed step (s2) and skips already-rolled-back s1.
    def recover_rotate(_action, _result, _actor, _reason):
        events.append("rb:2")
        return {"rb": 2}

    engine._rollback_handlers["wallpaper.rotate"] = recover_rotate
    recovered = engine.rollback_run(run.run_id, actor="human", reason="retry")
    assert recovered["status"] == "rolled_back"
    assert recovered["rolled_back_steps"] == ["s1", "s2"]
    assert recovered["rollback_errors"] == []
    assert events == ["run:1", "run:2", "rb:1", "rb:2"]
    assert audit.verify()["valid"] is True


def test_macro_completed_partial_rollback_recovers_after_cleanup_obstruction_cleared(
    settings, database, audit
) -> None:
    workspace = settings.allowed_roots[0]
    project_dir = workspace / "recover-repo"
    project_dir.mkdir()
    first = project_dir / "a.tmp"
    second = project_dir / "b.tmp"
    first.write_bytes(b"original-a")
    second.write_bytes(b"original-b")

    boundary, maintenance, workspaces, handlers, rollbacks, _opened, closed = _setup_stack(
        settings, database, audit
    )
    engine = ProtocolMacroEngine(
        boundary,
        audit,
        handlers=handlers,
        rollback_handlers=rollbacks,
    )

    plan = maintenance.preview_cleanup(project_dir, patterns=("*.tmp",))
    macro = ProtocolMacro(
        macro_id="recover-macro",
        name="Recover partial rollback",
        steps=(
            MacroStep(
                step_id="clean",
                action="cleanup.apply",
                arguments={"plan_id": plan.plan_id, "plan_sha256": plan.plan_sha256},
                reversible=True,
            ),
            MacroStep(
                step_id="open",
                action="workspace.open",
                arguments={"workspace": str(project_dir), "label": "Recover"},
                reversible=True,
            ),
        ),
    )

    run = engine.prepare_run(macro, actor="assistant")
    engine.execute_run(run.run_id, actor="human", confirmation_channel="hud")

    # Occupy a.tmp so cleanup rollback partially fails after workspace.open closes.
    first.write_bytes(b"blocker")
    with pytest.raises(MacroError, match="rollback had 1 error") as caught:
        engine.rollback_run(run.run_id, actor="human", reason="undo")

    assert caught.value.evidence["status"] == "rollback_partial"
    assert caught.value.evidence["rolled_back_steps"] == ["open"]
    assert len(closed) == 1
    assert workspaces.list_sessions()[0].status == "closed"
    assert second.read_bytes() == b"original-b"
    assert first.read_bytes() == b"blocker"

    # Remove blocker and retry; open is skipped (not closed twice) and a.tmp is restored.
    first.unlink()
    recovered = engine.rollback_run(run.run_id, actor="human", reason="retry_undo")
    assert recovered["status"] == "rolled_back"
    assert recovered["rolled_back_steps"] == ["open", "clean"]
    assert recovered["rollback_errors"] == []
    assert len(closed) == 1
    assert first.read_bytes() == b"original-a"
    assert second.read_bytes() == b"original-b"
    assert audit.verify()["valid"] is True


def test_macro_failed_cleanup_keeps_partial_batch_recoverable(
    settings, database, audit, monkeypatch
) -> None:
    import jarvis.os_shell.maintenance as maintenance_module

    workspace = settings.allowed_roots[0]
    project_dir = workspace / "partial-repo"
    project_dir.mkdir()
    (project_dir / "a.tmp").write_bytes(b"original-a")
    (project_dir / "b.tmp").write_bytes(b"original-b")
    originals = {p.name: p.read_bytes() for p in project_dir.iterdir()}

    boundary, maintenance, _workspaces, handlers, rollbacks, _opened, _closed = _setup_stack(
        settings, database, audit
    )
    engine = ProtocolMacroEngine(boundary, audit, handlers=handlers, rollback_handlers=rollbacks)
    plan = maintenance.preview_cleanup(project_dir, patterns=("*.tmp",))
    macro = ProtocolMacro(
        macro_id="partial-macro",
        name="Partial cleanup failure",
        steps=(
            MacroStep(
                step_id="clean",
                action="cleanup.apply",
                arguments={"plan_id": plan.plan_id, "plan_sha256": plan.plan_sha256},
                reversible=True,
            ),
        ),
    )

    real_move = maintenance_module._move_to_quarantine
    moved_sources = []

    def move_then_block(source, destination):
        if moved_sources:
            raise OSError("simulated quarantine move failure")
        real_move(source, destination)
        moved_sources.append(source)
        # Occupy the original path so the partial rollback cannot restore it.
        source.write_bytes(b"blocker")

    actions = []
    real_append = audit.append

    def recording_append(actor, action, *args, **kwargs):
        actions.append(action)
        return real_append(actor, action, *args, **kwargs)

    monkeypatch.setattr(maintenance_module, "_move_to_quarantine", move_then_block)
    monkeypatch.setattr(audit, "append", recording_append)

    run = engine.prepare_run(macro, actor="assistant")
    with pytest.raises(MacroError, match="failed") as caught:
        engine.execute_run(run.run_id, actor="human", confirmation_channel="hud")

    # The retained batch stays reachable, and the immediate retry does not double-log.
    assert caught.value.evidence["status"] == "rollback_partial"
    state = engine.get_run(run.run_id)
    assert state is not None and state.status == "rollback_partial"
    assert [record.step_id for record in state.completed_steps] == ["clean"]
    assert state.completed_steps[0].reversible is True
    assert state.completed_steps[0].result["partial"] is True
    assert state.completed_steps[0].result["status"] == "rollback_partial"
    assert actions.count("os_shell.cleanup_aborted") == 1
    blocked = moved_sources[0]
    assert blocked.read_bytes() == b"blocker"

    monkeypatch.undo()
    blocked.unlink()
    recovered = engine.rollback_run(run.run_id, actor="human", reason="retry_undo")
    assert recovered["status"] == "rolled_back"
    assert recovered["rollback_errors"] == []
    assert {p.name: p.read_bytes() for p in project_dir.iterdir()} == originals
    assert audit.verify()["valid"] is True


def test_macro_cancelled_cleanup_keeps_partial_batch_recoverable(
    settings, database, audit, monkeypatch
) -> None:
    import json

    import jarvis.os_shell.maintenance as maintenance_module

    workspace = settings.allowed_roots[0]
    project_dir = workspace / "cancel-partial-repo"
    project_dir.mkdir()
    (project_dir / "a.tmp").write_bytes(b"original-a")
    (project_dir / "b.tmp").write_bytes(b"original-b")
    originals = {p.name: p.read_bytes() for p in project_dir.iterdir()}

    boundary, maintenance, _workspaces, handlers, rollbacks, _opened, _closed = _setup_stack(
        settings, database, audit
    )
    engine = ProtocolMacroEngine(boundary, audit, handlers=handlers, rollback_handlers=rollbacks)
    plan = maintenance.preview_cleanup(project_dir, patterns=("*.tmp",))
    macro = ProtocolMacro(
        macro_id="cancel-partial-macro",
        name="Cancelled partial cleanup",
        steps=(
            MacroStep(
                step_id="clean",
                action="cleanup.apply",
                arguments={"plan_id": plan.plan_id, "plan_sha256": plan.plan_sha256},
                reversible=True,
            ),
        ),
    )

    cancel = threading.Event()
    real_move = maintenance_module._move_to_quarantine
    moved_sources = []

    def move_then_cancel(source, destination):
        real_move(source, destination)
        moved_sources.append(source)
        if len(moved_sources) == 1:
            # Block the original path, then cancel so the partial rollback cannot restore it.
            source.write_bytes(b"blocker")
            cancel.set()

    actions = []
    real_append = audit.append

    def recording_append(actor, action, *args, **kwargs):
        actions.append(action)
        return real_append(actor, action, *args, **kwargs)

    monkeypatch.setattr(maintenance_module, "_move_to_quarantine", move_then_cancel)
    monkeypatch.setattr(audit, "append", recording_append)

    run = engine.prepare_run(macro, actor="assistant")
    with pytest.raises(MacroCancelled) as caught:
        engine.execute_run(
            run.run_id, actor="human", confirmation_channel="hud", cancel_event=cancel
        )

    assert caught.value.evidence["status"] == "rollback_partial", actions
    assert len(moved_sources) == 1
    state = engine.get_run(run.run_id)
    assert state is not None and state.status == "rollback_partial"
    assert [record.step_id for record in state.completed_steps] == ["clean"]
    record = state.completed_steps[0]
    assert record.reversible is True
    assert record.result["partial"] is True
    assert record.result["batch_id"] in json.dumps(caught.value.evidence, default=str)
    aborted = [
        a for a in actions if a.startswith("os_shell.cleanup_") and ("abort" in a or "cancel" in a)
    ]
    assert len(aborted) == 1, actions
    blocked = moved_sources[0]
    assert blocked.read_bytes() == b"blocker"

    monkeypatch.undo()
    blocked.unlink()
    recovered = engine.rollback_run(run.run_id, actor="human", reason="retry_undo")
    assert recovered["status"] == "rolled_back"
    assert recovered["rollback_errors"] == []
    assert {p.name: p.read_bytes() for p in project_dir.iterdir()} == originals
    assert audit.verify()["valid"] is True

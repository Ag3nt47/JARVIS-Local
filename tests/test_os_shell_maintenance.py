from __future__ import annotations

import errno
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from jarvis.os_shell.guardrails import GuardrailBoundary
from jarvis.os_shell.maintenance import (
    MaintenanceCancelled,
    MaintenanceError,
    MaintenanceService,
    WorkspaceManager,
)
from jarvis.services import ApprovalService


def _make_maintenance(
    settings,
    database,
    audit,
    *,
    plan_ttl_seconds: int = 900,
    clock=None,
) -> tuple[GuardrailBoundary, MaintenanceService]:
    boundary = GuardrailBoundary(ApprovalService(database, audit), audit)
    kwargs = {"clock": clock} if clock is not None else {}
    service = MaintenanceService(
        boundary,
        audit,
        allowed_roots=settings.allowed_roots,
        quarantine_root=settings.data_dir / "maintenance_quarantine",
        deny_hidden_paths=settings.deny_hidden_paths,
        plan_ttl_seconds=plan_ttl_seconds,
        **kwargs,
    )
    return boundary, service


def test_cleanup_preview_is_non_mutating_and_skips_symlinks_and_hidden(
    settings, database, audit, tmp_path: Path
) -> None:
    workspace = settings.allowed_roots[0]
    (workspace / "keep.txt").write_text("important", encoding="utf-8")
    (workspace / "stale.tmp").write_text("temp1", encoding="utf-8")
    sub = workspace / "cache"
    sub.mkdir()
    (sub / "old.bak").write_bytes(b"backup-bytes")
    (workspace / ".hidden.tmp").write_text("secret", encoding="utf-8")
    hidden_dir = workspace / ".git"
    hidden_dir.mkdir()
    (hidden_dir / "ignored.tmp").write_text("git-tmp", encoding="utf-8")

    outside = tmp_path / "outside.tmp"
    outside.write_text("outside", encoding="utf-8")
    try:
        (workspace / "escape.tmp").symlink_to(outside)
    except OSError:
        pytest.skip("Symlink creation requires elevated privilege on this host")

    _boundary, service = _make_maintenance(settings, database, audit)
    plan = service.preview_cleanup(workspace, patterns=("*.tmp", "*.bak"))

    assert [item.relative_path for item in plan.candidates] == ["cache/old.bak", "stale.tmp"]
    assert plan.total_bytes == len("temp1") + len(b"backup-bytes")
    assert plan.skipped_symlinks == 1
    assert plan.skipped_hidden >= 2
    assert (workspace / "stale.tmp").is_file()
    assert (sub / "old.bak").is_file()
    assert (workspace / "keep.txt").read_text(encoding="utf-8") == "important"

    actions = [entry["action"] for entry in audit.list(limit=10)]
    assert "os_shell.cleanup_previewed" in actions
    assert audit.verify()["valid"] is True


def test_cleanup_preview_enforces_bounds_roots_and_cancellation(
    settings, database, audit, tmp_path: Path
) -> None:
    workspace = settings.allowed_roots[0]
    for index in range(4):
        (workspace / f"item-{index}.tmp").write_text(f"payload-{index}", encoding="utf-8")

    _boundary, service = _make_maintenance(settings, database, audit)

    bounded = service.preview_cleanup(workspace, patterns=("*.tmp",), max_entries=2)
    assert len(bounded.candidates) == 2
    assert bounded.truncated is True

    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    with pytest.raises(MaintenanceError, match="outside allowed roots"):
        service.preview_cleanup(outside_dir)

    with pytest.raises(MaintenanceError, match="Quarantine directory"):
        quarantine = settings.data_dir / "maintenance_quarantine"
        quarantine.mkdir(parents=True)
        quarantine_service = MaintenanceService(
            GuardrailBoundary(ApprovalService(database, audit), audit),
            audit,
            allowed_roots=(settings.data_dir,),
            quarantine_root=quarantine,
        )
        quarantine_service.preview_cleanup(quarantine)

    cancel = threading.Event()
    cancel.set()
    with pytest.raises(MaintenanceCancelled, match="cancelled"):
        service.preview_cleanup(workspace, cancel_event=cancel)
    assert audit.list(limit=1)[0]["action"] == "os_shell.cleanup_preview_cancelled"
    assert audit.verify()["valid"] is True


def test_cleanup_apply_and_rollback_restore_exact_files(settings, database, audit) -> None:
    workspace = settings.allowed_roots[0]
    first = workspace / "a.tmp"
    second = workspace / "sub" / "b.bak"
    second.parent.mkdir()
    first.write_bytes(b"alpha-tmp")
    second.write_bytes(b"beta-bak")
    keep = workspace / "notes.md"
    keep.write_text("keep me", encoding="utf-8")

    _boundary, service = _make_maintenance(settings, database, audit)
    plan = service.preview_cleanup(workspace, patterns=("*.tmp", "*.bak"))
    request = service.request_cleanup_apply(plan.plan_id, actor="assistant")
    batch = service.apply_cleanup_approval(
        request["approval"]["id"],
        actor="human",
        confirmation_channel="hud",
    )

    assert batch.status == "applied"
    assert len(batch.items) == 2
    assert not first.exists()
    assert not second.exists()
    assert keep.is_file()

    # Duplicate apply on the same plan is rejected.
    with pytest.raises(MaintenanceError, match="already been applied"):
        service.request_cleanup_apply(plan.plan_id, actor="assistant")

    rollback = service.rollback_cleanup(batch.batch_id, actor="human", reason="undo")
    assert rollback["status"] == "rolled_back"
    assert rollback["restored_count"] == 2
    assert first.read_bytes() == b"alpha-tmp"
    assert second.read_bytes() == b"beta-bak"
    assert not batch.quarantine_dir.exists()

    with pytest.raises(MaintenanceError, match="already been rolled back"):
        service.rollback_cleanup(batch.batch_id, actor="human")

    actions = [entry["action"] for entry in audit.list(limit=20)]
    assert "os_shell.cleanup_applied" in actions
    assert "os_shell.cleanup_rolled_back" in actions
    assert audit.verify()["valid"] is True


def test_cleanup_apply_aborts_and_rolls_back_on_toctou_or_cancellation(
    settings, database, audit
) -> None:
    workspace = settings.allowed_roots[0]
    first = workspace / "1.tmp"
    second = workspace / "2.tmp"
    first.write_bytes(b"one")
    second.write_bytes(b"two")

    _boundary, service = _make_maintenance(settings, database, audit)
    plan = service.preview_cleanup(workspace, patterns=("*.tmp",))
    request = service.request_cleanup_apply(plan.plan_id)

    # Mutate second candidate after preview so TOCTOU check triggers after first moves.
    second.write_bytes(b"modified-after-preview")
    with pytest.raises(MaintenanceError, match="changed since cleanup preview"):
        service.apply_cleanup_approval(
            request["approval"]["id"],
            actor="human",
            confirmation_channel="hud",
        )

    assert first.read_bytes() == b"one"
    assert second.read_bytes() == b"modified-after-preview"

    # Cancellation during apply after moving first file rolls back the moved file.
    plan2 = service.preview_cleanup(workspace, patterns=("*.tmp",))
    request2 = service.request_cleanup_apply(plan2.plan_id)
    cancel = threading.Event()
    from jarvis.os_shell import maintenance as maintenance_module

    original_move = maintenance_module._move_to_quarantine
    moved_calls = 0

    def move_then_cancel(source: Path, destination: Path) -> None:
        nonlocal moved_calls
        original_move(source, destination)
        moved_calls += 1
        if moved_calls == 1:
            cancel.set()

    try:
        maintenance_module._move_to_quarantine = move_then_cancel
        with pytest.raises(MaintenanceCancelled, match="cancelled"):
            service.apply_cleanup_approval(
                request2["approval"]["id"],
                actor="human",
                confirmation_channel="hud",
                cancel_event=cancel,
            )
    finally:
        maintenance_module._move_to_quarantine = original_move

    assert moved_calls == 1
    assert first.read_bytes() == b"one"
    assert second.read_bytes() == b"modified-after-preview"
    assert audit.verify()["valid"] is True


def test_cleanup_rejects_expired_plan_and_occupied_rollback(settings, database, audit) -> None:
    workspace = settings.allowed_roots[0]
    target = workspace / "stale.tmp"
    target.write_bytes(b"stale")
    now = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
    clock_state = {"now": now}

    _boundary, service = _make_maintenance(
        settings,
        database,
        audit,
        plan_ttl_seconds=60,
        clock=lambda: clock_state["now"],
    )
    expired_plan = service.preview_cleanup(workspace, patterns=("*.tmp",))
    clock_state["now"] = now + timedelta(seconds=61)
    with pytest.raises(MaintenanceError, match="expired"):
        service.request_cleanup_apply(expired_plan.plan_id)

    fresh_plan = service.preview_cleanup(workspace, patterns=("*.tmp",))
    request = service.request_cleanup_apply(fresh_plan.plan_id)
    batch = service.apply_cleanup_approval(
        request["approval"]["id"],
        actor="human",
        confirmation_channel="hud",
    )
    target.write_bytes(b"replacement-created-later")

    with pytest.raises(MaintenanceError, match="error"):
        service.rollback_cleanup(batch.batch_id, actor="human")
    assert target.read_bytes() == b"replacement-created-later"
    assert batch.status == "rollback_partial"
    assert batch.quarantine_dir.is_dir()

    # Removing the obstruction allows rollback_cleanup to converge cleanly.
    target.unlink()
    recovered = service.rollback_cleanup(batch.batch_id, actor="human", reason="retry_after_clear")
    assert recovered["status"] == "rolled_back"
    assert target.read_bytes() == b"stale"
    assert not batch.quarantine_dir.exists()
    assert audit.verify()["valid"] is True


def test_cleanup_partial_abort_preserves_quarantine_and_recovers_on_retry(
    settings, database, audit
) -> None:
    workspace = settings.allowed_roots[0]
    first = workspace / "1.tmp"
    second = workspace / "2.tmp"
    third = workspace / "3.tmp"
    first.write_bytes(b"original-one")
    second.write_bytes(b"original-two")
    third.write_bytes(b"original-three")

    _boundary, service = _make_maintenance(settings, database, audit)
    plan = service.preview_cleanup(workspace, patterns=("*.tmp",))
    request = service.request_cleanup_apply(plan.plan_id)

    from jarvis.os_shell import maintenance as maintenance_module

    original_move = maintenance_module._move_to_quarantine
    moved_calls = 0

    def move_then_obstruct(source: Path, destination: Path) -> None:
        nonlocal moved_calls
        original_move(source, destination)
        moved_calls += 1
        if moved_calls == 2:
            # Occupy 1.tmp and mutate 3.tmp so TOCTOU aborts after 2 files moved.
            first.write_bytes(b"obstruction")
            third.write_bytes(b"changed-before-apply")

    try:
        maintenance_module._move_to_quarantine = move_then_obstruct
        with pytest.raises(MaintenanceError, match="changed since cleanup preview"):
            service.apply_cleanup_approval(
                request["approval"]["id"],
                actor="human",
                confirmation_channel="hud",
            )
    finally:
        maintenance_module._move_to_quarantine = original_move

    # 2.tmp rolled back; 1.tmp could not overwrite obstruction so its quarantine batch is retained.
    assert second.read_bytes() == b"original-two"
    assert first.read_bytes() == b"obstruction"
    batches = service.list_batches()
    assert len(batches) == 1
    partial_batch = batches[0]
    assert partial_batch.status == "rollback_partial"
    assert partial_batch.quarantine_dir.is_dir()
    assert (partial_batch.quarantine_dir / "1.tmp").read_bytes() == b"original-one"

    # Removing the obstruction lets rollback_cleanup skip 2.tmp and restore 1.tmp.
    first.unlink()
    recovered = service.rollback_cleanup(partial_batch.batch_id, actor="human", reason="retry")
    assert recovered["status"] == "rolled_back"
    assert recovered["restored_count"] == 1
    assert recovered["total_restored_count"] == 2
    assert first.read_bytes() == b"original-one"
    assert second.read_bytes() == b"original-two"
    assert not partial_batch.quarantine_dir.exists()
    assert audit.verify()["valid"] is True


def test_workspace_open_and_close_enforce_roots_approval_and_audit(
    settings, database, audit, tmp_path: Path
) -> None:
    workspace = settings.allowed_roots[0]
    project = workspace / "alpha"
    project.mkdir()
    opened: list[tuple[Path, str]] = []
    closed: list[str] = []

    boundary = GuardrailBoundary(ApprovalService(database, audit), audit)
    manager = WorkspaceManager(
        boundary,
        audit,
        allowed_roots=settings.allowed_roots,
        deny_hidden_paths=True,
        opener=lambda path, label: opened.append((path, label)) or {"viewer": "stub"},
        closer=lambda session: closed.append(session.session_id) or {"closed_viewer": True},
    )

    outside = tmp_path / "outside"
    outside.mkdir()
    with pytest.raises(MaintenanceError, match="outside allowed roots"):
        manager.request_open(outside)

    hidden = workspace / ".secret"
    hidden.mkdir()
    with pytest.raises(MaintenanceError, match="Hidden target"):
        manager.request_open(hidden)

    request = manager.request_open(project, label="Alpha Project")
    session = manager.open_workspace_approval(
        request["approval"]["id"],
        actor="human",
        confirmation_channel="hud",
    )
    assert session.status == "open"
    assert session.workspace == project.resolve()
    assert opened == [(project.resolve(), "Alpha Project")]

    closed_evidence = manager.close_workspace(session.session_id, actor="human")
    assert closed_evidence["status"] == "closed"
    assert closed == [session.session_id]

    with pytest.raises(MaintenanceError, match="already closed"):
        manager.close_workspace(session.session_id, actor="human")

    actions = [entry["action"] for entry in audit.list(limit=10)]
    assert "os_shell.workspace_opened" in actions
    assert "os_shell.workspace_closed" in actions
    assert audit.verify()["valid"] is True


def test_cleanup_cross_volume_fallback_fsyncs_writable_handle_for_apply_and_rollback(
    settings, database, audit
) -> None:
    workspace = settings.allowed_roots[0]
    target = workspace / "cross-vol.tmp"
    payload = b"cross-volume-payload"
    target.write_bytes(payload)

    _boundary, service = _make_maintenance(settings, database, audit)
    plan = service.preview_cleanup(workspace, patterns=("*.tmp",))
    request = service.request_cleanup_apply(plan.plan_id, actor="assistant")

    from jarvis.os_shell import maintenance as maintenance_module

    real_open = Path.open
    real_fsync = maintenance_module.os.fsync
    fd_modes: dict[int, str] = {}
    fsync_writable: list[bool] = []

    def tracking_open(self: Path, mode: str = "r", *args, **kwargs):
        handle = real_open(self, mode, *args, **kwargs)
        fd_modes[handle.fileno()] = mode
        return handle

    def tracking_fsync(fd: int) -> None:
        mode = fd_modes.get(fd, "")
        fsync_writable.append(any(flag in mode for flag in ("w", "x", "a", "+")))
        real_fsync(fd)

    with (
        patch.object(
            maintenance_module.os,
            "replace",
            side_effect=OSError(errno.EXDEV, "Cross-device link"),
        ),
        patch.object(Path, "open", tracking_open),
        patch.object(maintenance_module.os, "fsync", side_effect=tracking_fsync),
    ):
        batch = service.apply_cleanup_approval(
            request["approval"]["id"],
            actor="human",
            confirmation_channel="hud",
        )
        assert not target.exists()
        recovered = service.rollback_cleanup(batch.batch_id, actor="human", reason="undo")

    assert recovered["status"] == "rolled_back"
    assert target.read_bytes() == payload
    assert fsync_writable == [True, True]
    assert not batch.quarantine_dir.exists()
    assert audit.verify()["valid"] is True


def test_cleanup_rollback_retries_after_quarantine_unlink_failure_without_overwriting(
    settings, database, audit
) -> None:
    workspace = settings.allowed_roots[0]
    target = workspace / "retry-unlink.tmp"
    payload = b"quarantine-unlink-retry"
    target.write_bytes(payload)

    _boundary, service = _make_maintenance(settings, database, audit)
    plan = service.preview_cleanup(workspace, patterns=("*.tmp",))
    request = service.request_cleanup_apply(plan.plan_id)
    batch = service.apply_cleanup_approval(
        request["approval"]["id"],
        actor="human",
        confirmation_channel="hud",
    )
    quarantine_file = batch.items[0].quarantine_path

    from jarvis.os_shell import maintenance as maintenance_module

    real_unlink = Path.unlink
    unlink_attempts = 0

    def fail_quarantine_unlink_once(self: Path, *args, **kwargs) -> None:
        nonlocal unlink_attempts
        if self == quarantine_file and unlink_attempts == 0:
            unlink_attempts += 1
            raise PermissionError("Simulated transient quarantine sharing violation")
        return real_unlink(self, *args, **kwargs)

    with (
        patch.object(
            maintenance_module.os,
            "replace",
            side_effect=OSError(errno.EXDEV, "Cross-device link"),
        ),
        patch.object(Path, "unlink", fail_quarantine_unlink_once),
        pytest.raises(MaintenanceError, match="failed to remove quarantine copy"),
    ):
        service.rollback_cleanup(batch.batch_id, actor="human")

    assert unlink_attempts == 1
    assert batch.status == "rollback_partial"
    assert target.read_bytes() == payload
    assert quarantine_file.is_file()

    # When destination holds the verified restored content, retry removes quarantine without overwrite.
    recovered = service.rollback_cleanup(batch.batch_id, actor="human", reason="retry_clean")
    assert recovered["status"] == "rolled_back"
    assert recovered["restored_count"] == 1
    assert recovered["total_restored_count"] == 1
    assert target.read_bytes() == payload
    assert not batch.quarantine_dir.exists()

    # If the destination diverges while rollback_partial, retry must refuse overwrite.
    target.write_bytes(payload)
    plan_div = service.preview_cleanup(workspace, patterns=("*.tmp",))
    req_div = service.request_cleanup_apply(plan_div.plan_id)
    batch_div = service.apply_cleanup_approval(
        req_div["approval"]["id"],
        actor="human",
        confirmation_channel="hud",
    )
    quarantine_div = batch_div.items[0].quarantine_path
    unlink_div = 0

    def fail_div_once(self: Path, *args, **kwargs) -> None:
        nonlocal unlink_div
        if self == quarantine_div and unlink_div == 0:
            unlink_div += 1
            raise PermissionError("Simulated transient quarantine sharing violation")
        return real_unlink(self, *args, **kwargs)

    with (
        patch.object(
            maintenance_module.os,
            "replace",
            side_effect=OSError(errno.EXDEV, "Cross-device link"),
        ),
        patch.object(Path, "unlink", fail_div_once),
        pytest.raises(MaintenanceError, match="failed to remove quarantine copy"),
    ):
        service.rollback_cleanup(batch_div.batch_id, actor="human")

    target.write_bytes(b"externally-modified")
    with pytest.raises(MaintenanceError, match="refusing overwrite"):
        service.rollback_cleanup(batch_div.batch_id, actor="human", reason="retry_blocked")
    assert target.read_bytes() == b"externally-modified"
    assert quarantine_div.is_file()

    # An externally occupied destination with identical bytes is still refused when not pending.
    plan2 = service.preview_cleanup(workspace, patterns=("*.tmp",))
    req2 = service.request_cleanup_apply(plan2.plan_id)
    batch2 = service.apply_cleanup_approval(
        req2["approval"]["id"],
        actor="human",
        confirmation_channel="hud",
    )
    target.write_bytes(payload)
    with pytest.raises(MaintenanceError, match="refusing overwrite"):
        service.rollback_cleanup(batch2.batch_id, actor="human")
    assert audit.verify()["valid"] is True

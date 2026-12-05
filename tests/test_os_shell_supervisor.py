from __future__ import annotations

import subprocess

import pytest

from jarvis.os_shell.supervisor import Supervisor, WorkerSpec


class FakeProcess:
    def __init__(self, *, running: bool = True, timeout: bool = False) -> None:
        self.return_code = None if running else 1
        self.timeout = timeout
        self.terminated = False
        self.killed = False

    def poll(self) -> int | None:
        return self.return_code

    def terminate(self) -> None:
        self.terminated = True
        if not self.timeout:
            self.return_code = 0

    def kill(self) -> None:
        self.killed = True
        self.return_code = -9

    def wait(self, timeout: float | None = None) -> int:
        if self.timeout and not self.killed:
            raise subprocess.TimeoutExpired("fake", timeout)
        assert self.return_code is not None
        return self.return_code


def test_restarts_crashed_worker_within_budget() -> None:
    launched: list[FakeProcess] = []
    now = [10.0]

    def launch(_command):
        process = FakeProcess()
        launched.append(process)
        return process

    supervisor = Supervisor(
        [WorkerSpec("hud", ("python", "main.py"))],
        launcher=launch,
        clock=lambda: now[0],
        max_restarts=1,
    )
    supervisor.start()
    launched[0].return_code = 1

    assert supervisor.poll() == {"hud": "running"}
    assert len(launched) == 2
    launched[1].return_code = 1
    assert supervisor.poll() == {"hud": "restart_budget_exhausted"}


def test_shutdown_kills_stuck_worker_and_restores_taskbar() -> None:
    process = FakeProcess(timeout=True)
    cleanup: list[str] = []
    supervisor = Supervisor(
        [WorkerSpec("hud", ("python", "main.py"))],
        launcher=lambda _command: process,
        cleanup=[lambda: cleanup.append("taskbar-restored")],
    )
    supervisor.start()

    supervisor.shutdown()

    assert process.terminated is True
    assert process.killed is True
    assert cleanup == ["taskbar-restored"]


def test_cleanup_runs_even_if_process_shutdown_fails() -> None:
    class BrokenProcess(FakeProcess):
        def terminate(self) -> None:
            raise OSError("broken")

    cleanup: list[str] = []
    supervisor = Supervisor(
        [WorkerSpec("hud", ("python", "main.py"))],
        launcher=lambda _command: BrokenProcess(),
        cleanup=[lambda: cleanup.append("taskbar-restored")],
    )
    supervisor.start()

    with pytest.raises(RuntimeError, match="cleanup error"):
        supervisor.shutdown()

    assert cleanup == ["taskbar-restored"]


def test_one_launch_failure_does_not_abandon_other_workers() -> None:
    launches: list[str] = []
    events: list[tuple[str, dict[str, object]]] = []

    def launch(command):
        name = command[-1]
        launches.append(name)
        if name == "voice" and launches.count("voice") == 1:
            raise OSError("device unavailable")
        return FakeProcess()

    supervisor = Supervisor(
        [
            WorkerSpec("voice", ("python", "voice")),
            WorkerSpec("hud", ("python", "hud")),
        ],
        launcher=launch,
        event_sink=lambda name, details: events.append((name, details)),
    )

    supervisor.start()

    assert supervisor.status() == {"voice": "stopped", "hud": "running"}
    assert events[0][0] == "worker.launch_failed"
    assert supervisor.poll() == {"voice": "running", "hud": "running"}
    supervisor.shutdown()


def test_restart_stop_failure_is_contained_and_other_workers_continue(tmp_path) -> None:
    class BrokenProcess(FakeProcess):
        def terminate(self) -> None:
            raise OSError("refused termination")

    broken = BrokenProcess()
    healthy_launches: list[FakeProcess] = []
    events: list[tuple[str, dict[str, object]]] = []
    now = [100.0]

    def launch(command):
        if command[-1] == "broken":
            return broken
        process = FakeProcess()
        healthy_launches.append(process)
        return process

    supervisor = Supervisor(
        [
            WorkerSpec(
                "broken",
                ("python", "broken"),
                tmp_path / "missing.heartbeat",
            ),
            WorkerSpec("healthy", ("python", "healthy")),
        ],
        launcher=launch,
        clock=lambda: now[0],
        heartbeat_timeout_seconds=8,
        event_sink=lambda name, details: events.append((name, details)),
    )
    supervisor.start()
    now[0] = 109.0
    healthy_launches[0].return_code = 1

    assert supervisor.poll() == {"broken": "stop_failed", "healthy": "running"}
    assert len(healthy_launches) == 2
    assert any(
        name == "worker.disabled"
        and details.get("worker") == "broken"
        and details.get("reason") == "stop_failed"
        for name, details in events
    )

    # Shutdown retries the retained process handle and still reports the failure.
    with pytest.raises(RuntimeError, match="cleanup error"):
        supervisor.shutdown()


def test_missing_heartbeat_uses_worker_start_grace_period(tmp_path) -> None:
    now = [100.0]
    launched: list[FakeProcess] = []

    def launch(_command):
        process = FakeProcess()
        launched.append(process)
        return process

    supervisor = Supervisor(
        [WorkerSpec("voice", ("python", "voice"), tmp_path / "missing.heartbeat")],
        launcher=launch,
        clock=lambda: now[0],
        heartbeat_timeout_seconds=8,
    )
    supervisor.start()

    now[0] = 107.9
    supervisor.poll()
    assert len(launched) == 1
    now[0] = 108.1
    supervisor.poll()
    assert len(launched) == 2
    supervisor.shutdown()


def test_exhausted_heartbeat_restart_budget_stops_stale_worker(tmp_path) -> None:
    now = [100.0]
    launched: list[FakeProcess] = []

    def launch(_command):
        process = FakeProcess()
        launched.append(process)
        return process

    supervisor = Supervisor(
        [WorkerSpec("voice", ("python", "voice"), tmp_path / "missing.heartbeat")],
        launcher=launch,
        clock=lambda: now[0],
        heartbeat_timeout_seconds=8,
        max_restarts=1,
    )
    supervisor.start()
    now[0] = 109.0
    assert supervisor.poll() == {"voice": "running"}
    now[0] = 118.0

    assert supervisor.poll() == {"voice": "restart_budget_exhausted"}
    assert launched[1].terminated is True


def test_event_sink_failure_does_not_orphan_worker() -> None:
    process = FakeProcess()
    supervisor = Supervisor(
        [WorkerSpec("hud", ("python", "hud"))],
        launcher=lambda _command: process,
        event_sink=lambda _name, _details: (_ for _ in ()).throw(OSError("offline")),
    )

    supervisor.start()
    assert supervisor.status() == {"hud": "running"}
    supervisor.shutdown()
    assert process.terminated is True

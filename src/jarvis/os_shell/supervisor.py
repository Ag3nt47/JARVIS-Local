"""User-level worker supervision with bounded restart and cleanup guarantees."""

from __future__ import annotations

import subprocess
import time
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


class ProcessHandle(Protocol):
    def poll(self) -> int | None: ...
    def terminate(self) -> None: ...
    def kill(self) -> None: ...
    def wait(self, timeout: float | None = None) -> int: ...


Launcher = Callable[[Sequence[str]], ProcessHandle]


@dataclass(frozen=True, slots=True)
class WorkerSpec:
    name: str
    command: tuple[str, ...]
    heartbeat_file: Path | None = None


@dataclass(slots=True)
class _WorkerState:
    spec: WorkerSpec
    process: ProcessHandle | None = None
    restarts: deque[float] | None = None
    disabled_reason: str | None = None
    started_at: float | None = None

    def __post_init__(self) -> None:
        if self.restarts is None:
            self.restarts = deque()


def _launch(command: Sequence[str]) -> ProcessHandle:
    return subprocess.Popen(
        list(command),
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


class Supervisor:
    """Supervise explicit workers; never registers itself for startup."""

    def __init__(
        self,
        workers: Sequence[WorkerSpec],
        *,
        launcher: Launcher = _launch,
        clock: Callable[[], float] = time.monotonic,
        heartbeat_timeout_seconds: float = 8.0,
        restart_window_seconds: float = 60.0,
        max_restarts: int = 3,
        shutdown_timeout_seconds: float = 5.0,
        cleanup: Sequence[Callable[[], None]] = (),
        event_sink: Callable[[str, dict[str, object]], None] | None = None,
    ) -> None:
        names = [worker.name.casefold() for worker in workers]
        if len(names) != len(set(names)):
            raise ValueError("Worker names must be unique")
        self._workers = {worker.name: _WorkerState(worker) for worker in workers}
        self._launcher = launcher
        self._clock = clock
        self._heartbeat_timeout = heartbeat_timeout_seconds
        self._restart_window = restart_window_seconds
        self._max_restarts = max_restarts
        self._shutdown_timeout = shutdown_timeout_seconds
        self._cleanup = tuple(cleanup)
        self._event_sink = event_sink or (lambda _name, _details: None)
        self._stopped = False

    def _event(self, name: str, **details: object) -> None:
        try:
            self._event_sink(name, details)
        except Exception:  # noqa: BLE001 - an audit callback cannot own supervisor lifetime
            # Observability must never lose ownership of a launched process.
            return

    def start(self) -> None:
        if self._stopped:
            raise RuntimeError("Supervisor cannot be restarted after shutdown")
        for state in self._workers.values():
            if state.process is None and state.disabled_reason is None:
                try:
                    state.process = self._launcher(state.spec.command)
                    state.started_at = self._clock()
                    self._event("worker.started", worker=state.spec.name)
                except Exception as exc:  # noqa: BLE001 - isolate an injected launcher failure
                    state.process = None
                    state.started_at = None
                    self._event(
                        "worker.launch_failed",
                        worker=state.spec.name,
                        error_type=type(exc).__name__,
                    )

    def _heartbeat_stale(self, state: _WorkerState, now: float) -> bool:
        path = state.spec.heartbeat_file
        if path is None:
            return False
        try:
            age = time.time() - path.stat().st_mtime
        except OSError:
            age = now - (state.started_at if state.started_at is not None else now)
        runtime = now - (state.started_at if state.started_at is not None else now)
        return age > self._heartbeat_timeout and runtime > self._heartbeat_timeout

    def _stop_process(self, process: ProcessHandle) -> None:
        if process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=self._shutdown_timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=self._shutdown_timeout)

    def _restart(self, state: _WorkerState, reason: str, now: float) -> None:
        assert state.restarts is not None
        while state.restarts and state.restarts[0] <= now - self._restart_window:
            state.restarts.popleft()
        if len(state.restarts) >= self._max_restarts:
            if state.process is not None:
                try:
                    self._stop_process(state.process)
                except Exception as exc:  # noqa: BLE001 - isolate a process-handle failure
                    state.disabled_reason = "stop_failed"
                    self._event(
                        "worker.disabled",
                        worker=state.spec.name,
                        reason=state.disabled_reason,
                        error_type=type(exc).__name__,
                    )
                    return
                state.process = None
                state.started_at = None
            state.disabled_reason = "restart_budget_exhausted"
            self._event(
                "worker.disabled",
                worker=state.spec.name,
                reason=state.disabled_reason,
            )
            return
        if state.process is not None:
            try:
                self._stop_process(state.process)
            except Exception as exc:  # noqa: BLE001 - isolate a process-handle failure
                # Keep the handle for a shutdown retry, but contain this worker so
                # one broken process cannot interrupt supervision of the others.
                state.disabled_reason = "stop_failed"
                self._event(
                    "worker.disabled",
                    worker=state.spec.name,
                    reason=state.disabled_reason,
                    error_type=type(exc).__name__,
                )
                return
        state.restarts.append(now)
        state.process = None
        state.started_at = None
        try:
            state.process = self._launcher(state.spec.command)
            state.started_at = now
            self._event("worker.restarted", worker=state.spec.name, reason=reason)
        except Exception as exc:  # noqa: BLE001 - isolate an injected launcher failure
            self._event(
                "worker.restart_failed",
                worker=state.spec.name,
                reason=reason,
                error_type=type(exc).__name__,
            )

    def poll(self) -> dict[str, str]:
        if self._stopped:
            return self.status()
        now = self._clock()
        for state in self._workers.values():
            if state.disabled_reason is not None:
                continue
            if state.process is None:
                self._restart(state, "not_started", now)
            elif state.process.poll() is not None:
                self._restart(state, "process_exit", now)
            elif self._heartbeat_stale(state, now):
                self._restart(state, "heartbeat_timeout", now)
        return self.status()

    def status(self) -> dict[str, str]:
        result: dict[str, str] = {}
        for name, state in self._workers.items():
            if state.disabled_reason:
                result[name] = state.disabled_reason
            elif state.process is None:
                result[name] = "stopped"
            elif state.process.poll() is None:
                result[name] = "running"
            else:
                result[name] = "exited"
        return result

    def shutdown(self) -> None:
        if self._stopped:
            return
        errors: list[Exception] = []
        try:
            for state in reversed(tuple(self._workers.values())):
                if state.process is not None:
                    try:
                        self._stop_process(state.process)
                        state.process = None
                        state.started_at = None
                    except Exception as exc:  # noqa: BLE001 - cleanup must continue
                        errors.append(exc)
        finally:
            for restore in reversed(self._cleanup):
                try:
                    restore()
                except Exception as exc:  # noqa: BLE001 - run every registered cleanup callback
                    errors.append(exc)
            self._stopped = True
            self._event("supervisor.stopped", cleanup_errors=len(errors))
        if errors:
            raise RuntimeError(f"Supervisor shutdown had {len(errors)} cleanup error(s)")

    def run_forever(self, interval_seconds: float = 2.0) -> None:
        try:
            self.start()
            while True:
                self.poll()
                time.sleep(interval_seconds)
        finally:
            self.shutdown()

from __future__ import annotations

from dataclasses import dataclass

from jarvis.os_shell.fullscreen import FullscreenGate, NotificationState
from jarvis.os_shell.spatial_shell import ShellMode, SpatialShell

CLEAR = int(NotificationState.ACCEPTS_NOTIFICATIONS)
BUSY = int(NotificationState.RUNNING_D3D_FULL_SCREEN)


@dataclass
class Result:
    mode: str
    fallback_reason: str | None = None


class Harness:
    def __init__(self, *, enabled: bool = True) -> None:
        self.state = {"value": CLEAR}
        self.result: object = Result("desktop_child")
        self.shows = 0
        self.hides = 0
        self.show_error: Exception | None = None
        self.hide_error: Exception | None = None
        self.shell = SpatialShell(
            FullscreenGate(lambda: self.state["value"]),
            self.show,
            self.hide,
            enabled=enabled,
        )

    def show(self) -> object:
        self.shows += 1
        if self.show_error is not None:
            raise self.show_error
        return self.result

    def hide(self) -> None:
        self.hides += 1
        if self.hide_error is not None:
            raise self.hide_error


def test_disabled_by_default_never_shows() -> None:
    h = Harness(enabled=False)
    assert h.shell.tick().mode is ShellMode.OFF
    assert h.shows == 0


def test_attaches_once_and_stays_attached() -> None:
    h = Harness()
    assert h.shell.tick().mode is ShellMode.ATTACHED
    assert h.shell.tick().mode is ShellMode.ATTACHED
    assert h.shows == 1


def test_floating_fallback_reports_reason() -> None:
    h = Harness()
    h.result = Result("floating_fallback", "Explorer desktop host was not available")
    status = h.shell.tick()
    assert status.mode is ShellMode.FLOATING
    assert "Explorer" in status.reason
    assert h.shell.visible is True


def test_unexpected_result_hides_and_explains() -> None:
    h = Harness()
    h.result = Result("full_app_fallback", "Windows composition did not report true-alpha support")
    status = h.shell.tick()
    assert status.mode is ShellMode.FAILED
    assert "true-alpha" in status.reason
    assert h.shell.visible is False
    assert h.hides == 1


def test_show_error_fails_closed() -> None:
    h = Harness()
    h.show_error = OSError("no handle")
    status = h.shell.tick()
    assert status.mode is ShellMode.FAILED
    assert "OSError" in status.reason
    assert h.shell.visible is False


def test_fullscreen_hides_then_resumes_after_settling() -> None:
    h = Harness()
    h.shell.tick()
    h.state["value"] = BUSY
    assert h.shell.tick().mode is ShellMode.PAUSED
    assert h.hides == 1
    h.state["value"] = CLEAR
    assert h.shell.tick().mode is ShellMode.PAUSED
    assert h.shell.tick().mode is ShellMode.ATTACHED
    assert h.shows == 2


def test_probe_failure_keeps_shell_hidden() -> None:
    h = Harness()

    def broken() -> int:
        raise OSError("denied")

    h.shell._gate = FullscreenGate(broken)
    assert h.shell.tick().mode is ShellMode.PAUSED
    assert h.shows == 0


def test_desktop_button_hides_until_reopened() -> None:
    h = Harness()
    h.shell.tick()
    assert h.shell.restore_desktop().mode is ShellMode.DESKTOP
    assert h.shell.visible is False
    for _ in range(3):
        assert h.shell.tick().mode is ShellMode.DESKTOP
    assert h.shows == 1
    assert h.shell.reopen().mode is ShellMode.ATTACHED
    assert h.shows == 2


def test_hide_failure_is_reported_not_raised() -> None:
    h = Harness()
    h.shell.tick()
    h.hide_error = RuntimeError("gone")
    status = h.shell.restore_desktop()
    assert status.mode is ShellMode.FAILED
    assert "RuntimeError" in status.reason


def test_disabling_hides_a_visible_shell() -> None:
    h = Harness()
    h.shell.tick()
    assert h.shell.set_enabled(False).mode is ShellMode.OFF
    assert h.shell.visible is False


def test_hide_failure_during_fullscreen_fails_and_retries() -> None:
    h = Harness()
    h.shell.tick()
    h.hide_error = RuntimeError("stuck")
    h.state["value"] = BUSY
    status = h.shell.tick()
    assert status.mode is ShellMode.FAILED
    assert "RuntimeError" in status.reason
    assert h.shell.visible is True
    assert h.shell.tick().mode is ShellMode.FAILED
    assert h.hides == 2
    h.hide_error = None
    assert h.shell.tick().mode is ShellMode.PAUSED
    assert h.shell.visible is False


def test_hide_failure_when_disabling_fails_and_retries() -> None:
    h = Harness()
    h.shell.tick()
    h.hide_error = RuntimeError("stuck")
    assert h.shell.set_enabled(False).mode is ShellMode.FAILED
    assert h.shell.visible is True
    h.hide_error = None
    assert h.shell.tick().mode is ShellMode.OFF
    assert h.shell.visible is False


def test_unexpected_result_with_hide_failure_retries_without_reshowing() -> None:
    h = Harness()
    h.result = Result("full_app_fallback", "no alpha")
    h.hide_error = RuntimeError("stuck")
    assert h.shell.tick().mode is ShellMode.FAILED
    assert h.shell.visible is True
    assert h.shell.tick().mode is ShellMode.FAILED
    assert h.shows == 1
    assert h.hides == 2
    h.hide_error = None
    assert h.shell.tick().mode is ShellMode.FAILED
    assert h.shell.visible is False
    assert h.shows == 1

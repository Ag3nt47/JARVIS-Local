from __future__ import annotations

import sys

import pytest

from jarvis.os_shell.fullscreen import (
    FullscreenGate,
    NotificationState,
    windows_notification_state,
)


def _gate(values: list[object], *, resume_after: int = 2) -> FullscreenGate:
    queue = list(values)

    def probe() -> int:
        value = queue.pop(0)
        if isinstance(value, Exception):
            raise value
        return int(value)  # type: ignore[arg-type]

    return FullscreenGate(probe, resume_after=resume_after)


@pytest.mark.parametrize(
    "state",
    [
        NotificationState.BUSY,
        NotificationState.RUNNING_D3D_FULL_SCREEN,
        NotificationState.PRESENTATION_MODE,
    ],
)
def test_fullscreen_states_pause_immediately(state: NotificationState) -> None:
    gate = _gate([state])
    decision = gate.sample()
    assert decision.paused is True
    assert gate.paused is True
    assert state.name.lower() in decision.reason


@pytest.mark.parametrize(
    "state",
    [
        NotificationState.NOT_PRESENT,
        NotificationState.ACCEPTS_NOTIFICATIONS,
        NotificationState.QUIET_TIME,
        NotificationState.APP,
    ],
)
def test_ordinary_states_do_not_pause(state: NotificationState) -> None:
    gate = _gate([state])
    assert gate.sample().paused is False


def test_resume_waits_for_consecutive_clear_samples() -> None:
    clear = NotificationState.ACCEPTS_NOTIFICATIONS
    busy = NotificationState.BUSY
    gate = _gate([busy, clear, busy, clear, clear, clear], resume_after=2)
    assert gate.sample().paused is True
    settling = gate.sample()
    assert settling.paused is True
    assert "settle" in settling.reason
    assert gate.sample().paused is True
    assert gate.sample().paused is True
    assert gate.sample().paused is False
    assert gate.sample().paused is False


def test_probe_failure_fails_closed_and_names_the_error() -> None:
    gate = _gate([OSError("denied"), NotificationState.ACCEPTS_NOTIFICATIONS])
    decision = gate.sample()
    assert decision.paused is True
    assert "OSError" in decision.reason
    assert gate.sample().paused is True


def test_unrecognised_state_fails_closed() -> None:
    decision = _gate([99]).sample()
    assert decision.paused is True
    assert "99" in decision.reason


def test_resume_after_must_be_positive() -> None:
    with pytest.raises(ValueError):
        FullscreenGate(lambda: 5, resume_after=0)


def test_probe_refuses_non_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(OSError):
        windows_notification_state()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows shell query")
def test_real_windows_query_returns_a_known_state() -> None:
    assert NotificationState(windows_notification_state()) in NotificationState

"""Pause shell visuals while a fullscreen game, video, or presentation runs."""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass
from enum import IntEnum


class NotificationState(IntEnum):
    """Values of the documented QUERY_USER_NOTIFICATION_STATE enumeration."""

    NOT_PRESENT = 1
    BUSY = 2
    RUNNING_D3D_FULL_SCREEN = 3
    PRESENTATION_MODE = 4
    ACCEPTS_NOTIFICATIONS = 5
    QUIET_TIME = 6
    APP = 7


PAUSING_STATES = frozenset(
    {
        NotificationState.BUSY,
        NotificationState.RUNNING_D3D_FULL_SCREEN,
        NotificationState.PRESENTATION_MODE,
    }
)

Probe = Callable[[], int]


@dataclass(frozen=True, slots=True)
class FullscreenDecision:
    paused: bool
    reason: str


def windows_notification_state() -> int:
    """Return the raw state from the documented shell32 query."""
    if sys.platform != "win32":
        raise OSError("Fullscreen detection requires Windows")
    import ctypes

    state = ctypes.c_int(0)
    result = ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(state))
    if result != 0:
        raise OSError(f"SHQueryUserNotificationState failed: 0x{result & 0xFFFFFFFF:08X}")
    return state.value


class FullscreenGate:
    """Pause immediately; resume only after consecutive clear samples.

    A failed or unrecognised query keeps visuals paused, so an unknown state can
    never start wallpaper playback over a game or presentation.
    """

    def __init__(self, probe: Probe = windows_notification_state, *, resume_after: int = 2) -> None:
        if resume_after < 1:
            raise ValueError("resume_after must be at least 1")
        self._probe = probe
        self._resume_after = resume_after
        self._clear = 0
        self._paused = False

    @property
    def paused(self) -> bool:
        return self._paused

    def _pause(self, reason: str) -> FullscreenDecision:
        self._clear = 0
        self._paused = True
        return FullscreenDecision(True, reason)

    def sample(self) -> FullscreenDecision:
        try:
            raw = int(self._probe())
        except Exception as exc:  # noqa: BLE001 - any probe failure must fail closed
            return self._pause(
                f"Fullscreen state unavailable ({type(exc).__name__}); visuals stay paused"
            )
        try:
            state = NotificationState(raw)
        except ValueError:
            return self._pause(f"Unrecognised fullscreen state {raw}; visuals stay paused")
        if state in PAUSING_STATES:
            return self._pause(f"Paused: {state.name.lower()}")
        self._clear += 1
        if self._paused and self._clear < self._resume_after:
            return FullscreenDecision(True, "Waiting for fullscreen to settle")
        self._paused = False
        return FullscreenDecision(False, f"Running: {state.name.lower()}")

"""Toolkit-independent controller for the opt-in spatial shell window.

The window itself is injected as ``show``/``hide`` callables, so this module
never touches the web page and opens no page-to-native route. ``show`` is
expected to return a CompanionStatus-like object (``mode``/``fallback_reason``),
such as the result of ``WindowsDesktopLayer.apply``. If ``hide`` fails, the
controller reports FAILED, keeps treating the window as visible, and retries
hiding on later ticks.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

from .fullscreen import FullscreenGate


class ShellMode(str, Enum):
    OFF = "off"
    ATTACHED = "attached"
    FLOATING = "floating"
    PAUSED = "paused"
    DESKTOP = "desktop"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class ShellStatus:
    mode: ShellMode
    reason: str


Show = Callable[[], object]
Hide = Callable[[], None]

DESKTOP_REASON = "Windows Desktop restored; shell hidden"


class SpatialShell:
    """Decide when the shell is shown, paused, floating, or out of the way."""

    def __init__(
        self, gate: FullscreenGate, show: Show, hide: Hide, *, enabled: bool = False
    ) -> None:
        self._gate = gate
        self._show = show
        self._hide = hide
        self._enabled = enabled
        self._visible = False
        self._shown: ShellStatus | None = None
        self._desktop_requested = False
        self._status = ShellStatus(ShellMode.OFF, "Spatial shell is off")

    @property
    def status(self) -> ShellStatus:
        return self._status

    @property
    def visible(self) -> bool:
        return self._visible

    def _set(self, mode: ShellMode, reason: str) -> ShellStatus:
        self._status = ShellStatus(mode, reason)
        return self._status

    def _hidden(self, mode: ShellMode, reason: str) -> ShellStatus:
        """Hide the window, then report ``mode``; report FAILED if hiding fails."""
        if self._visible:
            try:
                self._hide()
            except Exception as exc:  # noqa: BLE001 - hiding must never crash the loop
                return self._set(
                    ShellMode.FAILED,
                    f"Could not hide the shell ({type(exc).__name__}); will retry",
                )
            self._visible = False
            self._shown = None
        return self._set(mode, reason)

    def set_enabled(self, enabled: bool) -> ShellStatus:
        self._enabled = enabled
        return self.tick()

    def restore_desktop(self) -> ShellStatus:
        """Windows Desktop button: hide the shell until the user reopens it."""
        self._desktop_requested = True
        return self._hidden(ShellMode.DESKTOP, DESKTOP_REASON)

    def reopen(self) -> ShellStatus:
        self._desktop_requested = False
        return self.tick()

    def tick(self) -> ShellStatus:
        if not self._enabled:
            return self._hidden(ShellMode.OFF, "Spatial shell is off")
        if self._desktop_requested:
            return self._hidden(ShellMode.DESKTOP, DESKTOP_REASON)
        decision = self._gate.sample()
        if decision.paused:
            return self._hidden(ShellMode.PAUSED, decision.reason)
        if self._visible:
            if self._shown is not None:
                return self._set(self._shown.mode, self._shown.reason)
            return self._hidden(ShellMode.FAILED, "Shell window was left visible after a failure")
        try:
            result = self._show()
        except Exception as exc:  # noqa: BLE001 - a failed show must fail closed
            self._visible = True
            return self._hidden(
                ShellMode.FAILED, f"Shell window failed to show ({type(exc).__name__})"
            )
        self._visible = True
        mode = getattr(result, "mode", None)
        reason = getattr(result, "fallback_reason", None)
        if mode == "desktop_child":
            self._shown = self._set(ShellMode.ATTACHED, "Attached behind desktop icons")
            return self._shown
        if mode == "floating_fallback":
            self._shown = self._set(
                ShellMode.FLOATING, f"Floating behind apps: {reason or 'no desktop host'}"
            )
            return self._shown
        return self._hidden(
            ShellMode.FAILED, f"Shell not shown: {reason or f'unexpected mode {mode!r}'}"
        )

"""Toolkit-independent controller for the opt-in spatial shell window.

The window itself is injected as ``show``/``hide`` callables, so this module
never touches the web page and opens no page-to-native route. ``show`` is
expected to return a CompanionStatus-like object (``mode``/``fallback_reason``),
such as the result of ``WindowsDesktopLayer.apply``.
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

    def _conceal(self) -> str | None:
        """Hide the window; return an error name instead of raising."""
        if not self._visible:
            return None
        try:
            self._hide()
        except Exception as exc:  # noqa: BLE001 - hiding must never crash the loop
            return type(exc).__name__
        self._visible = False
        return None

    def set_enabled(self, enabled: bool) -> ShellStatus:
        self._enabled = enabled
        return self.tick()

    def restore_desktop(self) -> ShellStatus:
        """Windows Desktop button: hide the shell until the user reopens it."""
        self._desktop_requested = True
        error = self._conceal()
        if error is not None:
            return self._set(ShellMode.FAILED, f"Could not hide the shell ({error})")
        return self._set(ShellMode.DESKTOP, "Windows Desktop restored; shell hidden")

    def reopen(self) -> ShellStatus:
        self._desktop_requested = False
        return self.tick()

    def tick(self) -> ShellStatus:
        if not self._enabled:
            self._conceal()
            return self._set(ShellMode.OFF, "Spatial shell is off")
        if self._desktop_requested:
            self._conceal()
            return self._set(ShellMode.DESKTOP, "Windows Desktop restored; shell hidden")
        decision = self._gate.sample()
        if decision.paused:
            self._conceal()
            return self._set(ShellMode.PAUSED, decision.reason)
        if self._visible:
            return self._status
        try:
            result = self._show()
        except Exception as exc:  # noqa: BLE001 - a failed show must fail closed
            self._visible = True
            self._conceal()
            return self._set(
                ShellMode.FAILED, f"Shell window failed to show ({type(exc).__name__})"
            )
        self._visible = True
        mode = getattr(result, "mode", None)
        reason = getattr(result, "fallback_reason", None)
        if mode == "desktop_child":
            return self._set(ShellMode.ATTACHED, "Attached behind desktop icons")
        if mode == "floating_fallback":
            return self._set(
                ShellMode.FLOATING, f"Floating behind apps: {reason or 'no desktop host'}"
            )
        self._conceal()
        return self._set(
            ShellMode.FAILED, f"Shell not shown: {reason or f'unexpected mode {mode!r}'}"
        )

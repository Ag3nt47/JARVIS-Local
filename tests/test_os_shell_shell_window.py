from __future__ import annotations

import sys
from dataclasses import dataclass, field

import pytest

from jarvis.os_shell.shell_window import ShellUnavailable, ShellWindowBinding, build_qt_shell
from jarvis.os_shell.spatial_shell import ShellMode, SpatialShell

PREF = object()


@dataclass
class Decision:
    paused: bool
    reason: str = ""


class Gate:
    def __init__(self) -> None:
        self.paused = False

    def sample(self) -> Decision:
        return Decision(self.paused, "Fullscreen app" if self.paused else "")


@dataclass
class Status:
    mode: str
    fallback_reason: str | None = None


@dataclass
class Layer:
    status: Status = field(default_factory=lambda: Status("desktop_child"))
    calls: list[tuple[int, object, bool]] = field(default_factory=list)

    def apply(self, window: object, preference: object, *, visible: bool = True) -> Status:
        self.calls.append((window.native.Handle, preference, visible))  # type: ignore[attr-defined]
        return self.status


class Widget:
    def __init__(self) -> None:
        self.shown = 0
        self.hidden = 0

    def show(self) -> None:
        self.shown += 1

    def hide(self) -> None:
        self.hidden += 1


def make(layer: Layer) -> tuple[Widget, ShellWindowBinding]:
    widget = Widget()
    binding = ShellWindowBinding(
        handle=lambda: 4242,
        show_widget=widget.show,
        hide_widget=widget.hide,
        layer=layer,
        preference=PREF,
    )
    return widget, binding


def test_show_passes_native_handle_to_layer() -> None:
    layer = Layer()
    widget, binding = make(layer)
    assert binding.show() is layer.status
    assert widget.shown == 1
    assert layer.calls == [(4242, PREF, True)]


def test_fullscreen_hides_then_reshows_attached() -> None:
    layer = Layer()
    widget, binding = make(layer)
    gate = Gate()
    shell = SpatialShell(gate, binding.show, binding.hide, enabled=True)
    assert shell.tick().mode is ShellMode.ATTACHED
    gate.paused = True
    assert shell.tick().mode is ShellMode.PAUSED
    assert widget.hidden == 1
    gate.paused = False
    assert shell.tick().mode is ShellMode.ATTACHED
    assert widget.shown == 2


def test_full_app_fallback_hides_window() -> None:
    layer = Layer(
        Status("full_app_fallback", "Transparent globe mode is supported only on Windows")
    )
    widget, binding = make(layer)
    shell = SpatialShell(Gate(), binding.show, binding.hide, enabled=True)
    status = shell.tick()
    assert status.mode is ShellMode.FAILED
    assert "only on Windows" in status.reason
    assert widget.hidden == 1
    assert shell.visible is False


def test_desktop_button_hides_until_reopened() -> None:
    layer = Layer()
    widget, binding = make(layer)
    shell = SpatialShell(Gate(), binding.show, binding.hide, enabled=True)
    shell.tick()
    assert shell.restore_desktop().mode is ShellMode.DESKTOP
    assert shell.tick().mode is ShellMode.DESKTOP
    assert widget.shown == 1
    assert widget.hidden == 1
    assert shell.reopen().mode is ShellMode.ATTACHED
    assert widget.shown == 2


def test_missing_pyside6_reports_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "PySide6", None)
    with pytest.raises(ShellUnavailable):
        build_qt_shell(Gate(), Layer(), PREF)  # type: ignore[arg-type]

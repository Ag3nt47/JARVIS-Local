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


class Toggle:
    def __init__(self) -> None:
        self.shown = 0
        self.hidden = 0
        self.visible = False

    def show(self) -> None:
        self.shown += 1
        self.visible = True

    def hide(self) -> None:
        self.hidden += 1
        self.visible = False


def make(layer: Layer) -> tuple[Toggle, Toggle, ShellWindowBinding]:
    widget, button = Toggle(), Toggle()
    binding = ShellWindowBinding(
        handle=lambda: 4242,
        show_widget=widget.show,
        hide_widget=widget.hide,
        layer=layer,
        preference=PREF,
        show_button=button.show,
        hide_button=button.hide,
    )
    return widget, button, binding


def test_show_passes_native_handle_to_layer_and_shows_button() -> None:
    layer = Layer()
    widget, button, binding = make(layer)
    assert binding.show() is layer.status
    assert widget.shown == 1
    assert button.visible
    assert layer.calls == [(4242, PREF, True)]


def test_fullscreen_hides_window_and_button_then_reshows() -> None:
    layer = Layer()
    widget, button, binding = make(layer)
    gate = Gate()
    shell = SpatialShell(gate, binding.show, binding.hide, enabled=True)
    assert shell.tick().mode is ShellMode.ATTACHED
    assert button.visible
    gate.paused = True
    assert shell.tick().mode is ShellMode.PAUSED
    assert widget.hidden == 1
    assert not button.visible
    gate.paused = False
    assert shell.tick().mode is ShellMode.ATTACHED
    assert widget.shown == 2
    assert button.visible


def test_full_app_fallback_hides_window_and_never_shows_button() -> None:
    layer = Layer(
        Status("full_app_fallback", "Transparent globe mode is supported only on Windows")
    )
    widget, button, binding = make(layer)
    shell = SpatialShell(Gate(), binding.show, binding.hide, enabled=True)
    status = shell.tick()
    assert status.mode is ShellMode.FAILED
    assert "only on Windows" in status.reason
    assert widget.hidden == 1
    assert button.shown == 0
    assert not button.visible
    assert shell.visible is False


def test_desktop_button_hides_until_reopened() -> None:
    layer = Layer()
    widget, button, binding = make(layer)
    shell = SpatialShell(Gate(), binding.show, binding.hide, enabled=True)
    shell.tick()
    assert shell.restore_desktop().mode is ShellMode.DESKTOP
    assert not button.visible
    assert shell.tick().mode is ShellMode.DESKTOP
    assert widget.shown == 1
    assert widget.hidden == 1
    assert shell.reopen().mode is ShellMode.ATTACHED
    assert widget.shown == 2
    assert button.visible


def test_button_hide_failure_still_hides_shell() -> None:
    layer = Layer()
    widget, _button, binding = make(layer)
    binding.show()

    def fail_button_hide() -> None:
        raise RuntimeError("button could not hide")

    binding.hide_button = fail_button_hide
    with pytest.raises(RuntimeError, match="button could not hide"):
        binding.hide()

    assert widget.hidden == 1
    assert not widget.visible


def test_missing_pyside6_reports_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("PySide6", "PySide6.QtCore", "PySide6.QtWidgets"):
        monkeypatch.setitem(sys.modules, name, None)
    with pytest.raises(ShellUnavailable):
        build_qt_shell(Gate(), Layer(), PREF)  # type: ignore[arg-type]


def test_qt_desktop_button_click_restores_desktop(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("PySide6.QtWidgets")
    from PySide6.QtCore import Qt

    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    layer = Layer()
    qt = build_qt_shell(Gate(), layer, PREF, enabled=True)  # type: ignore[arg-type]
    try:
        assert qt.button.parent() is None
        assert qt.button.windowFlags() & Qt.WindowType.WindowStaysOnTopHint
        assert qt.button.windowFlags() & Qt.WindowType.WindowDoesNotAcceptFocus
        assert qt.shell.tick().mode is ShellMode.ATTACHED
        assert layer.calls and layer.calls[0][0] == int(qt.widget.winId())
        assert qt.button.isVisible()
        qt.button.click()
        assert qt.shell.tick().mode is ShellMode.DESKTOP
        assert not qt.button.isVisible()
        assert not qt.widget.isVisible()
        assert qt.shell.reopen().mode is ShellMode.ATTACHED
        assert qt.button.isVisible()
    finally:
        qt.timer.stop()
        qt.button.close()
        qt.widget.close()

"""Optional PySide6 window for the spatial shell.

PySide6 is imported only inside ``build_qt_shell``; without it the shell reports
``ShellUnavailable`` and stays off. The window is handed to the desktop layer as
an object exposing ``native.Handle``, which is what ``WindowsDesktopLayer.apply``
reads, so this module never imports the API server. A top-right Windows Desktop
button hides the shell until it is reopened.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any, Protocol

from .fullscreen import FullscreenGate
from .spatial_shell import SpatialShell

DESKTOP_BUTTON_TEXT = "Windows Desktop"
BUTTON_MARGIN = 8


class ShellUnavailable(RuntimeError):
    """The optional window toolkit is not installed."""


class ShellLayer(Protocol):
    def apply(self, window: object, preference: Any, *, visible: bool = True) -> object: ...


def native_window(handle: int) -> object:
    """Wrap a Win32 handle in the shape WindowsDesktopLayer expects."""
    return SimpleNamespace(native=SimpleNamespace(Handle=int(handle)))


@dataclass(slots=True)
class ShellWindowBinding:
    """Connect a toolkit widget to SpatialShell's show/hide callables."""

    handle: Callable[[], int]
    show_widget: Callable[[], object]
    hide_widget: Callable[[], object]
    layer: ShellLayer
    preference: Any

    def show(self) -> object:
        self.show_widget()
        return self.layer.apply(native_window(self.handle()), self.preference, visible=True)

    def hide(self) -> None:
        self.hide_widget()


@dataclass(slots=True)
class QtShell:
    app: Any
    widget: Any
    shell: SpatialShell
    timer: Any

    def run(self) -> int:
        self.shell.tick()
        return int(self.app.exec())


def build_qt_shell(
    gate: FullscreenGate,
    layer: ShellLayer,
    preference: Any,
    *,
    enabled: bool = False,
    tick_ms: int = 1000,
    title: str = "JARVIS",
) -> QtShell:
    try:
        from PySide6.QtCore import Qt, QTimer
        from PySide6.QtWidgets import QApplication, QPushButton, QWidget
    except ImportError as exc:
        raise ShellUnavailable("PySide6 is not installed; install the 'shell' extra") from exc

    app = QApplication.instance() or QApplication([])
    holder: dict[str, Any] = {}

    def place_button() -> None:
        button = holder.get("button")
        widget = holder.get("widget")
        if button is None or widget is None:
            return
        button.adjustSize()
        button.move(widget.width() - button.width() - BUTTON_MARGIN, BUTTON_MARGIN)

    class _ShellWidget(QWidget):
        def resizeEvent(self, event: Any) -> None:
            super().resizeEvent(event)
            place_button()

    widget = _ShellWidget()
    widget.setWindowTitle(title)
    widget.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Tool)
    widget.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
    widget.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
    size = int(getattr(preference, "transparent_globe_size", 720))
    widget.resize(size, size)
    button = QPushButton(DESKTOP_BUTTON_TEXT, widget)
    button.setToolTip("Hide JARVIS and return to the normal Windows desktop")
    holder["widget"] = widget
    holder["button"] = button
    place_button()

    binding = ShellWindowBinding(
        handle=lambda: int(widget.winId()),
        show_widget=widget.show,
        hide_widget=widget.hide,
        layer=layer,
        preference=preference,
    )
    shell = SpatialShell(gate, binding.show, binding.hide, enabled=enabled)
    button.clicked.connect(lambda *_: shell.restore_desktop())
    timer = QTimer(widget)
    timer.setInterval(int(tick_ms))
    timer.timeout.connect(lambda *_: shell.tick())
    timer.start()
    return QtShell(app=app, widget=widget, shell=shell, timer=timer)

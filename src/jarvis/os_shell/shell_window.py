"""Optional PySide6 window for the spatial shell.

PySide6 is imported only inside ``build_qt_shell``; without it the shell reports
``ShellUnavailable`` and stays off. The shell window is handed to the desktop
layer as an object exposing ``native.Handle``, which is what
``WindowsDesktopLayer.apply`` reads, so this module never imports the API server.

The desktop layer clips the shell window to an ellipse and parents it behind the
desktop icons, so the Windows Desktop button lives in its own small topmost,
non-activating tool window at the top-right of the primary screen. It is shown
only while the shell is attached and hides the shell until it is reopened.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Protocol

from .fullscreen import FullscreenGate
from .spatial_shell import SpatialShell

DESKTOP_BUTTON_TEXT = "Windows Desktop"
BUTTON_MARGIN = 8
ATTACHED_MODE = "desktop_child"


class ShellUnavailable(RuntimeError):
    """The optional window toolkit is not installed."""


class ShellLayer(Protocol):
    def apply(self, window: object, preference: Any, *, visible: bool = True) -> object: ...


def native_window(handle: int) -> object:
    """Wrap a Win32 handle in the shape WindowsDesktopLayer expects."""
    return SimpleNamespace(native=SimpleNamespace(Handle=int(handle)))


def _noop() -> None:
    return None


@dataclass(slots=True)
class ShellWindowBinding:
    """Connect toolkit widgets to SpatialShell's show/hide callables."""

    handle: Callable[[], int]
    show_widget: Callable[[], object]
    hide_widget: Callable[[], object]
    layer: ShellLayer
    preference: Any
    show_button: Callable[[], object] = field(default=_noop)
    hide_button: Callable[[], object] = field(default=_noop)

    def show(self) -> object:
        self.show_widget()
        status = self.layer.apply(native_window(self.handle()), self.preference, visible=True)
        if getattr(status, "mode", None) == ATTACHED_MODE:
            self.show_button()
        else:
            self.hide_button()
        return status

    def hide(self) -> None:
        # Hide the shell first so a failure in the separate topmost button
        # cannot leave the main window visible. Still attempt both hides so
        # either widget can recover on the controller's next retry.
        try:
            self.hide_widget()
        finally:
            self.hide_button()


@dataclass(slots=True)
class QtShell:
    app: Any
    widget: Any
    button: Any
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

    widget = QWidget()
    widget.setWindowTitle(title)
    widget.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Tool)
    widget.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
    widget.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
    size = int(getattr(preference, "transparent_globe_size", 720))
    widget.resize(size, size)

    button = QPushButton(DESKTOP_BUTTON_TEXT)
    button.setWindowTitle(f"{title} - {DESKTOP_BUTTON_TEXT}")
    button.setWindowFlags(
        Qt.WindowType.FramelessWindowHint
        | Qt.WindowType.Tool
        | Qt.WindowType.WindowStaysOnTopHint
        | Qt.WindowType.WindowDoesNotAcceptFocus
    )
    button.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
    button.setFocusPolicy(Qt.FocusPolicy.NoFocus)
    button.setToolTip("Hide JARVIS and return to the normal Windows desktop")

    def show_button() -> None:
        button.adjustSize()
        screen = app.primaryScreen()
        if screen is not None:
            area = screen.availableGeometry()
            button.move(
                area.x() + area.width() - button.width() - BUTTON_MARGIN,
                area.y() + BUTTON_MARGIN,
            )
        button.show()
        button.raise_()

    binding = ShellWindowBinding(
        handle=lambda: int(widget.winId()),
        show_widget=widget.show,
        hide_widget=widget.hide,
        layer=layer,
        preference=preference,
        show_button=show_button,
        hide_button=button.hide,
    )
    shell = SpatialShell(gate, binding.show, binding.hide, enabled=enabled)
    button.clicked.connect(lambda *_: shell.restore_desktop())
    timer = QTimer(widget)
    timer.setInterval(int(tick_ms))
    timer.timeout.connect(lambda *_: shell.tick())
    timer.start()
    return QtShell(app=app, widget=widget, button=button, shell=shell, timer=timer)

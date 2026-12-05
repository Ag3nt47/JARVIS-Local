"""Pure monitor-routing policy with an injectable native adapter."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class Rect:
    left: int
    top: int
    right: int
    bottom: int

    def __post_init__(self) -> None:
        if self.right <= self.left or self.bottom <= self.top:
            raise ValueError("Rectangle must have positive width and height")

    @property
    def width(self) -> int:
        return self.right - self.left

    @property
    def height(self) -> int:
        return self.bottom - self.top

    @property
    def center(self) -> tuple[int, int]:
        return (self.left + self.width // 2, self.top + self.height // 2)

    def contains(self, point: tuple[int, int]) -> bool:
        x, y = point
        return self.left <= x < self.right and self.top <= y < self.bottom

    def fit_inside(self, bounds: Rect, *, margin: int = 24) -> Rect:
        if margin < 0:
            raise ValueError("Margin must not be negative")
        horizontal_margin = min(margin, max(0, (bounds.width - 1) // 2))
        vertical_margin = min(margin, max(0, (bounds.height - 1) // 2))
        available_width = bounds.width - horizontal_margin * 2
        available_height = bounds.height - vertical_margin * 2
        width = min(self.width, available_width)
        height = min(self.height, available_height)
        left = min(
            max(self.left, bounds.left + horizontal_margin),
            bounds.right - horizontal_margin - width,
        )
        top = min(
            max(self.top, bounds.top + vertical_margin),
            bounds.bottom - vertical_margin - height,
        )
        return Rect(left, top, left + width, top + height)


@dataclass(frozen=True, slots=True)
class DisplayInfo:
    id: str
    work_area: Rect
    primary: bool = False


@dataclass(frozen=True, slots=True)
class WindowInfo:
    handle: int
    process_id: int
    process_name: str
    title: str
    class_name: str
    rect: Rect
    visible: bool = True
    minimized: bool = False


class WindowAdapter(Protocol):
    def move_window(self, handle: int, rect: Rect) -> None: ...


class MonitorRouter:
    """Route ordinary app windows and recover them when a display disappears."""

    def __init__(
        self,
        adapter: WindowAdapter,
        *,
        jarvis_process_id: int,
        primary_display_id: str | None = None,
        excluded_processes: tuple[str, ...] = ("explorer.exe", "jarvis.exe"),
    ) -> None:
        self.adapter = adapter
        self.jarvis_process_id = jarvis_process_id
        self.primary_display_id = primary_display_id
        self.excluded_processes = {name.casefold() for name in excluded_processes}
        self._original: dict[int, tuple[int, Rect]] = {}
        self._routed_to: dict[int, str] = {}

    def primary(self, displays: list[DisplayInfo]) -> DisplayInfo | None:
        if self.primary_display_id is not None:
            return next(
                (display for display in displays if display.id == self.primary_display_id),
                None,
            )
        return next(
            (display for display in displays if display.primary),
            displays[0] if displays else None,
        )

    def secondary(self, displays: list[DisplayInfo]) -> DisplayInfo | None:
        primary = self.primary(displays)
        candidates = [
            display
            for display in displays
            if primary is None or display.id != primary.id
        ]
        return max(
            candidates,
            key=lambda item: item.work_area.width * item.work_area.height,
            default=None,
        )

    def eligible(self, window: WindowInfo) -> bool:
        return (
            window.handle > 0
            and window.visible
            and not window.minimized
            and window.process_id != self.jarvis_process_id
            and bool(window.process_name.strip())
            and window.process_name.casefold() not in self.excluded_processes
            and window.class_name
            not in {"Progman", "WorkerW", "Shell_TrayWnd", "Shell_SecondaryTrayWnd"}
            and bool(window.title.strip())
        )

    @staticmethod
    def _translated(rect: Rect, source: Rect, destination: Rect) -> Rect:
        x_ratio = (rect.left - source.left) / max(1, source.width)
        y_ratio = (rect.top - source.top) / max(1, source.height)
        left = destination.left + round(x_ratio * destination.width)
        top = destination.top + round(y_ratio * destination.height)
        return Rect(left, top, left + rect.width, top + rect.height).fit_inside(destination)

    def route_existing(
        self, displays: list[DisplayInfo], windows: list[WindowInfo]
    ) -> list[int]:
        source = self.primary(displays)
        destination = self.secondary(displays)
        if source is None or destination is None:
            return []
        moved: list[int] = []
        for window in windows:
            if not self.eligible(window) or not source.work_area.contains(window.rect.center):
                continue
            self._original.setdefault(window.handle, (window.process_id, window.rect))
            self.adapter.move_window(
                window.handle,
                self._translated(window.rect, source.work_area, destination.work_area),
            )
            self._routed_to[window.handle] = destination.id
            moved.append(window.handle)
        return moved

    def throw(
        self, window: WindowInfo, source: DisplayInfo, destination: DisplayInfo
    ) -> Rect:
        if not self.eligible(window):
            raise ValueError("Window is not eligible for monitor routing")
        self._original.setdefault(window.handle, (window.process_id, window.rect))
        target = self._translated(window.rect, source.work_area, destination.work_area)
        self.adapter.move_window(window.handle, target)
        self._routed_to[window.handle] = destination.id
        return target

    def recover_disconnected(
        self, displays: list[DisplayInfo], windows: list[WindowInfo]
    ) -> list[int]:
        primary = self.primary(displays)
        if primary is None:
            return []
        active_ids = {display.id for display in displays}
        by_handle = {window.handle: window for window in windows}
        recovered: list[int] = []
        for handle, destination_id in list(self._routed_to.items()):
            if destination_id in active_ids:
                continue
            window = by_handle.get(handle)
            if window is None:
                self._routed_to.pop(handle, None)
                self._original.pop(handle, None)
                continue
            original_process_id, original = self._original.get(
                handle, (window.process_id, window.rect)
            )
            if original_process_id != window.process_id:
                # Windows may reuse a closed window's handle for a new process.
                self._routed_to.pop(handle, None)
                self._original.pop(handle, None)
                continue
            self.adapter.move_window(handle, original.fit_inside(primary.work_area))
            self._routed_to.pop(handle, None)
            self._original.pop(handle, None)
            recovered.append(handle)
        return recovered

from __future__ import annotations

from jarvis.os_shell.monitors import DisplayInfo, MonitorRouter, Rect, WindowInfo


class FakeAdapter:
    def __init__(self) -> None:
        self.moves: list[tuple[int, Rect]] = []

    def move_window(self, handle: int, rect: Rect) -> None:
        self.moves.append((handle, rect))


def _displays() -> list[DisplayInfo]:
    return [
        DisplayInfo("primary", Rect(0, 0, 1920, 1040), primary=True),
        DisplayInfo("external", Rect(1920, 0, 4480, 1440)),
    ]


def _window(
    handle: int = 10,
    *,
    process_id: int = 500,
    process_name: str = "editor.exe",
    class_name: str = "EditorWindow",
    rect: Rect | None = None,
) -> WindowInfo:
    return WindowInfo(
        handle=handle,
        process_id=process_id,
        process_name=process_name,
        title="Editor",
        class_name=class_name,
        rect=rect if rect is not None else Rect(100, 100, 1000, 800),
    )


def test_routes_eligible_windows_to_external_display() -> None:
    adapter = FakeAdapter()
    router = MonitorRouter(adapter, jarvis_process_id=99)

    moved = router.route_existing(_displays(), [_window()])

    assert moved == [10]
    handle, target = adapter.moves[0]
    assert handle == 10
    assert _displays()[1].work_area.contains(target.center)


def test_never_routes_jarvis_explorer_or_shell_windows() -> None:
    adapter = FakeAdapter()
    router = MonitorRouter(adapter, jarvis_process_id=99)
    windows = [
        _window(1, process_id=99),
        _window(2, process_name="explorer.exe"),
        _window(3, class_name="Shell_TrayWnd"),
        _window(4, process_name=""),
    ]

    assert router.route_existing(_displays(), windows) == []
    assert adapter.moves == []


def test_external_disconnect_recovers_window_to_primary() -> None:
    adapter = FakeAdapter()
    router = MonitorRouter(adapter, jarvis_process_id=99)
    original = _window()
    router.route_existing(_displays(), [original])
    target = adapter.moves[-1][1]
    moved_window = _window(rect=target)

    recovered = router.recover_disconnected([_displays()[0]], [moved_window])

    assert recovered == [10]
    assert adapter.moves[-1] == (10, Rect(100, 100, 1000, 800))


def test_single_monitor_is_a_noop() -> None:
    adapter = FakeAdapter()
    router = MonitorRouter(adapter, jarvis_process_id=99)

    assert router.route_existing([_displays()[0]], [_window()]) == []
    assert adapter.moves == []


def test_configured_panel_identity_survives_display_order_changes() -> None:
    adapter = FakeAdapter()
    displays = [
        DisplayInfo("external", Rect(0, 0, 2560, 1440), primary=True),
        DisplayInfo("built-in", Rect(2560, 0, 4480, 1080)),
    ]
    router = MonitorRouter(
        adapter,
        jarvis_process_id=99,
        primary_display_id="built-in",
    )

    assert router.primary(displays).id == "built-in"
    assert router.secondary(displays).id == "external"


def test_missing_configured_panel_fails_closed() -> None:
    adapter = FakeAdapter()
    router = MonitorRouter(
        adapter,
        jarvis_process_id=99,
        primary_display_id="built-in",
    )

    assert router.primary(_displays()) is None
    assert router.secondary(_displays()).id == "external"
    assert router.route_existing(_displays(), [_window()]) == []
    assert adapter.moves == []


def test_recovery_ignores_a_reused_window_handle() -> None:
    adapter = FakeAdapter()
    router = MonitorRouter(adapter, jarvis_process_id=99)
    router.route_existing(_displays(), [_window(process_id=500)])

    recovered = router.recover_disconnected(
        [_displays()[0]],
        [_window(process_id=700)],
    )

    assert recovered == []
    assert len(adapter.moves) == 1


def test_tiny_hotplug_target_keeps_recovery_rectangle_inside_bounds() -> None:
    adapter = FakeAdapter()
    router = MonitorRouter(adapter, jarvis_process_id=99)
    router.route_existing(_displays(), [_window()])
    tiny = DisplayInfo("primary", Rect(0, 0, 20, 10), primary=True)

    assert router.recover_disconnected([tiny], [_window()]) == [10]
    recovered = adapter.moves[-1][1]
    assert recovered.left >= tiny.work_area.left
    assert recovered.top >= tiny.work_area.top
    assert recovered.right <= tiny.work_area.right
    assert recovered.bottom <= tiny.work_area.bottom

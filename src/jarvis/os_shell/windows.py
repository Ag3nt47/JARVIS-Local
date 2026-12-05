"""Minimal Windows-native shell adapter.

Importing this module is side-effect free. Callers must pass taskbar visibility
changes through :mod:`jarvis.os_shell.guardrails`.
"""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes

from .monitors import DisplayInfo, Rect, WindowInfo


SW_HIDE = 0
SW_SHOW = 5
SWP_NOACTIVATE = 0x0010
SWP_NOZORDER = 0x0004
MONITORINFOF_PRIMARY = 0x00000001
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000


class WindowsShellUnavailable(RuntimeError):
    pass


class _MonitorInfo(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("rcMonitor", wintypes.RECT),
        ("rcWork", wintypes.RECT),
        ("dwFlags", wintypes.DWORD),
        ("szDevice", wintypes.WCHAR * 32),
    ]


def _user32():
    if os.name != "nt":
        raise WindowsShellUnavailable("Windows shell controls are available only on Windows")
    return ctypes.windll.user32


def _process_name(process_id: int) -> str:
    if process_id <= 0:
        return ""
    kernel32 = ctypes.windll.kernel32
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    )
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.CloseHandle.restype = wintypes.BOOL
    process = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, process_id)
    if not process:
        return ""
    try:
        size = wintypes.DWORD(32768)
        path = ctypes.create_unicode_buffer(size.value)
        if not kernel32.QueryFullProcessImageNameW(process, 0, path, ctypes.byref(size)):
            return ""
        return os.path.basename(path.value)
    finally:
        kernel32.CloseHandle(process)


class WindowsShellAdapter:
    def enumerate_displays(self) -> list[DisplayInfo]:
        user32 = _user32()
        displays: list[DisplayInfo] = []
        callback_type = ctypes.WINFUNCTYPE(
            wintypes.BOOL,
            wintypes.HMONITOR,
            wintypes.HDC,
            ctypes.POINTER(wintypes.RECT),
            wintypes.LPARAM,
        )
        user32.GetMonitorInfoW.argtypes = (
            wintypes.HMONITOR,
            ctypes.POINTER(_MonitorInfo),
        )
        user32.GetMonitorInfoW.restype = wintypes.BOOL
        user32.EnumDisplayMonitors.argtypes = (
            wintypes.HDC,
            ctypes.POINTER(wintypes.RECT),
            callback_type,
            wintypes.LPARAM,
        )
        user32.EnumDisplayMonitors.restype = wintypes.BOOL

        def callback(monitor, _dc, _rect, _data):
            info = _MonitorInfo(cbSize=ctypes.sizeof(_MonitorInfo))
            if user32.GetMonitorInfoW(monitor, ctypes.byref(info)):
                work = info.rcWork
                if work.right <= work.left or work.bottom <= work.top:
                    return True
                displays.append(
                    DisplayInfo(
                        id=info.szDevice,
                        work_area=Rect(work.left, work.top, work.right, work.bottom),
                        primary=bool(info.dwFlags & MONITORINFOF_PRIMARY),
                    )
                )
            return True

        if not user32.EnumDisplayMonitors(None, None, callback_type(callback), 0):
            raise OSError("Windows display enumeration failed")
        return displays

    def enumerate_windows(self) -> list[WindowInfo]:
        user32 = _user32()
        windows: list[WindowInfo] = []
        callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        user32.IsWindowVisible.argtypes = (wintypes.HWND,)
        user32.IsWindowVisible.restype = wintypes.BOOL
        user32.GetWindowTextLengthW.argtypes = (wintypes.HWND,)
        user32.GetWindowTextLengthW.restype = ctypes.c_int
        user32.GetWindowTextW.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
        user32.GetWindowTextW.restype = ctypes.c_int
        user32.GetClassNameW.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
        user32.GetClassNameW.restype = ctypes.c_int
        user32.GetWindowRect.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.RECT))
        user32.GetWindowRect.restype = wintypes.BOOL
        user32.GetWindowThreadProcessId.argtypes = (
            wintypes.HWND,
            ctypes.POINTER(wintypes.DWORD),
        )
        user32.GetWindowThreadProcessId.restype = wintypes.DWORD
        user32.IsIconic.argtypes = (wintypes.HWND,)
        user32.IsIconic.restype = wintypes.BOOL
        user32.EnumWindows.argtypes = (callback_type, wintypes.LPARAM)
        user32.EnumWindows.restype = wintypes.BOOL

        def callback(hwnd, _data):
            if not user32.IsWindowVisible(hwnd):
                return True
            title_length = user32.GetWindowTextLengthW(hwnd)
            if title_length <= 0:
                return True
            title = ctypes.create_unicode_buffer(min(title_length + 1, 2049))
            class_name = ctypes.create_unicode_buffer(257)
            rect = wintypes.RECT()
            process_id = wintypes.DWORD()
            if not user32.GetWindowTextW(hwnd, title, len(title)):
                return True
            if not user32.GetClassNameW(hwnd, class_name, len(class_name)):
                return True
            if not user32.GetWindowRect(hwnd, ctypes.byref(rect)):
                return True
            if rect.right <= rect.left or rect.bottom <= rect.top:
                return True
            if not user32.GetWindowThreadProcessId(hwnd, ctypes.byref(process_id)):
                return True
            windows.append(
                WindowInfo(
                    handle=int(hwnd),
                    process_id=int(process_id.value),
                    process_name=_process_name(int(process_id.value)),
                    title=title.value,
                    class_name=class_name.value,
                    rect=Rect(rect.left, rect.top, rect.right, rect.bottom),
                    visible=True,
                    minimized=bool(user32.IsIconic(hwnd)),
                )
            )
            return True

        if not user32.EnumWindows(callback_type(callback), 0):
            raise OSError("Windows window enumeration failed")
        return windows

    def move_window(self, handle: int, rect: Rect) -> None:
        user32 = _user32()
        user32.SetWindowPos.argtypes = (
            wintypes.HWND,
            wintypes.HWND,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.UINT,
        )
        user32.SetWindowPos.restype = wintypes.BOOL
        if not user32.SetWindowPos(
            handle,
            None,
            rect.left,
            rect.top,
            rect.width,
            rect.height,
            SWP_NOACTIVATE | SWP_NOZORDER,
        ):
            raise OSError("Windows rejected the window move")

    def set_primary_taskbar_visible(self, visible: bool) -> None:
        user32 = _user32()
        user32.FindWindowW.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR)
        user32.FindWindowW.restype = wintypes.HWND
        user32.ShowWindow.argtypes = (wintypes.HWND, ctypes.c_int)
        user32.ShowWindow.restype = wintypes.BOOL
        taskbar = user32.FindWindowW("Shell_TrayWnd", None)
        if not taskbar:
            raise OSError("Primary Windows taskbar was not found")
        user32.ShowWindow(taskbar, SW_SHOW if visible else SW_HIDE)

    def restore_primary_taskbar(self) -> None:
        self.set_primary_taskbar_visible(True)

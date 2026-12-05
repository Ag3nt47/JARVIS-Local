from __future__ import annotations

import os

import pytest

from jarvis.os_shell.windows import WindowsShellAdapter, WindowsShellUnavailable


@pytest.mark.skipif(os.name == "nt", reason="non-Windows import safety check")
def test_windows_adapter_has_no_import_side_effect_and_fails_closed() -> None:
    adapter = WindowsShellAdapter()

    with pytest.raises(WindowsShellUnavailable):
        adapter.enumerate_displays()
    with pytest.raises(WindowsShellUnavailable):
        adapter.set_primary_taskbar_visible(False)

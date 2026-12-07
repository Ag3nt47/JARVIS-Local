from __future__ import annotations

import runpy
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace


def test_jarvis_spec_bundles_jarvis_local_metadata(monkeypatch) -> None:
    root = Path(__file__).resolve().parents[1]
    spec_path = root / "desktop" / "JARVIS.spec"

    collected_packages: list[str] = []
    copied_metadata: list[str] = []
    analysis_calls: list[dict[str, object]] = []
    collect_calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def fake_collect_all(package: str):
        collected_packages.append(package)
        return ([(f"{package}-data", package)], [], [])

    def fake_copy_metadata(package: str):
        copied_metadata.append(package)
        return [(f"/tmp/{package}.dist-info", "jarvis_local-0.4.0.dist-info")]

    def fake_analysis(scripts, **kwargs):
        analysis_calls.append({"scripts": scripts, **kwargs})
        return SimpleNamespace(
            scripts=scripts,
            pure=[],
            binaries=kwargs["binaries"],
            datas=kwargs["datas"],
        )

    pyinstaller_pkg = ModuleType("PyInstaller")
    utils_pkg = ModuleType("PyInstaller.utils")
    hooks_mod = ModuleType("PyInstaller.utils.hooks")
    hooks_mod.collect_all = fake_collect_all
    hooks_mod.copy_metadata = fake_copy_metadata
    monkeypatch.setitem(sys.modules, "PyInstaller", pyinstaller_pkg)
    monkeypatch.setitem(sys.modules, "PyInstaller.utils", utils_pkg)
    monkeypatch.setitem(sys.modules, "PyInstaller.utils.hooks", hooks_mod)

    namespace = {
        "Analysis": fake_analysis,
        "PYZ": lambda pure: SimpleNamespace(pure=pure),
        "EXE": lambda *args, **kwargs: SimpleNamespace(args=args, kwargs=kwargs),
        "COLLECT": lambda *args, **kwargs: (
            collect_calls.append((args, kwargs)) or SimpleNamespace(args=args, kwargs=kwargs)
        ),
    }
    runpy.run_path(str(spec_path), init_globals=namespace)

    assert collected_packages == ["webview", "pywinauto"]
    assert copied_metadata == ["jarvis-local"]
    assert len(analysis_calls) == 1
    assert (
        "/tmp/jarvis-local.dist-info",
        "jarvis_local-0.4.0.dist-info",
    ) in analysis_calls[0]["datas"]
    assert len(collect_calls) == 1
    assert collect_calls[0][1]["name"] == "JARVIS"


def test_build_desktop_script_checks_bundled_dist_info() -> None:
    root = Path(__file__).resolve().parents[1]
    script = (root / "scripts" / "build_desktop.ps1").read_text(encoding="utf-8")

    assert 'pip install -e "${repoRoot}[desktop]"' in script
    assert "PyInstaller --noconfirm --clean desktop/JARVIS.spec" in script
    assert "jarvis_local-*.dist-info" in script
    assert "jarvis-local-*.dist-info" in script
    assert '"METADATA"' in script

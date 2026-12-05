from __future__ import annotations

import json
from pathlib import Path

import pytest

from jarvis.os_shell.config import ShellConfigError, load_shell_config


def _write(path: Path, payload: dict[str, object]) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_shipped_shell_config_is_disabled_and_has_no_workers() -> None:
    config = load_shell_config(Path(__file__).parents[1] / "config" / "os_shell.json")

    assert config.enabled is False
    assert config.workers == ()
    assert config.monitors.hide_primary_taskbar is False
    assert config.monitors.route_existing_windows is False
    assert config.monitors.primary_display_id is None
    assert config.supervisor.heartbeat_seconds == 2


def test_config_resolves_heartbeat_only_inside_data_root(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "shell.json",
        {
            "enabled": True,
            "data_root": "state",
            "workers": [
                {
                    "name": "voice",
                    "command": ["python", "-m", "jarvis.voice"],
                    "heartbeat_file": "heartbeats/voice.json",
                }
            ],
        },
    )

    config = load_shell_config(path)

    assert config.workers[0].heartbeat_file == (tmp_path / "state/heartbeats/voice.json").resolve()

    _write(
        path,
        {
            "enabled": True,
            "data_root": "state",
            "workers": [
                {
                    "name": "voice",
                    "command": ["python"],
                    "heartbeat_file": "../outside.json",
                }
            ],
        },
    )
    with pytest.raises(ShellConfigError, match="stay inside data_root"):
        load_shell_config(path)


@pytest.mark.parametrize(
    "payload, message",
    [
        ({"enabled": True, "mystery": True}, "unknown keys"),
        ({"enabled": "yes"}, "enabled must be true or false"),
        (
            {"supervisor": {"heartbeat_seconds": 0}},
            "heartbeat_seconds must be at least",
        ),
        (
            {"monitors": {"primary_display_id": ""}},
            "primary_display_id must be null or a non-empty string",
        ),
        (
            {
                "workers": [
                    {"name": "same", "command": ["python"]},
                    {"name": "SAME", "command": ["python"]},
                ]
            },
            "worker names must be unique",
        ),
    ],
)
def test_config_rejects_ambiguous_or_unknown_values(
    tmp_path: Path, payload: dict[str, object], message: str
) -> None:
    with pytest.raises(ShellConfigError, match=message):
        load_shell_config(_write(tmp_path / "shell.json", payload))

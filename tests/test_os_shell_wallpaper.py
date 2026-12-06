from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from jarvis.os_shell.fullscreen import FullscreenGate, NotificationState
from jarvis.os_shell.wallpaper import BeltConfig, BeltMode, WallpaperBelt

CLEAR = int(NotificationState.ACCEPTS_NOTIFICATIONS)
BUSY = int(NotificationState.BUSY)


class FakePlayer:
    def __init__(self, *, hang: bool = False) -> None:
        self.code: int | None = None
        self.hang = hang
        self.terminated = False
        self.killed = False
        self.survive_kill = False
        self.terminate_error: Exception | None = None
        self.kill_error: Exception | None = None

    def poll(self) -> int | None:
        return self.code

    def terminate(self) -> None:
        if self.terminate_error is not None:
            raise self.terminate_error
        self.terminated = True
        if not self.hang:
            self.code = 0

    def kill(self) -> None:
        if self.kill_error is not None:
            raise self.kill_error
        self.killed = True
        if not self.survive_kill:
            self.code = -9

    def wait(self, timeout: float | None = None) -> int:
        if self.code is None:
            raise subprocess.TimeoutExpired("mpv", timeout or 0)
        return self.code


class Harness:
    def __init__(self, tmp_path: Path, **overrides: object) -> None:
        self.state = {"value": CLEAR}
        self.calls: list[list[str]] = []
        self.players: list[FakePlayer] = []
        self.fail_launch = False
        self.hang = False
        clip = tmp_path / "aerial.mp4"
        clip.write_bytes(b"x")
        image = tmp_path / "still.png"
        image.write_bytes(b"x")
        settings: dict[str, object] = {
            "enabled": True,
            "clips": (clip,),
            "still_image": image,
            "max_restarts": 2,
        }
        settings.update(overrides)
        self.mpv: str | None = "C:/tools/mpv.exe"
        gate = FullscreenGate(lambda: self.state["value"])
        self.belt = WallpaperBelt(
            BeltConfig(**settings),  # type: ignore[arg-type]
            gate,
            launcher=self.launch,
            which=lambda _name: self.mpv,
        )

    def launch(self, arguments: list[str]) -> FakePlayer:
        if self.fail_launch:
            raise FileNotFoundError(arguments[0])
        self.calls.append(arguments)
        player = FakePlayer(hang=self.hang)
        self.players.append(player)
        return player


def test_disabled_belt_never_launches(tmp_path: Path) -> None:
    h = Harness(tmp_path, enabled=False)
    assert h.belt.tick().mode is BeltMode.OFF
    assert h.calls == []


def test_missing_mpv_falls_back_to_still_image(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.mpv = None
    status = h.belt.tick()
    assert status.mode is BeltMode.STILL
    assert status.image is not None
    assert "not installed" in status.reason


def test_missing_mpv_and_image_shows_nothing_and_says_why(tmp_path: Path) -> None:
    h = Harness(tmp_path, still_image=None)
    h.mpv = None
    status = h.belt.tick()
    assert status.mode is BeltMode.NONE
    assert "no still image" in status.reason


def test_plays_only_existing_local_videos_after_option_terminator(tmp_path: Path) -> None:
    dash = tmp_path / "-evil.mp4"
    dash.write_bytes(b"x")
    text = tmp_path / "notes.txt"
    text.write_bytes(b"x")
    h = Harness(
        tmp_path,
        clips=(tmp_path / "aerial.mp4", dash, text, tmp_path / "missing.mp4"),
    )
    assert h.belt.tick().mode is BeltMode.VIDEO
    arguments = h.calls[0]
    for option in ("--no-config", "--no-ytdl", "--no-audio", "--no-input-default-bindings"):
        assert option in arguments
    files = arguments[arguments.index("--") + 1 :]
    assert [Path(item).name for item in files] == ["aerial.mp4", "-evil.mp4"]


def test_fullscreen_stops_playback_and_resumes_after_settling(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    assert h.belt.tick().mode is BeltMode.VIDEO
    h.state["value"] = BUSY
    assert h.belt.tick().mode is BeltMode.PAUSED
    assert h.players[0].terminated is True
    h.state["value"] = CLEAR
    assert h.belt.tick().mode is BeltMode.PAUSED
    assert h.belt.tick().mode is BeltMode.VIDEO
    assert len(h.calls) == 2


def test_probe_failure_keeps_belt_paused(tmp_path: Path) -> None:
    h = Harness(tmp_path)

    def broken() -> int:
        raise OSError("denied")

    h.belt._gate = FullscreenGate(broken)
    assert h.belt.tick().mode is BeltMode.PAUSED
    assert h.calls == []


def test_repeated_crashes_give_up_to_still_image(tmp_path: Path) -> None:
    h = Harness(tmp_path, max_restarts=2)
    assert h.belt.tick().mode is BeltMode.VIDEO
    for _ in range(2):
        h.players[-1].code = 1
        assert h.belt.tick().mode is BeltMode.VIDEO
    h.players[-1].code = 1
    status = h.belt.tick()
    assert status.mode is BeltMode.STILL
    assert "3 times" in status.reason
    assert h.belt.tick().mode is BeltMode.STILL
    assert len(h.calls) == 3
    h.belt.reset()
    assert h.belt.tick().mode is BeltMode.VIDEO


def test_launch_error_falls_back_without_raising(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.fail_launch = True
    status = h.belt.tick()
    assert status.mode is BeltMode.STILL
    assert "FileNotFoundError" in status.reason


def test_hung_player_is_killed_on_stop(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.hang = True
    h.belt.tick()
    assert h.belt.stop().mode is BeltMode.OFF
    assert h.players[0].terminated is True
    assert h.players[0].killed is True


def test_negative_restart_limit_is_rejected() -> None:
    with pytest.raises(ValueError):
        BeltConfig(max_restarts=-1)


def test_termination_failure_keeps_handle_and_blocks_relaunch(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    assert h.belt.tick().mode is BeltMode.VIDEO
    player = h.players[0]
    player.terminate_error = OSError("denied")
    player.kill_error = OSError("denied")
    h.state["value"] = BUSY
    assert h.belt.tick().mode is BeltMode.BLOCKED
    h.state["value"] = CLEAR
    for _ in range(3):
        assert h.belt.tick().mode is BeltMode.BLOCKED
    assert len(h.calls) == 1
    player.terminate_error = None
    player.kill_error = None
    player.code = 0
    assert h.belt.tick().mode is BeltMode.PAUSED
    assert h.belt.tick().mode is BeltMode.VIDEO
    assert len(h.calls) == 2


def test_player_alive_after_kill_is_not_forgotten(tmp_path: Path) -> None:
    h = Harness(tmp_path)
    h.hang = True
    h.belt.tick()
    player = h.players[0]
    player.survive_kill = True
    assert h.belt.stop().mode is BeltMode.BLOCKED
    assert player.terminated is True
    assert player.killed is True
    assert h.belt.tick().mode is BeltMode.BLOCKED
    assert len(h.calls) == 1
    player.survive_kill = False
    assert h.belt.stop().mode is BeltMode.OFF

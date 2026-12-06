"""Optional mpv wallpaper belt with a still-image fallback.

The belt is off by default. mpv is never required: when it is missing, fails to
start, or keeps exiting, the belt falls back to a still image. Fullscreen games,
video, and presentations stop playback through the fail-closed FullscreenGate.
The mpv flags limit what mpv does; they are not process isolation. The belt
keeps its handle on mpv until exit is confirmed and never starts a second copy
while an earlier one may still be running.
"""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Protocol

from .fullscreen import FullscreenGate

VIDEO_SUFFIXES = frozenset({".mp4", ".mkv", ".webm", ".mov"})
IMAGE_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".bmp", ".webp"})
STOP_TIMEOUT_SECONDS = 3.0


class BeltMode(str, Enum):
    OFF = "off"
    VIDEO = "video"
    STILL = "still"
    PAUSED = "paused"
    NONE = "none"
    BLOCKED = "blocked"


class Player(Protocol):
    def poll(self) -> int | None: ...

    def terminate(self) -> None: ...

    def kill(self) -> None: ...

    def wait(self, timeout: float | None = None) -> int: ...


Launcher = Callable[[list[str]], Player]
Which = Callable[[str], str | None]


def _popen(arguments: list[str]) -> Player:
    return subprocess.Popen(
        arguments,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def _exited(player: Player) -> bool:
    try:
        return player.poll() is not None
    except OSError:
        return False


@dataclass(frozen=True, slots=True)
class BeltConfig:
    enabled: bool = False
    clips: tuple[Path, ...] = ()
    still_image: Path | None = None
    mpv_path: Path | None = None
    max_restarts: int = 3

    def __post_init__(self) -> None:
        if self.max_restarts < 0:
            raise ValueError("max_restarts must not be negative")


@dataclass(frozen=True, slots=True)
class BeltStatus:
    mode: BeltMode
    reason: str
    image: Path | None = None


class WallpaperBelt:
    """Drive one mpv process from periodic ticks; never raises on mpv failure."""

    def __init__(
        self,
        config: BeltConfig,
        gate: FullscreenGate,
        *,
        launcher: Launcher = _popen,
        which: Which = shutil.which,
        window_id: int | None = None,
    ) -> None:
        self._config = config
        self._gate = gate
        self._launcher = launcher
        self._which = which
        self._window_id = window_id
        self._player: Player | None = None
        self._stop_failed = False
        self._restarts = 0
        self._status = BeltStatus(BeltMode.OFF, "Wallpaper belt is off")

    @property
    def status(self) -> BeltStatus:
        return self._status

    def _set(self, mode: BeltMode, reason: str, image: Path | None = None) -> BeltStatus:
        self._status = BeltStatus(mode, reason, image)
        return self._status

    def _blocked(self) -> BeltStatus:
        return self._set(BeltMode.BLOCKED, "mpv did not exit when asked; not starting another copy")

    def _mpv(self) -> str | None:
        configured = self._config.mpv_path
        if configured is not None:
            return str(configured) if configured.is_file() else None
        return self._which("mpv")

    def _clips(self) -> list[Path]:
        return [
            clip
            for clip in self._config.clips
            if clip.suffix.lower() in VIDEO_SUFFIXES and clip.is_file()
        ]

    def _arguments(self, mpv: str, clips: Sequence[Path]) -> list[str]:
        arguments = [
            mpv,
            "--no-config",
            "--no-terminal",
            "--really-quiet",
            "--no-ytdl",
            "--no-audio",
            "--no-osc",
            "--no-input-default-bindings",
            "--loop-playlist=inf",
            "--hwdec=auto-safe",
        ]
        if self._window_id is not None:
            arguments.append(f"--wid={int(self._window_id)}")
        arguments.append("--")
        arguments.extend(str(clip.resolve()) for clip in clips)
        return arguments

    def _stop_player(self) -> bool:
        """Stop mpv. Return True only once no player can still be running."""
        player = self._player
        if player is None:
            self._stop_failed = False
            return True
        if not _exited(player):
            try:
                player.terminate()
                player.wait(timeout=STOP_TIMEOUT_SECONDS)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    player.kill()
                    player.wait(timeout=STOP_TIMEOUT_SECONDS)
                except (OSError, subprocess.TimeoutExpired):
                    pass
        if not _exited(player):
            self._stop_failed = True
            return False
        self._player = None
        self._stop_failed = False
        return True

    def _still(self, reason: str) -> BeltStatus:
        if not self._stop_player():
            return self._blocked()
        image = self._config.still_image
        if image is not None and image.suffix.lower() in IMAGE_SUFFIXES and image.is_file():
            return self._set(BeltMode.STILL, reason, image)
        return self._set(BeltMode.NONE, f"{reason}; no still image is configured")

    def reset(self) -> None:
        """Forget earlier mpv failures, for example after the settings change."""
        self._restarts = 0

    def stop(self) -> BeltStatus:
        if not self._stop_player():
            return self._blocked()
        return self._set(BeltMode.OFF, "Wallpaper belt stopped")

    def tick(self) -> BeltStatus:
        if self._stop_failed and not self._stop_player():
            return self._blocked()
        if not self._config.enabled:
            if not self._stop_player():
                return self._blocked()
            return self._set(BeltMode.OFF, "Wallpaper belt is off")
        decision = self._gate.sample()
        if decision.paused:
            if not self._stop_player():
                return self._blocked()
            return self._set(BeltMode.PAUSED, decision.reason)
        if self._player is not None:
            if not _exited(self._player):
                return self._status
            self._player = None
            self._restarts += 1
        if self._restarts > self._config.max_restarts:
            return self._still(f"mpv stopped {self._restarts} times; showing the still image")
        mpv = self._mpv()
        if mpv is None:
            return self._still("mpv is not installed")
        clips = self._clips()
        if not clips:
            return self._still("No playable local clips")
        try:
            self._player = self._launcher(self._arguments(mpv, clips))
        except OSError as exc:
            self._restarts += 1
            return self._still(f"mpv failed to start ({type(exc).__name__})")
        return self._set(BeltMode.VIDEO, f"Playing {len(clips)} clip(s)")

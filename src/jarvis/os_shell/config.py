"""Strict configuration for the opt-in JARVIS desktop shell."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class ShellConfigError(ValueError):
    """Raised before startup when shell configuration is unsafe or malformed."""


def _object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ShellConfigError(f"{label} must be a JSON object")
    return value


def _known(data: dict[str, Any], allowed: set[str], label: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ShellConfigError(f"{label} contains unknown keys: {', '.join(unknown)}")


def _positive_number(value: Any, label: str, *, minimum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ShellConfigError(f"{label} must be a number")
    number = float(value)
    if number < minimum:
        raise ShellConfigError(f"{label} must be at least {minimum:g}")
    return number


def _non_negative_integer(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ShellConfigError(f"{label} must be a non-negative integer")
    return value


@dataclass(frozen=True, slots=True)
class SupervisorSettings:
    heartbeat_seconds: float = 2.0
    heartbeat_timeout_seconds: float = 8.0
    restart_window_seconds: float = 60.0
    max_restarts: int = 3
    shutdown_timeout_seconds: float = 5.0

    @classmethod
    def parse(cls, raw: Any) -> SupervisorSettings:
        data = _object(raw, "supervisor")
        _known(
            data,
            {
                "heartbeat_seconds",
                "heartbeat_timeout_seconds",
                "restart_window_seconds",
                "max_restarts",
                "shutdown_timeout_seconds",
            },
            "supervisor",
        )
        heartbeat = _positive_number(
            data.get("heartbeat_seconds", 2.0), "supervisor.heartbeat_seconds", minimum=0.25
        )
        timeout = _positive_number(
            data.get("heartbeat_timeout_seconds", 8.0),
            "supervisor.heartbeat_timeout_seconds",
            minimum=heartbeat,
        )
        return cls(
            heartbeat_seconds=heartbeat,
            heartbeat_timeout_seconds=timeout,
            restart_window_seconds=_positive_number(
                data.get("restart_window_seconds", 60.0),
                "supervisor.restart_window_seconds",
                minimum=1.0,
            ),
            max_restarts=_non_negative_integer(
                data.get("max_restarts", 3), "supervisor.max_restarts"
            ),
            shutdown_timeout_seconds=_positive_number(
                data.get("shutdown_timeout_seconds", 5.0),
                "supervisor.shutdown_timeout_seconds",
                minimum=0.1,
            ),
        )


@dataclass(frozen=True, slots=True)
class MonitorSettings:
    primary_display_id: str | None = None
    route_existing_windows: bool = False
    hide_primary_taskbar: bool = False
    excluded_processes: tuple[str, ...] = ("explorer.exe", "jarvis.exe")

    @classmethod
    def parse(cls, raw: Any) -> MonitorSettings:
        data = _object(raw, "monitors")
        _known(
            data,
            {
                "primary_display_id",
                "route_existing_windows",
                "hide_primary_taskbar",
                "excluded_processes",
            },
            "monitors",
        )
        primary_display_id = data.get("primary_display_id")
        if primary_display_id is not None and (
            not isinstance(primary_display_id, str) or not primary_display_id.strip()
        ):
            raise ShellConfigError(
                "monitors.primary_display_id must be null or a non-empty string"
            )
        excluded = data.get("excluded_processes", ["explorer.exe", "jarvis.exe"])
        if not isinstance(excluded, list) or not all(
            isinstance(item, str) and item.strip() for item in excluded
        ):
            raise ShellConfigError("monitors.excluded_processes must be non-empty strings")
        for name in ("route_existing_windows", "hide_primary_taskbar"):
            if not isinstance(data.get(name, False), bool):
                raise ShellConfigError(f"monitors.{name} must be true or false")
        return cls(
            primary_display_id=(
                primary_display_id.strip() if isinstance(primary_display_id, str) else None
            ),
            route_existing_windows=data.get("route_existing_windows", False),
            hide_primary_taskbar=data.get("hide_primary_taskbar", False),
            excluded_processes=tuple(item.casefold() for item in excluded),
        )


@dataclass(frozen=True, slots=True)
class WorkerSettings:
    name: str
    command: tuple[str, ...]
    heartbeat_file: Path | None = None
    enabled: bool = True

    @classmethod
    def parse(cls, raw: Any, *, data_root: Path) -> WorkerSettings:
        data = _object(raw, "worker")
        _known(data, {"name", "command", "heartbeat_file", "enabled"}, "worker")
        name = data.get("name")
        command = data.get("command")
        enabled = data.get("enabled", True)
        if not isinstance(name, str) or not name.strip() or len(name) > 80:
            raise ShellConfigError("worker.name must be 1-80 characters")
        if (
            not isinstance(command, list)
            or not command
            or len(command) > 32
            or not all(isinstance(part, str) and part and len(part) <= 4096 for part in command)
        ):
            raise ShellConfigError("worker.command must contain 1-32 non-empty arguments")
        if not isinstance(enabled, bool):
            raise ShellConfigError("worker.enabled must be true or false")
        heartbeat_raw = data.get("heartbeat_file")
        heartbeat: Path | None = None
        if heartbeat_raw is not None:
            if not isinstance(heartbeat_raw, str) or not heartbeat_raw.strip():
                raise ShellConfigError("worker.heartbeat_file must be a non-empty path")
            heartbeat = Path(heartbeat_raw)
            if not heartbeat.is_absolute():
                heartbeat = data_root / heartbeat
            heartbeat = heartbeat.resolve()
            if heartbeat != data_root and not heartbeat.is_relative_to(data_root):
                raise ShellConfigError("worker.heartbeat_file must stay inside data_root")
        return cls(
            name=name.strip(),
            command=tuple(command),
            heartbeat_file=heartbeat,
            enabled=enabled,
        )


@dataclass(frozen=True, slots=True)
class ShellConfig:
    enabled: bool = False
    data_root: Path = field(default_factory=lambda: Path("data/os_shell").resolve())
    supervisor: SupervisorSettings = field(default_factory=SupervisorSettings)
    monitors: MonitorSettings = field(default_factory=MonitorSettings)
    workers: tuple[WorkerSettings, ...] = ()


def load_shell_config(path: str | Path) -> ShellConfig:
    """Load strict JSON without applying any native effect."""

    source = Path(path).expanduser().resolve()
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ShellConfigError(f"Shell config not found: {source}") from None
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ShellConfigError(f"Shell config could not be read: {exc}") from exc
    data = _object(raw, "shell config")
    _known(data, {"enabled", "data_root", "supervisor", "monitors", "workers"}, "shell config")
    enabled = data.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ShellConfigError("enabled must be true or false")
    root_raw = data.get("data_root", "../data/os_shell")
    if not isinstance(root_raw, str) or not root_raw.strip():
        raise ShellConfigError("data_root must be a non-empty path")
    data_root = Path(root_raw).expanduser()
    if not data_root.is_absolute():
        data_root = source.parent / data_root
    data_root = data_root.resolve()
    workers_raw = data.get("workers", [])
    if not isinstance(workers_raw, list):
        raise ShellConfigError("workers must be a JSON array")
    workers = tuple(WorkerSettings.parse(item, data_root=data_root) for item in workers_raw)
    names = [worker.name.casefold() for worker in workers]
    if len(names) != len(set(names)):
        raise ShellConfigError("worker names must be unique")
    return ShellConfig(
        enabled=enabled,
        data_root=data_root,
        supervisor=SupervisorSettings.parse(data.get("supervisor", {})),
        monitors=MonitorSettings.parse(data.get("monitors", {})),
        workers=workers,
    )

"""Opt-in local voice pipeline and hardware sensor privacy controls.

Provides wake-word gating, deterministic voice-activity detection (VAD),
reference-aware echo rejection, barge-in interruption, bounded volatile audio
buffers, local STT/TTS adapter contracts, and per-sensor software kill switches
with guaranteed handle release and leak-free cleanup.

Importing this module opens no audio or camera devices and spawns no workers.
"""

from __future__ import annotations

import asyncio
import functools
import importlib.util
import io
import itertools
import json
import logging
import math
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import wave
from collections import deque
from collections.abc import AsyncIterator, Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol, Self, TypeGuard

from ..audit import AuditLog
from ..privacy import redact_sensitive_text

_LOGGER = logging.getLogger(__name__)


class VoicePrivacyError(RuntimeError):
    """Base error for local voice and sensor privacy failures."""


class SensorKilledError(VoicePrivacyError):
    """Raised when a sensor is blocked by its privacy kill switch."""


class VoiceAdapterUnavailableError(VoicePrivacyError):
    """Raised when local STT or TTS execution is requested without an available adapter."""


class SensorKind(StrEnum):
    MICROPHONE = "microphone"
    CAMERA = "camera"
    SPEAKER = "speaker"


class VoiceState(StrEnum):
    IDLE = "idle"
    LISTENING = "listening"
    CAPTURING_SPEECH = "capturing_speech"
    TRANSCRIBING = "transcribing"
    SPEAKING = "speaking"
    BARGE_IN = "barge_in"
    KILLED = "killed"
    CLOSED = "closed"


def _require_positive_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{label} must be an integer")
    if value <= 0:
        raise ValueError(f"{label} must be positive")
    return value


def _require_positive_float(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{label} must be numeric")
    number = float(value)
    if not math.isfinite(number) or number <= 0.0:
        raise ValueError(f"{label} must be a finite positive number")
    return number


def _require_non_negative_float(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{label} must be numeric")
    number = float(value)
    if not math.isfinite(number) or number < 0.0:
        raise ValueError(f"{label} must be finite and non-negative")
    return number


def _wipe_bytearray(buffer: bytearray) -> None:
    """Zero volatile audio bytes before clearing the buffer."""
    if buffer:
        buffer[:] = b"\x00" * len(buffer)
    buffer.clear()


def _pcm16_samples(frame: bytes | bytearray | memoryview) -> tuple[int, ...]:
    if not isinstance(frame, (bytes, bytearray, memoryview)):
        raise TypeError("PCM16 frame must be bytes-like")
    raw = memoryview(frame)
    if len(raw) == 0 or len(raw) % 2 != 0:
        raise ValueError("PCM16 frame must contain a non-empty even number of bytes")
    count = len(raw) // 2
    return struct.unpack(f"<{count}h", raw)


def pcm16_rms(frame: bytes | bytearray | memoryview) -> float:
    """Return normalized RMS amplitude in [0.0, 1.0] for little-endian PCM16 audio."""
    samples = _pcm16_samples(frame)
    mean_square = sum(sample * sample for sample in samples) / len(samples)
    return min(1.0, math.sqrt(mean_square) / 32768.0)


def pcm16_zcr(frame: bytes | bytearray | memoryview) -> float:
    """Return zero-crossing rate in [0.0, 1.0] for little-endian PCM16 audio."""
    samples = _pcm16_samples(frame)
    if len(samples) < 2:
        return 0.0
    crossings = sum(
        1 for prev, curr in itertools.pairwise(samples) if (prev < 0 <= curr) or (prev >= 0 > curr)
    )
    return crossings / (len(samples) - 1)


def _aligned_echo_metrics(
    mic_samples: tuple[int, ...],
    ref_samples: tuple[int, ...],
    *,
    max_lag_samples: int = 4,
) -> tuple[float, float, float]:
    """Return (best_abs_correlation, residual_rms, ref_rms) across small lag offsets."""
    n = min(len(mic_samples), len(ref_samples))
    if n == 0:
        return 0.0, 0.0, 0.0

    best_corr = 0.0
    best_residual = math.sqrt(sum(s * s for s in mic_samples[:n]) / n) / 32768.0
    best_ref_rms = math.sqrt(sum(s * s for s in ref_samples[:n]) / n) / 32768.0

    for lag in range(-max_lag_samples, max_lag_samples + 1):
        if lag >= 0:
            m_slice = mic_samples[lag:n]
            r_slice = ref_samples[: n - lag]
        else:
            offset = -lag
            m_slice = mic_samples[: n - offset]
            r_slice = ref_samples[offset:n]
        length = len(m_slice)
        if length < 4:
            continue
        sum_mm = sum(m * m for m in m_slice)
        sum_rr = sum(r * r for r in r_slice)
        if sum_mm == 0 or sum_rr == 0:
            continue
        sum_mr = sum(m * r for m, r in zip(m_slice, r_slice, strict=True))
        corr = abs(sum_mr) / math.sqrt(sum_mm * sum_rr)
        gain = sum_mr / sum_rr
        residual_sq = (
            sum((m - gain * r) ** 2 for m, r in zip(m_slice, r_slice, strict=True)) / length
        )
        residual_rms = min(1.0, math.sqrt(residual_sq) / 32768.0)
        ref_rms = min(1.0, math.sqrt(sum_rr / length) / 32768.0)
        if corr > best_corr:
            best_corr = corr
            best_residual = residual_rms
            best_ref_rms = ref_rms

    return best_corr, best_residual, best_ref_rms


@dataclass(frozen=True, slots=True)
class VoicePrivacyPolicy:
    """Bounded runtime policy for local wake-word, VAD, echo, barge-in, and buffers."""

    sample_rate_hz: int = 16_000
    frame_ms: int = 20
    wake_word_enabled: bool = False
    wake_phrases: tuple[str, ...] = ("hey jarvis", "jarvis")
    wake_cooldown_seconds: float = 1.5
    vad_rms_threshold: float = 0.025
    vad_start_frames: int = 2
    vad_hangover_frames: int = 8
    max_utterance_seconds: float = 15.0
    max_utterance_bytes: int = 480_000
    echo_rejection_enabled: bool = True
    echo_correlation_threshold: float = 0.65
    echo_barge_in_rms_ratio: float = 1.6
    echo_tail_seconds: float = 0.35
    max_reference_frames: int = 25
    allow_barge_in: bool = True
    barge_in_frames: int = 2
    redact_audit_transcripts: bool = True

    def __post_init__(self) -> None:
        _require_positive_int(self.sample_rate_hz, "sample_rate_hz")
        _require_positive_int(self.frame_ms, "frame_ms")
        if not isinstance(self.wake_word_enabled, bool):
            raise TypeError("wake_word_enabled must be bool")
        if isinstance(self.wake_phrases, str) or not isinstance(self.wake_phrases, tuple):
            raise TypeError("wake_phrases must be a tuple of strings")
        for phrase in self.wake_phrases:
            if not isinstance(phrase, str) or not phrase.strip():
                raise ValueError("wake_phrases entries must be non-empty strings")
        _require_non_negative_float(self.wake_cooldown_seconds, "wake_cooldown_seconds")
        vad = _require_positive_float(self.vad_rms_threshold, "vad_rms_threshold")
        if vad > 1.0:
            raise ValueError("vad_rms_threshold must be <= 1.0")
        _require_positive_int(self.vad_start_frames, "vad_start_frames")
        _require_positive_int(self.vad_hangover_frames, "vad_hangover_frames")
        _require_positive_float(self.max_utterance_seconds, "max_utterance_seconds")
        _require_positive_int(self.max_utterance_bytes, "max_utterance_bytes")
        corr = _require_positive_float(
            self.echo_correlation_threshold, "echo_correlation_threshold"
        )
        if corr > 1.0:
            raise ValueError("echo_correlation_threshold must be <= 1.0")
        _require_positive_float(self.echo_barge_in_rms_ratio, "echo_barge_in_rms_ratio")
        _require_non_negative_float(self.echo_tail_seconds, "echo_tail_seconds")
        _require_positive_int(self.max_reference_frames, "max_reference_frames")
        _require_positive_int(self.barge_in_frames, "barge_in_frames")
        for flag_name in (
            "echo_rejection_enabled",
            "allow_barge_in",
            "redact_audit_transcripts",
        ):
            if not isinstance(getattr(self, flag_name), bool):
                raise TypeError(f"{flag_name} must be bool")


class DeviceHandle(Protocol):
    """Abstract sensor handle owned and released by SensorPrivacyController."""

    def close(self) -> None: ...


@dataclass(slots=True)
class _TrackedHandle:
    handle_id: str
    sensor: SensorKind
    handle: DeviceHandle
    opened_by: str
    opened_at: float


@dataclass(slots=True)
class _SensorSwitchState:
    killed: bool = False
    reason: str | None = None
    updated_by: str = "system"
    updated_at: float = 0.0


class SensorPrivacyController:
    """Hardware-agnostic per-sensor software kill switches and handle lifecycle tracker."""

    def __init__(
        self,
        *,
        audit: AuditLog | None = None,
        clock: Callable[[], float] = time.monotonic,
        initial_killed: Iterable[SensorKind] = (),
    ) -> None:
        self._lock = threading.RLock()
        self._audit = audit
        self._clock = clock
        self._switches: dict[SensorKind, _SensorSwitchState] = {
            kind: _SensorSwitchState(updated_at=clock()) for kind in SensorKind
        }
        for kind in initial_killed:
            sensor = SensorKind(kind)
            self._switches[sensor].killed = True
            self._switches[sensor].reason = "initial_policy"
        self._handles: dict[str, _TrackedHandle] = {}
        self._failed_closes: dict[str, _TrackedHandle] = {}
        self._abort_callbacks: dict[SensorKind, dict[str, Callable[[], None]]] = {
            kind: {} for kind in SensorKind
        }
        self._closed = False

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _audit_event(
        self,
        actor: str,
        action: str,
        resource: str,
        details: dict[str, object] | None = None,
    ) -> None:
        if self._audit is not None:
            self._audit.append(actor, action, resource, details)

    def is_killed(self, sensor: SensorKind | str) -> bool:
        kind = SensorKind(sensor)
        with self._lock:
            return self._closed or self._switches[kind].killed

    def status(self) -> dict[str, object]:
        with self._lock:
            return {
                "closed": self._closed,
                "sensors": {
                    kind.value: {
                        "killed": state.killed,
                        "reason": state.reason,
                        "updated_by": state.updated_by,
                        "active_handles": sum(
                            1 for item in self._handles.values() if item.sensor is kind
                        ),
                    }
                    for kind, state in self._switches.items()
                },
                "active_handle_count": len(self._handles),
                "failed_close_count": len(self._failed_closes),
            }

    def active_handle_ids(self, sensor: SensorKind | str | None = None) -> tuple[str, ...]:
        kind = SensorKind(sensor) if sensor is not None else None
        with self._lock:
            return tuple(
                item.handle_id
                for item in self._handles.values()
                if kind is None or item.sensor is kind
            )

    def failed_close_ids(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._failed_closes.keys())

    def register_abort_callback(
        self, sensor: SensorKind | str, callback: Callable[[], None]
    ) -> str:
        kind = SensorKind(sensor)
        if not callable(callback):
            raise TypeError("callback must be callable")
        token = uuid.uuid4().hex
        with self._lock:
            if self._closed:
                raise VoicePrivacyError("SensorPrivacyController is closed")
            self._abort_callbacks[kind][token] = callback
            killed_now = self._switches[kind].killed
        if killed_now:
            callback()
        return token

    def unregister_abort_callback(self, sensor: SensorKind | str, token: str) -> bool:
        kind = SensorKind(sensor)
        with self._lock:
            return self._abort_callbacks[kind].pop(token, None) is not None

    def register_handle(
        self,
        sensor: SensorKind | str,
        handle: DeviceHandle,
        *,
        actor: str = "system",
    ) -> str:
        kind = SensorKind(sensor)
        if not hasattr(handle, "close") or not callable(handle.close):
            raise TypeError("Device handle must define a callable close() method")
        handle_id = uuid.uuid4().hex
        with self._lock:
            if self._closed or self._switches[kind].killed:
                killed_error = self._close_rejected_handle(handle, kind=kind, actor=actor)
                if killed_error is not None:
                    raise SensorKilledError(
                        f"{kind.value} sensor is killed (handle close failed: {killed_error})"
                    ) from killed_error
                raise SensorKilledError(f"{kind.value} sensor is killed")
            self._handles[handle_id] = _TrackedHandle(
                handle_id=handle_id,
                sensor=kind,
                handle=handle,
                opened_by=actor,
                opened_at=self._clock(),
            )
            return handle_id

    def open_sensor(
        self,
        sensor: SensorKind | str,
        factory: Callable[[], DeviceHandle],
        *,
        actor: str = "system",
    ) -> tuple[str, DeviceHandle]:
        """Acquire and track one handle only while the sensor is enabled."""
        kind = SensorKind(sensor)
        if not callable(factory):
            raise TypeError("factory must be callable")
        with self._lock:
            if self._closed or self._switches[kind].killed:
                raise SensorKilledError(f"{kind.value} sensor is killed")
        handle = factory()
        try:
            handle_id = self.register_handle(kind, handle, actor=actor)
        except Exception:
            try:
                handle.close()
            except Exception as exc:  # noqa: BLE001 - ensure factory handle does not leak on rejection
                _LOGGER.debug("Rejected %s handle close failed: %s", kind.value, type(exc).__name__)
            raise
        return handle_id, handle

    def _close_rejected_handle(
        self, handle: DeviceHandle, *, kind: SensorKind, actor: str
    ) -> Exception | None:
        try:
            handle.close()
        except Exception as exc:  # noqa: BLE001 - track failed close without leaking reference
            handle_id = uuid.uuid4().hex
            self._failed_closes[handle_id] = _TrackedHandle(
                handle_id=handle_id,
                sensor=kind,
                handle=handle,
                opened_by=actor,
                opened_at=self._clock(),
            )
            return exc
        return None

    def release_handle(
        self,
        handle_id: str,
        *,
        actor: str = "system",
        reason: str = "released",
    ) -> bool:
        with self._lock:
            tracked = self._handles.pop(handle_id, None)
            if tracked is None:
                tracked = self._failed_closes.pop(handle_id, None)
                if tracked is None:
                    return False
        try:
            tracked.handle.close()
        except Exception as exc:  # noqa: BLE001 - preserve failed closes for retry
            with self._lock:
                self._failed_closes[tracked.handle_id] = tracked
            self._audit_event(
                actor,
                "os_shell.sensor_handle_close_failed",
                f"sensor:{tracked.sensor.value}",
                {
                    "handle_id": tracked.handle_id,
                    "reason": reason,
                    "error_type": type(exc).__name__,
                },
            )
            return False
        self._audit_event(
            actor,
            "os_shell.sensor_handle_released",
            f"sensor:{tracked.sensor.value}",
            {"handle_id": tracked.handle_id, "reason": reason},
        )
        return True

    def retry_failed_closes(self, *, actor: str = "system") -> dict[str, object]:
        with self._lock:
            pending_ids = list(self._failed_closes.keys())
        closed = 0
        for handle_id in pending_ids:
            if self.release_handle(handle_id, actor=actor, reason="retry_close"):
                closed += 1
        with self._lock:
            remaining = len(self._failed_closes)
        return {"retried": len(pending_ids), "closed": closed, "remaining_failed": remaining}

    def kill(
        self,
        sensor: SensorKind | str,
        *,
        reason: str = "privacy_kill_switch",
        actor: str = "user",
    ) -> dict[str, object]:
        kind = SensorKind(sensor)
        with self._lock:
            state = self._switches[kind]
            state.killed = True
            state.reason = reason
            state.updated_by = actor
            state.updated_at = self._clock()
            callbacks = list(self._abort_callbacks[kind].values())
            handle_ids = [item.handle_id for item in self._handles.values() if item.sensor is kind]

        aborted = 0
        for callback in callbacks:
            try:
                callback()
                aborted += 1
            except Exception:  # noqa: BLE001 - continue killing handles even if callback fails
                aborted += 1

        released = 0
        failed = 0
        for handle_id in handle_ids:
            if self.release_handle(handle_id, actor=actor, reason=reason):
                released += 1
            else:
                failed += 1

        self._audit_event(
            actor,
            "os_shell.sensor_killed",
            f"sensor:{kind.value}",
            {
                "reason": reason,
                "released_handles": released,
                "failed_closes": failed,
                "aborted_callbacks": aborted,
            },
        )
        return {
            "sensor": kind.value,
            "killed": True,
            "reason": reason,
            "released_handles": released,
            "failed_closes": failed,
            "aborted_callbacks": aborted,
        }

    def kill_all(
        self, *, reason: str = "privacy_kill_all", actor: str = "user"
    ) -> dict[str, dict[str, object]]:
        return {kind.value: self.kill(kind, reason=reason, actor=actor) for kind in SensorKind}

    def enable(
        self,
        sensor: SensorKind | str,
        *,
        actor: str = "user",
        reason: str = "operator_enabled",
    ) -> dict[str, object]:
        kind = SensorKind(sensor)
        with self._lock:
            if self._closed:
                raise VoicePrivacyError("SensorPrivacyController is closed")
            state = self._switches[kind]
            state.killed = False
            state.reason = reason
            state.updated_by = actor
            state.updated_at = self._clock()
        self._audit_event(
            actor,
            "os_shell.sensor_enabled",
            f"sensor:{kind.value}",
            {"reason": reason},
        )
        return {"sensor": kind.value, "killed": False, "reason": reason}

    def close(self, *, actor: str = "system") -> dict[str, object]:
        with self._lock:
            if self._closed:
                return {
                    "closed": True,
                    "released_handles": 0,
                    "failed_closes": len(self._failed_closes),
                }
            self._closed = True
            for state in self._switches.values():
                state.killed = True
                state.reason = "controller_closed"
            callbacks = [
                cb
                for kind_callbacks in self._abort_callbacks.values()
                for cb in kind_callbacks.values()
            ]
            for kind_callbacks in self._abort_callbacks.values():
                kind_callbacks.clear()
            handle_ids = list(self._handles.keys())

        for callback in callbacks:
            try:
                callback()
            except Exception as exc:  # noqa: BLE001 - ensure all handles still close
                _LOGGER.debug(
                    "Abort callback failed during controller close: %s", type(exc).__name__
                )

        released = 0
        for handle_id in handle_ids:
            if self.release_handle(handle_id, actor=actor, reason="controller_closed"):
                released += 1
        retry_result = self.retry_failed_closes(actor=actor)
        return {
            "closed": True,
            "released_handles": released + int(retry_result["closed"]),
            "failed_closes": len(self._failed_closes),
        }


@dataclass(frozen=True, slots=True)
class VadFrameState:
    rms: float
    zcr: float
    frame_active: bool
    in_speech: bool
    speech_started: bool
    speech_ended: bool


class EnergyVadDetector:
    """Deterministic frame-level RMS VAD with start confirmation and silence hangover."""

    def __init__(
        self,
        *,
        rms_threshold: float = 0.025,
        start_frames: int = 2,
        hangover_frames: int = 8,
    ) -> None:
        self._rms_threshold = _require_positive_float(rms_threshold, "rms_threshold")
        self._start_frames = _require_positive_int(start_frames, "start_frames")
        self._hangover_frames = _require_positive_int(hangover_frames, "hangover_frames")
        self._active_streak = 0
        self._silence_streak = 0
        self._in_speech = False

    @property
    def in_speech(self) -> bool:
        return self._in_speech

    def reset(self) -> None:
        self._active_streak = 0
        self._silence_streak = 0
        self._in_speech = False

    def process_frame(self, frame: bytes | bytearray | memoryview) -> VadFrameState:
        rms = pcm16_rms(frame)
        zcr = pcm16_zcr(frame)
        frame_active = rms >= self._rms_threshold
        speech_started = False
        speech_ended = False

        if self._in_speech:
            if frame_active:
                self._silence_streak = 0
            else:
                self._silence_streak += 1
                if self._silence_streak >= self._hangover_frames:
                    self._in_speech = False
                    self._active_streak = 0
                    self._silence_streak = 0
                    speech_ended = True
        elif frame_active:
            self._active_streak += 1
            if self._active_streak >= self._start_frames:
                self._in_speech = True
                self._silence_streak = 0
                speech_started = True
        else:
            self._active_streak = 0

        return VadFrameState(
            rms=rms,
            zcr=zcr,
            frame_active=frame_active,
            in_speech=self._in_speech,
            speech_started=speech_started,
            speech_ended=speech_ended,
        )


@dataclass(frozen=True, slots=True)
class EchoCheckResult:
    is_echo: bool
    correlation: float
    residual_rms: float
    mic_rms: float
    reason: str


class EchoRejector:
    """Reject TTS speaker bleed and acoustic echo while allowing human barge-in."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        correlation_threshold: float = 0.65,
        barge_in_rms_ratio: float = 1.6,
        vad_rms_threshold: float = 0.025,
        tail_seconds: float = 0.35,
        max_reference_frames: int = 25,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._enabled = enabled
        self._correlation_threshold = correlation_threshold
        self._barge_in_rms_ratio = barge_in_rms_ratio
        self._vad_rms_threshold = vad_rms_threshold
        self._tail_seconds = tail_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._references: deque[bytearray] = deque(maxlen=max_reference_frames)
        self._playback_active = False
        self._last_playback_at: float | None = None

    def start_playback(self) -> None:
        with self._lock:
            self._playback_active = True
            self._last_playback_at = self._clock()

    def push_reference(self, frame: bytes | bytearray | memoryview) -> None:
        samples = _pcm16_samples(frame)
        del samples
        with self._lock:
            self._playback_active = True
            self._last_playback_at = self._clock()
            if len(self._references) == self._references.maxlen and self._references:
                _wipe_bytearray(self._references[0])
            self._references.append(bytearray(frame))

    def mark_playback_stopped(self) -> None:
        with self._lock:
            self._playback_active = False
            self._last_playback_at = self._clock()

    def clear(self) -> None:
        with self._lock:
            self._playback_active = False
            self._last_playback_at = None
            while self._references:
                _wipe_bytearray(self._references.popleft())

    def _within_echo_window(self, now: float) -> bool:
        if self._playback_active:
            return True
        if self._last_playback_at is None:
            return False
        return (now - self._last_playback_at) <= self._tail_seconds

    def check(self, mic_frame: bytes | bytearray | memoryview) -> EchoCheckResult:
        mic_samples = _pcm16_samples(mic_frame)
        mic_rms = min(1.0, math.sqrt(sum(s * s for s in mic_samples) / len(mic_samples)) / 32768.0)
        if not self._enabled:
            return EchoCheckResult(
                is_echo=False,
                correlation=0.0,
                residual_rms=mic_rms,
                mic_rms=mic_rms,
                reason="echo_rejection_disabled",
            )

        with self._lock:
            now = self._clock()
            if not self._within_echo_window(now):
                return EchoCheckResult(
                    is_echo=False,
                    correlation=0.0,
                    residual_rms=mic_rms,
                    mic_rms=mic_rms,
                    reason="no_active_playback",
                )
            refs = [bytes(item) for item in self._references]

        if not refs:
            if mic_rms < self._vad_rms_threshold * self._barge_in_rms_ratio:
                return EchoCheckResult(
                    is_echo=True,
                    correlation=0.0,
                    residual_rms=mic_rms,
                    mic_rms=mic_rms,
                    reason="playback_guard_window",
                )
            return EchoCheckResult(
                is_echo=False,
                correlation=0.0,
                residual_rms=mic_rms,
                mic_rms=mic_rms,
                reason="user_speech_without_reference",
            )

        best_corr = 0.0
        best_residual = mic_rms
        max_ref_rms = 0.0
        for ref_bytes in refs:
            ref_samples = _pcm16_samples(ref_bytes)
            corr, residual_rms, ref_rms = _aligned_echo_metrics(mic_samples, ref_samples)
            max_ref_rms = max(max_ref_rms, ref_rms)
            if corr > best_corr:
                best_corr = corr
                best_residual = residual_rms

        if best_corr >= self._correlation_threshold and best_residual < self._vad_rms_threshold:
            return EchoCheckResult(
                is_echo=True,
                correlation=best_corr,
                residual_rms=best_residual,
                mic_rms=mic_rms,
                reason="correlated_echo",
            )
        if (
            max_ref_rms > 0.0
            and mic_rms < max(self._vad_rms_threshold, max_ref_rms * self._barge_in_rms_ratio)
            and best_residual < self._vad_rms_threshold * 1.25
        ):
            return EchoCheckResult(
                is_echo=True,
                correlation=best_corr,
                residual_rms=best_residual,
                mic_rms=mic_rms,
                reason="below_barge_in_margin",
            )
        return EchoCheckResult(
            is_echo=False,
            correlation=best_corr,
            residual_rms=best_residual,
            mic_rms=mic_rms,
            reason="user_speech_above_echo",
        )


@dataclass(frozen=True, slots=True)
class WakeWordMatch:
    phrase: str
    score: float
    matched_at: float


class WakeWordDetector(Protocol):
    def detect_audio(self, frame: bytes | bytearray | memoryview) -> WakeWordMatch | None: ...
    def detect_transcript(self, text: str) -> WakeWordMatch | None: ...
    def reset(self) -> None: ...
    def close(self) -> None: ...


class ReferenceWakeWordDetector:
    """Cooldown-gated local wake-word detector with optional acoustic scorer."""

    def __init__(
        self,
        phrases: Sequence[str] = ("hey jarvis", "jarvis"),
        *,
        cooldown_seconds: float = 1.5,
        score_threshold: float = 0.7,
        audio_scorer: Callable[[bytes], tuple[str, float] | None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        normalized = tuple(" ".join(p.casefold().split()) for p in phrases if p.strip())
        if not normalized:
            raise ValueError("At least one wake phrase is required")
        self._phrases = normalized
        self._cooldown = _require_non_negative_float(cooldown_seconds, "cooldown_seconds")
        self._threshold = _require_positive_float(score_threshold, "score_threshold")
        self._audio_scorer = audio_scorer
        self._clock = clock
        self._last_trigger_at: float | None = None

    def _can_trigger(self, now: float) -> bool:
        if self._last_trigger_at is None:
            return True
        return (now - self._last_trigger_at) >= self._cooldown

    def detect_audio(self, frame: bytes | bytearray | memoryview) -> WakeWordMatch | None:
        pcm16_rms(frame)
        if self._audio_scorer is None:
            return None
        scored = self._audio_scorer(bytes(frame))
        if scored is None:
            return None
        phrase, score = scored
        now = self._clock()
        if score < self._threshold or not self._can_trigger(now):
            return None
        self._last_trigger_at = now
        return WakeWordMatch(phrase=phrase, score=float(score), matched_at=now)

    def detect_transcript(self, text: str) -> WakeWordMatch | None:
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        normalized = " ".join(text.casefold().split())
        if not normalized:
            return None
        now = self._clock()
        if not self._can_trigger(now):
            return None
        for phrase in self._phrases:
            if (
                normalized == phrase
                or normalized.startswith(f"{phrase} ")
                or f" {phrase} " in f" {normalized} "
            ):
                self._last_trigger_at = now
                return WakeWordMatch(phrase=phrase, score=1.0, matched_at=now)
        return None

    def reset(self) -> None:
        self._last_trigger_at = None

    def close(self) -> None:
        self.reset()


class SttAdapter(Protocol):
    @property
    def engine_name(self) -> str: ...
    @property
    def available(self) -> bool: ...
    def transcribe(self, pcm16: bytes, sample_rate_hz: int) -> str: ...
    def close(self) -> None: ...


class TtsAdapter(Protocol):
    @property
    def engine_name(self) -> str: ...
    @property
    def available(self) -> bool: ...
    @property
    def output_sample_rate_hz(self) -> int | None: ...
    def synthesize(self, text: str) -> Iterator[bytes]: ...
    def stop(self) -> None: ...
    def close(self) -> None: ...


class UnavailableSttAdapter:
    engine_name = "none"
    available = False

    def transcribe(self, pcm16: bytes, sample_rate_hz: int) -> str:
        del pcm16, sample_rate_hz
        raise VoiceAdapterUnavailableError("No local STT engine is installed")

    def close(self) -> None:
        return None


class UnavailableTtsAdapter:
    engine_name = "none"
    available = False
    output_sample_rate_hz = None

    def synthesize(self, text: str) -> Iterator[bytes]:
        del text
        raise VoiceAdapterUnavailableError("No local TTS engine is installed")

    def stop(self) -> None:
        return None

    def close(self) -> None:
        return None


def _terminate_process(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=1.5)
    except (OSError, subprocess.TimeoutExpired):
        try:
            proc.kill()
            proc.wait(timeout=1.5)
        except (OSError, subprocess.TimeoutExpired):
            pass


def _wipe_and_unlink(path: Path) -> None:
    try:
        if path.is_file() and not path.is_symlink():
            size = path.stat().st_size
            if size > 0:
                with path.open("r+b") as handle:
                    handle.seek(0)
                    handle.write(b"\x00" * min(size, 65_536))
                    remaining = size - min(size, 65_536)
                    while remaining > 0:
                        chunk = min(remaining, 65_536)
                        handle.write(b"\x00" * chunk)
                        remaining -= chunk
                    handle.flush()
    except OSError:
        pass
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _pcm16_to_wav_bytes(pcm16: bytes, sample_rate_hz: int) -> bytes:
    if not isinstance(pcm16, (bytes, bytearray, memoryview)):
        raise TypeError("PCM16 audio must be bytes-like")
    raw = bytes(pcm16)
    if not raw or len(raw) % 2 != 0:
        raise ValueError("PCM16 audio must contain a non-empty even number of bytes")
    rate = _require_positive_int(sample_rate_hz, "sample_rate_hz")
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as wav_file:
        wav_file.setnchannels(1)
        wav_file.setsampwidth(2)
        wav_file.setframerate(rate)
        wav_file.writeframes(raw)
    return buffer.getvalue()


def _iter_wav_pcm16_chunks(
    wav_path: Path,
    *,
    chunk_bytes: int,
    stop_event: threading.Event | None = None,
    expected_rate_hz: int | None = None,
) -> Iterator[bytes]:
    size = _require_positive_int(chunk_bytes, "chunk_bytes")
    if size % 2 != 0:
        raise ValueError("chunk_bytes must be even for PCM16 frames")
    with wave.open(str(wav_path), "rb") as wav_file:
        if expected_rate_hz is not None and wav_file.getframerate() != expected_rate_hz:
            raise VoicePrivacyError(
                f"TTS WAV sample rate {wav_file.getframerate()} Hz does not match "
                f"the expected {expected_rate_hz} Hz"
            )
        if wav_file.getsampwidth() != 2:
            raise VoicePrivacyError(
                f"Expected 16-bit PCM WAV output, got {wav_file.getsampwidth() * 8}-bit"
            )
        if wav_file.getnchannels() != 1:
            raise VoicePrivacyError(
                f"Expected mono WAV output, got {wav_file.getnchannels()} channels"
            )
        frames_per_chunk = size // 2
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            chunk = wav_file.readframes(frames_per_chunk)
            if not chunk:
                break
            yield chunk


class MacOsSayTtsAdapter:
    """Local macOS TTS adapter backed by /usr/bin/say (zero network, temp-file wiped)."""

    engine_name = "macos-say"

    def __init__(
        self,
        *,
        executable: str | Path = "/usr/bin/say",
        voice: str | None = None,
        sample_rate_hz: int = 16_000,
        chunk_bytes: int = 640,
        timeout_seconds: float = 30.0,
    ) -> None:
        self._executable = Path(executable)
        self._voice = voice.strip() if isinstance(voice, str) and voice.strip() else None
        self._sample_rate_hz = _require_positive_int(sample_rate_hz, "sample_rate_hz")
        self._chunk_bytes = _require_positive_int(chunk_bytes, "chunk_bytes")
        if self._chunk_bytes % 2 != 0:
            raise ValueError("chunk_bytes must be even")
        self._timeout_seconds = _require_positive_float(timeout_seconds, "timeout_seconds")
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._active_proc: subprocess.Popen[bytes] | None = None
        self._closed = False

    @property
    def available(self) -> bool:
        return not self._closed and sys.platform == "darwin" and self._executable.is_file()

    @property
    def output_sample_rate_hz(self) -> int:
        """Sample rate of the mono PCM16 chunks yielded by synthesize()."""
        return self._sample_rate_hz

    def synthesize(self, text: str) -> Iterator[bytes]:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Speech text must be non-empty")
        if not self.available:
            raise VoiceAdapterUnavailableError("macOS say TTS engine is unavailable")
        self._stop_event.clear()

        temp_dir = Path(tempfile.mkdtemp(prefix="jarvis-say-"))
        os.chmod(temp_dir, 0o700)
        wav_path = temp_dir / "tts.wav"
        command = [
            str(self._executable),
            "-o",
            str(wav_path),
            "--file-format=WAVE",
            f"--data-format=LEI16@{self._sample_rate_hz}",
            "-f",
            "-",
        ]
        if self._voice:
            command[1:1] = ["-v", self._voice]

        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                shell=False,
            )
            with self._lock:
                self._active_proc = proc
            assert proc.stdin is not None
            try:
                proc.stdin.write(text.encode("utf-8"))
                proc.stdin.close()
            except BrokenPipeError:
                pass

            deadline = time.monotonic() + self._timeout_seconds
            while proc.poll() is None:
                if self._stop_event.is_set() or self._closed:
                    _terminate_process(proc)
                    return
                if time.monotonic() >= deadline:
                    _terminate_process(proc)
                    raise VoicePrivacyError("macOS say TTS timed out")
                time.sleep(0.01)

            stderr_bytes = proc.stderr.read() if proc.stderr is not None else b""
            if self._stop_event.is_set() or self._closed:
                return
            if proc.returncode != 0:
                detail = stderr_bytes.decode("utf-8", errors="replace").strip()
                raise VoicePrivacyError(
                    f"macOS say TTS failed ({proc.returncode}): {detail or 'unknown error'}"
                )
            if not wav_path.is_file():
                raise VoicePrivacyError("macOS say TTS produced no audio output")

            yield from _iter_wav_pcm16_chunks(
                wav_path,
                chunk_bytes=self._chunk_bytes,
                stop_event=self._stop_event,
                expected_rate_hz=self.output_sample_rate_hz,
            )
        finally:
            with self._lock:
                if self._active_proc is proc:
                    self._active_proc = None
            _terminate_process(proc)
            _wipe_and_unlink(wav_path)
            shutil.rmtree(temp_dir, ignore_errors=True)

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            proc = self._active_proc
        _terminate_process(proc)

    def close(self) -> None:
        self._closed = True
        self.stop()


def _read_piper_sample_rate(model_path: Path) -> int | None:
    """Read Piper's output rate from <model>.json; None means the voice must not be used."""
    config_path = model_path.with_name(model_path.name + ".json")
    try:
        if config_path.stat().st_size > 1_048_576:
            return None
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    audio = config.get("audio") if isinstance(config, dict) else None
    rate = audio.get("sample_rate") if isinstance(audio, dict) else None
    if isinstance(rate, bool) or not isinstance(rate, int) or rate <= 0:
        return None
    return rate


class PiperTtsAdapter:
    """Local Piper ONNX neural TTS adapter streaming raw PCM16 from stdout."""

    engine_name = "piper"

    def __init__(
        self,
        *,
        executable: str | Path,
        model_path: str | Path,
        chunk_bytes: int = 640,
        timeout_seconds: float = 30.0,
    ) -> None:
        self._executable = Path(executable)
        self._model_path = Path(model_path)
        self._sample_rate_hz = _read_piper_sample_rate(self._model_path)
        self._chunk_bytes = _require_positive_int(chunk_bytes, "chunk_bytes")
        if self._chunk_bytes % 2 != 0:
            raise ValueError("chunk_bytes must be even")
        self._timeout_seconds = _require_positive_float(timeout_seconds, "timeout_seconds")
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._active_proc: subprocess.Popen[bytes] | None = None
        self._closed = False

    @property
    def available(self) -> bool:
        return (
            not self._closed
            and self._sample_rate_hz is not None
            and self._executable.is_file()
            and self._model_path.is_file()
        )

    @property
    def output_sample_rate_hz(self) -> int | None:
        """Sample rate of the mono PCM16 chunks yielded by synthesize()."""
        return self._sample_rate_hz

    def synthesize(self, text: str) -> Iterator[bytes]:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Speech text must be non-empty")
        if not self.available:
            raise VoiceAdapterUnavailableError("Piper TTS engine or model is unavailable")
        self._stop_event.clear()

        command = [
            str(self._executable),
            "--model",
            str(self._model_path),
            "--output-raw",
        ]
        proc: subprocess.Popen[bytes] | None = None
        remainder = b""
        try:
            proc = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
            )
            with self._lock:
                self._active_proc = proc
            assert proc.stdin is not None and proc.stdout is not None
            try:
                proc.stdin.write(text.encode("utf-8"))
                proc.stdin.close()
            except BrokenPipeError:
                pass

            deadline = time.monotonic() + self._timeout_seconds
            while not self._stop_event.is_set() and not self._closed:
                if time.monotonic() >= deadline:
                    _terminate_process(proc)
                    raise VoicePrivacyError("Piper TTS timed out")
                raw = proc.stdout.read(self._chunk_bytes)
                if not raw:
                    break
                combined = remainder + raw
                even_len = len(combined) - (len(combined) % 2)
                if even_len:
                    yield combined[:even_len]
                remainder = combined[even_len:]

            if self._stop_event.is_set() or self._closed:
                _terminate_process(proc)
                return

            returncode = proc.wait(timeout=2.0)
            if returncode != 0:
                stderr_bytes = proc.stderr.read() if proc.stderr is not None else b""
                detail = stderr_bytes.decode("utf-8", errors="replace").strip()
                raise VoicePrivacyError(
                    f"Piper TTS failed ({returncode}): {detail or 'unknown error'}"
                )
        finally:
            with self._lock:
                if self._active_proc is proc:
                    self._active_proc = None
            _terminate_process(proc)

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            proc = self._active_proc
        _terminate_process(proc)

    def close(self) -> None:
        self._closed = True
        self.stop()


# Must match the SpeechAudioFormatInfo in the SAPI script.
_SAPI_SAMPLE_RATE_HZ = 16_000


class WindowsSpeechTtsAdapter:
    """Local Windows System.Speech SAPI TTS adapter using PowerShell and wiped temp WAV."""

    engine_name = "windows-sapi"
    _POWERSHELL_SCRIPT = (
        "$ErrorActionPreference='Stop';"
        "Add-Type -AssemblyName System.Speech;"
        "$text=[Console]::In.ReadToEnd();"
        "$synth=New-Object System.Speech.Synthesis.SpeechSynthesizer;"
        "try{"
        "if($synth.GetInstalledVoices().Count -eq 0){exit 2};"
        "$fmt=New-Object System.Speech.AudioFormat.SpeechAudioFormatInfo("
        "16000,[System.Speech.AudioFormat.AudioBitsPerSample]::Sixteen,"
        "[System.Speech.AudioFormat.AudioChannel]::Mono);"
        "$synth.SetOutputToWaveFile($env:JARVIS_VOICE_WAV_PATH,$fmt);"
        "$synth.Speak($text)"
        "}finally{$synth.Dispose()}"
    )

    def __init__(
        self,
        *,
        powershell_executable: str | Path | None = None,
        chunk_bytes: int = 640,
        timeout_seconds: float = 30.0,
    ) -> None:
        if powershell_executable is None:
            resolved = shutil.which("powershell.exe") or shutil.which("powershell")
            self._executable = Path(resolved) if resolved else None
        else:
            self._executable = Path(powershell_executable)
        self._chunk_bytes = _require_positive_int(chunk_bytes, "chunk_bytes")
        if self._chunk_bytes % 2 != 0:
            raise ValueError("chunk_bytes must be even")
        self._timeout_seconds = _require_positive_float(timeout_seconds, "timeout_seconds")
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._active_proc: subprocess.Popen[bytes] | None = None
        self._closed = False

    @property
    def available(self) -> bool:
        return (
            not self._closed
            and sys.platform == "win32"
            and self._executable is not None
            and self._executable.is_file()
        )

    def probe(self) -> bool:
        if not self.available:
            return False
        assert self._executable is not None
        script = (
            "Add-Type -AssemblyName System.Speech;"
            "$s=New-Object System.Speech.Synthesis.SpeechSynthesizer;"
            "try{if($s.GetInstalledVoices().Count -gt 0){exit 0}else{exit 2}}"
            "finally{$s.Dispose()}"
        )
        try:
            result = subprocess.run(
                [str(self._executable), "-NoProfile", "-NonInteractive", "-Command", script],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=10.0,
                shell=False,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        return result.returncode == 0

    @property
    def output_sample_rate_hz(self) -> int:
        """Sample rate of the mono PCM16 chunks yielded by synthesize()."""
        return _SAPI_SAMPLE_RATE_HZ

    def synthesize(self, text: str) -> Iterator[bytes]:
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Speech text must be non-empty")
        if not self.available:
            raise VoiceAdapterUnavailableError("Windows System.Speech TTS is unavailable")
        assert self._executable is not None
        self._stop_event.clear()

        temp_dir = Path(tempfile.mkdtemp(prefix="jarvis-sapi-tts-"))
        wav_path = temp_dir / "tts.wav"
        env = os.environ.copy()
        env["JARVIS_VOICE_WAV_PATH"] = str(wav_path)
        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                [
                    str(self._executable),
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    self._POWERSHELL_SCRIPT,
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                env=env,
                shell=False,
            )
            with self._lock:
                self._active_proc = proc
            assert proc.stdin is not None
            try:
                proc.stdin.write(text.encode("utf-8"))
                proc.stdin.close()
            except BrokenPipeError:
                pass

            deadline = time.monotonic() + self._timeout_seconds
            while proc.poll() is None:
                if self._stop_event.is_set() or self._closed:
                    _terminate_process(proc)
                    return
                if time.monotonic() >= deadline:
                    _terminate_process(proc)
                    raise VoicePrivacyError("Windows System.Speech TTS timed out")
                time.sleep(0.01)

            stderr_bytes = proc.stderr.read() if proc.stderr is not None else b""
            if self._stop_event.is_set() or self._closed:
                return
            if proc.returncode == 2:
                raise VoiceAdapterUnavailableError("No Windows SAPI TTS voice is installed")
            if proc.returncode != 0:
                detail = stderr_bytes.decode("utf-8", errors="replace").strip()
                raise VoicePrivacyError(
                    f"Windows System.Speech TTS failed ({proc.returncode}): "
                    f"{detail or 'unknown error'}"
                )
            if not wav_path.is_file():
                raise VoicePrivacyError("Windows System.Speech TTS produced no audio output")

            yield from _iter_wav_pcm16_chunks(
                wav_path,
                chunk_bytes=self._chunk_bytes,
                stop_event=self._stop_event,
                expected_rate_hz=self.output_sample_rate_hz,
            )
        finally:
            with self._lock:
                if self._active_proc is proc:
                    self._active_proc = None
            _terminate_process(proc)
            _wipe_and_unlink(wav_path)
            shutil.rmtree(temp_dir, ignore_errors=True)

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            proc = self._active_proc
        _terminate_process(proc)

    def close(self) -> None:
        self._closed = True
        self.stop()


class WhisperCliSttAdapter:
    """Local whisper.cpp CLI STT adapter operating on ephemeral 0o700 WAV files."""

    engine_name = "whisper-cli"

    def __init__(
        self,
        *,
        executable: str | Path,
        model_path: str | Path,
        language: str = "en",
        timeout_seconds: float = 60.0,
    ) -> None:
        self._executable = Path(executable)
        self._model_path = Path(model_path)
        clean_lang = language.strip()
        if not clean_lang or len(clean_lang) > 16 or not clean_lang.replace("-", "").isalpha():
            raise ValueError("language must be a short alphabetic code")
        self._language = clean_lang
        self._timeout_seconds = _require_positive_float(timeout_seconds, "timeout_seconds")
        self._lock = threading.Lock()
        self._active_proc: subprocess.Popen[bytes] | None = None
        self._closed = False

    @property
    def available(self) -> bool:
        return not self._closed and self._executable.is_file() and self._model_path.is_file()

    def transcribe(self, pcm16: bytes, sample_rate_hz: int) -> str:
        if not self.available:
            raise VoiceAdapterUnavailableError("whisper-cli STT engine or model is unavailable")
        wav_bytes = _pcm16_to_wav_bytes(pcm16, sample_rate_hz)
        temp_dir = Path(tempfile.mkdtemp(prefix="jarvis-whisper-"))
        os.chmod(temp_dir, 0o700)
        wav_path = temp_dir / "utterance.wav"
        proc: subprocess.Popen[bytes] | None = None
        try:
            wav_path.write_bytes(wav_bytes)
            command = [
                str(self._executable),
                "-m",
                str(self._model_path),
                "-f",
                str(wav_path),
                "-l",
                self._language,
                "--no-timestamps",
                "-nt",
            ]
            proc = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
            )
            with self._lock:
                self._active_proc = proc
            stdout_bytes, stderr_bytes = proc.communicate(timeout=self._timeout_seconds)
            if proc.returncode != 0:
                detail = stderr_bytes.decode("utf-8", errors="replace").strip()
                raise VoicePrivacyError(
                    f"whisper-cli STT failed ({proc.returncode}): {detail or 'unknown error'}"
                )
            lines = [
                line.strip()
                for line in stdout_bytes.decode("utf-8", errors="replace").splitlines()
                if line.strip()
            ]
            return " ".join(lines)
        except subprocess.TimeoutExpired as exc:
            _terminate_process(proc)
            raise VoicePrivacyError("whisper-cli STT timed out") from exc
        finally:
            with self._lock:
                if self._active_proc is proc:
                    self._active_proc = None
            _terminate_process(proc)
            _wipe_and_unlink(wav_path)
            shutil.rmtree(temp_dir, ignore_errors=True)

    def close(self) -> None:
        self._closed = True
        with self._lock:
            proc = self._active_proc
        _terminate_process(proc)


class FasterWhisperSttAdapter:
    """In-memory local faster-whisper STT adapter with local_files_only=True."""

    engine_name = "faster-whisper"

    def __init__(
        self,
        *,
        model_path: str | Path,
        device: str = "cpu",
        compute_type: str = "int8",
        language: str = "en",
    ) -> None:
        self._model_path = Path(model_path)
        self._device = device
        self._compute_type = compute_type
        self._language = language
        self._lock = threading.Lock()
        self._model: Any = None
        self._closed = False

    @property
    def available(self) -> bool:
        return (
            not self._closed
            and importlib.util.find_spec("faster_whisper") is not None
            and self._model_path.exists()
        )

    def _get_model(self) -> Any:
        with self._lock:
            if self._closed:
                raise VoiceAdapterUnavailableError("faster-whisper STT adapter is closed")
            if self._model is None:
                try:
                    from faster_whisper import WhisperModel  # type: ignore[import-not-found]
                except ImportError as exc:
                    raise VoiceAdapterUnavailableError(
                        "faster-whisper package is not installed"
                    ) from exc
                self._model = WhisperModel(
                    str(self._model_path),
                    device=self._device,
                    compute_type=self._compute_type,
                    local_files_only=True,
                )
            return self._model

    def transcribe(self, pcm16: bytes, sample_rate_hz: int) -> str:
        if not self.available:
            raise VoiceAdapterUnavailableError("faster-whisper STT model is unavailable")
        wav_bytes = _pcm16_to_wav_bytes(pcm16, sample_rate_hz)
        model = self._get_model()
        segments, _info = model.transcribe(io.BytesIO(wav_bytes), language=self._language)
        parts = [str(getattr(seg, "text", "")).strip() for seg in segments]
        return " ".join(part for part in parts if part)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._model = None


class WindowsSpeechSttAdapter:
    """Local Windows System.Speech dictation STT adapter (zero network)."""

    engine_name = "windows-speech"
    _POWERSHELL_SCRIPT = (
        "$ErrorActionPreference='Stop';"
        "Add-Type -AssemblyName System.Speech;"
        "$recognizers=[System.Speech.Recognition.SpeechRecognitionEngine]::InstalledRecognizers();"
        "if($recognizers.Count -eq 0){exit 2};"
        "$engine=New-Object System.Speech.Recognition.SpeechRecognitionEngine($recognizers[0]);"
        "try{"
        "$engine.LoadGrammar((New-Object System.Speech.Recognition.DictationGrammar));"
        "$engine.SetInputToWaveFile($env:JARVIS_VOICE_WAV_PATH);"
        "$res=$engine.Recognize();"
        "if($null -ne $res){[Console]::Out.Write($res.Text)}"
        "}finally{$engine.Dispose()}"
    )

    def __init__(
        self,
        *,
        powershell_executable: str | Path | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        if powershell_executable is None:
            resolved = shutil.which("powershell.exe") or shutil.which("powershell")
            self._executable = Path(resolved) if resolved else None
        else:
            self._executable = Path(powershell_executable)
        self._timeout_seconds = _require_positive_float(timeout_seconds, "timeout_seconds")
        self._lock = threading.Lock()
        self._active_proc: subprocess.Popen[bytes] | None = None
        self._closed = False

    @property
    def available(self) -> bool:
        return (
            not self._closed
            and sys.platform == "win32"
            and self._executable is not None
            and self._executable.is_file()
        )

    def probe(self) -> bool:
        if not self.available:
            return False
        assert self._executable is not None
        script = (
            "Add-Type -AssemblyName System.Speech;"
            "$r=[System.Speech.Recognition.SpeechRecognitionEngine]::InstalledRecognizers();"
            "if($r.Count -gt 0){exit 0}else{exit 2}"
        )
        try:
            result = subprocess.run(
                [str(self._executable), "-NoProfile", "-NonInteractive", "-Command", script],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=10.0,
                shell=False,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        return result.returncode == 0

    def transcribe(self, pcm16: bytes, sample_rate_hz: int) -> str:
        if not self.available:
            raise VoiceAdapterUnavailableError("Windows System.Speech STT is unavailable")
        assert self._executable is not None
        wav_bytes = _pcm16_to_wav_bytes(pcm16, sample_rate_hz)
        temp_dir = Path(tempfile.mkdtemp(prefix="jarvis-sapi-stt-"))
        wav_path = temp_dir / "utterance.wav"
        env = os.environ.copy()
        env["JARVIS_VOICE_WAV_PATH"] = str(wav_path)
        proc: subprocess.Popen[bytes] | None = None
        try:
            wav_path.write_bytes(wav_bytes)
            proc = subprocess.Popen(
                [
                    str(self._executable),
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    self._POWERSHELL_SCRIPT,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                shell=False,
            )
            with self._lock:
                self._active_proc = proc
            stdout_bytes, stderr_bytes = proc.communicate(timeout=self._timeout_seconds)
            if proc.returncode == 2:
                raise VoiceAdapterUnavailableError("No Windows speech recognizer is installed")
            if proc.returncode != 0:
                detail = stderr_bytes.decode("utf-8", errors="replace").strip()
                raise VoicePrivacyError(
                    f"Windows System.Speech STT failed ({proc.returncode}): "
                    f"{detail or 'unknown error'}"
                )
            return stdout_bytes.decode("utf-8", errors="replace").strip()
        except subprocess.TimeoutExpired as exc:
            _terminate_process(proc)
            raise VoicePrivacyError("Windows System.Speech STT timed out") from exc
        finally:
            with self._lock:
                if self._active_proc is proc:
                    self._active_proc = None
            _terminate_process(proc)
            _wipe_and_unlink(wav_path)
            shutil.rmtree(temp_dir, ignore_errors=True)

    def close(self) -> None:
        self._closed = True
        with self._lock:
            proc = self._active_proc
        _terminate_process(proc)


def discover_local_voice_adapters(
    *,
    env: Mapping[str, str] | None = None,
    probe_os_engines: bool = False,
) -> tuple[SttAdapter, TtsAdapter]:
    """Discover local offline STT and TTS adapters without opening hardware devices."""

    environ = os.environ if env is None else env
    stt_mode = environ.get("JARVIS_LOCAL_STT", "").strip().casefold()
    tts_mode = environ.get("JARVIS_LOCAL_TTS", "").strip().casefold()

    stt: SttAdapter = UnavailableSttAdapter()
    if stt_mode not in {"none", "off", "disabled", "false", "0"}:
        whisper_model = environ.get("JARVIS_WHISPER_MODEL", "").strip()
        whisper_cli = (
            environ.get("JARVIS_WHISPER_CLI", "").strip()
            or shutil.which("whisper-cli")
            or shutil.which("whisper-cpp")
            or ""
        )
        faster_model = environ.get("JARVIS_FASTER_WHISPER_MODEL", "").strip()
        if whisper_cli and whisper_model:
            candidate_stt = WhisperCliSttAdapter(
                executable=whisper_cli,
                model_path=whisper_model,
                language=environ.get("JARVIS_VOICE_LANGUAGE", "en").strip() or "en",
            )
            if candidate_stt.available:
                stt = candidate_stt
        if not stt.available and faster_model:
            candidate_fw = FasterWhisperSttAdapter(
                model_path=faster_model,
                language=environ.get("JARVIS_VOICE_LANGUAGE", "en").strip() or "en",
            )
            if candidate_fw.available:
                stt = candidate_fw
        if not stt.available and sys.platform == "win32":
            win_stt = WindowsSpeechSttAdapter()
            if win_stt.available and (
                stt_mode == "windows" or (probe_os_engines and win_stt.probe())
            ):
                stt = win_stt

    tts: TtsAdapter = UnavailableTtsAdapter()
    if tts_mode not in {"none", "off", "disabled", "false", "0"}:
        piper_model = environ.get("JARVIS_PIPER_MODEL", "").strip()
        piper_bin = environ.get("JARVIS_PIPER_BIN", "").strip() or shutil.which("piper") or ""
        if piper_bin and piper_model:
            candidate_piper = PiperTtsAdapter(executable=piper_bin, model_path=piper_model)
            if candidate_piper.available:
                tts = candidate_piper
        if not tts.available and sys.platform == "darwin":
            say_adapter = MacOsSayTtsAdapter(
                voice=environ.get("JARVIS_MACOS_VOICE"),
            )
            if say_adapter.available:
                tts = say_adapter
        if not tts.available and sys.platform == "win32":
            win_tts = WindowsSpeechTtsAdapter()
            if win_tts.available and (not probe_os_engines or win_tts.probe()):
                tts = win_tts

    return stt, tts


@dataclass(frozen=True, slots=True)
class VoiceFrameResult:
    state: VoiceState
    accepted: bool
    echo_rejected: bool = False
    barge_in_triggered: bool = False
    wake_word_matched: str | None = None
    vad: VadFrameState | None = None
    transcript: str | None = None
    utterance_bytes: int = 0


class PlaybackSink(Protocol):
    """Speaker handle that buffers PCM16 mono audio and plays it before it is released."""

    def write(self, pcm16: bytes) -> None: ...
    def drain(self, sample_rate_hz: int, should_stop: Callable[[], bool]) -> bool: ...
    def stop(self) -> None: ...
    def close(self) -> None: ...


def _is_playback_sink(handle: object) -> TypeGuard[PlaybackSink]:
    names = ("write", "drain", "stop", "close")
    return all(callable(getattr(handle, name, None)) for name in names)


_PLAYBACK_JOIN_SECONDS = 2.0
_MCI_START_SECONDS = 2.0


@functools.cache
def _winmm():
    """Load winmm once and declare mciSendStringW's signature."""
    import ctypes
    from ctypes import wintypes

    winmm = ctypes.WinDLL("winmm")
    winmm.mciSendStringW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.UINT,
        wintypes.HANDLE,
    ]
    winmm.mciSendStringW.restype = wintypes.DWORD
    return winmm


def _mci(command: str) -> str:
    """Send one MCI command string from the calling thread and return its reply."""
    if sys.platform != "win32":
        raise VoiceAdapterUnavailableError("MCI playback is only available on Windows")
    import ctypes

    winmm = _winmm()
    reply = ctypes.create_unicode_buffer(256)
    code = winmm.mciSendStringW(command, reply, len(reply), None)
    if code:
        message = ctypes.create_unicode_buffer(256)
        winmm.mciGetErrorStringW(code, message, len(message))
        raise OSError(f"MCI error {code}: {message.value}")
    return reply.value


class _MciPlayback:
    """Windows MCI playback owned by one worker thread.

    The worker opens, plays, polls and closes its own alias, so stop() only sets an event.
    done is set after the alias is closed, when the WAV file is no longer open.
    """

    def __init__(self, wav_path: Path, *, poll_seconds: float = 0.01) -> None:
        self.done = threading.Event()
        self.stop_requested = threading.Event()
        self.error: BaseException | None = None
        self._poll_seconds = poll_seconds
        self.thread = threading.Thread(
            target=self._run, args=(str(wav_path),), name="jarvis-mci-playback", daemon=True
        )

    def stop(self) -> None:
        self.stop_requested.set()

    def _run(self, path: str) -> None:
        alias = f"jarvisplay{id(self):x}"
        opened = False
        try:
            if '"' in path:
                raise VoicePrivacyError("Playback path contains a quote character")
            _mci(f'open "{path}" type waveaudio alias {alias}')
            opened = True
            _mci(f"set {alias} time format milliseconds")
            _mci(f"play {alias}")
            started = False
            deadline = time.monotonic() + _MCI_START_SECONDS
            while not self.stop_requested.wait(self._poll_seconds):
                if _mci(f"status {alias} mode") == "playing":
                    started = True
                    continue
                if started:
                    break
                position = int(_mci(f"status {alias} position") or 0)
                if position >= int(_mci(f"status {alias} length") or 0):
                    break
                if time.monotonic() >= deadline:
                    raise VoicePrivacyError("Windows audio playback did not start")
        except Exception as exc:  # noqa: BLE001 - reported by drain() as a playback failure
            self.error = exc
        finally:
            if opened:
                try:
                    _mci(f"close {alias}")
                except OSError:
                    pass
            self.done.set()


class LocalWavPlaybackSink:
    """Play buffered PCM16 mono audio from a private temporary WAV file.

    Windows plays the file through MCI on a worker thread that owns the device alias;
    macOS and Linux use afplay or aplay. drain() blocks until playback ends or should_stop()
    fires; stop() and close() halt playback so the speaker kill switch releases the device.
    """

    MAX_BUFFER_BYTES = 64 * 1024 * 1024

    def __init__(self, *, poll_seconds: float = 0.05) -> None:
        self._poll_seconds = _require_positive_float(poll_seconds, "poll_seconds")
        self._lock = threading.Lock()
        self._buffer = bytearray()
        self._active: object | None = None
        self._closed = False

    def write(self, pcm16: bytes) -> None:
        with self._lock:
            if self._closed:
                raise VoicePrivacyError("Speaker playback sink is closed")
            if len(self._buffer) + len(pcm16) > self.MAX_BUFFER_BYTES:
                raise VoicePrivacyError("Speech audio exceeds the playback buffer limit")
            self._buffer.extend(pcm16)

    def drain(self, sample_rate_hz: int, should_stop: Callable[[], bool]) -> bool:
        """Play everything buffered; return False if stopped, closed or cancelled first."""
        rate = _require_positive_int(sample_rate_hz, "sample_rate_hz")
        with self._lock:
            if self._closed:
                return False
            pcm = bytes(self._buffer)
            self._buffer.clear()
        if not pcm:
            return True
        wav = _pcm16_to_wav_bytes(pcm, rate)
        temp_dir = Path(tempfile.mkdtemp(prefix="jarvis-playback-"))
        wav_path = temp_dir / "speech.wav"
        try:
            wav_path.write_bytes(wav)
            started: object | None = None
            with self._lock:
                if self._closed:
                    return False
                started = self._active = self._start(wav_path)
            while True:
                if should_stop():
                    return False
                with self._lock:
                    active = self._active
                if active is None:
                    return False
                if self._finished(active):
                    error = getattr(active, "error", None)
                    if error is not None:
                        raise VoicePrivacyError("Local audio playback failed") from error
                    return True
                time.sleep(self._poll_seconds)
        finally:
            self.stop()
            if isinstance(started, _MciPlayback):
                started.thread.join(timeout=_PLAYBACK_JOIN_SECONDS)
            still_playing = isinstance(started, _MciPlayback) and started.thread.is_alive()
            try:
                if not still_playing:  # file still open; temp-dir cleanup removes it later
                    _wipe_and_unlink(wav_path)
            except OSError:
                pass
            shutil.rmtree(temp_dir, ignore_errors=True)

    def stop(self) -> None:
        with self._lock:
            active, self._active = self._active, None
        if active is not None:
            self._halt(active)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._buffer.clear()
        self.stop()

    def _start(self, wav_path: Path) -> object:
        if sys.platform == "win32":
            playback = _MciPlayback(wav_path)
            playback.thread.start()
            return playback
        player = shutil.which("afplay" if sys.platform == "darwin" else "aplay")
        if player is None:
            raise VoiceAdapterUnavailableError("No local audio player (afplay/aplay) is installed")
        args = (
            [player, str(wav_path)] if sys.platform == "darwin" else [player, "-q", str(wav_path)]
        )
        return subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
        )

    def _finished(self, active: object) -> bool:
        if isinstance(active, subprocess.Popen):
            return active.poll() is not None
        if isinstance(active, _MciPlayback):
            return active.done.is_set()
        return True

    def _halt(self, active: object) -> None:
        if isinstance(active, subprocess.Popen):
            _terminate_process(active)
        elif isinstance(active, _MciPlayback):
            active.stop()
            active.thread.join(timeout=_PLAYBACK_JOIN_SECONDS)


class LocalVoiceSession:
    """Stateful local voice pipeline with volatile buffers, barge-in, and kill switches."""

    def __init__(
        self,
        sensors: SensorPrivacyController,
        *,
        policy: VoicePrivacyPolicy | None = None,
        mic_factory: Callable[[], DeviceHandle] | None = None,
        speaker_factory: Callable[[], DeviceHandle] | None = None,
        wake_detector: WakeWordDetector | None = None,
        vad: EnergyVadDetector | None = None,
        echo_rejector: EchoRejector | None = None,
        stt: SttAdapter | None = None,
        tts: TtsAdapter | None = None,
        audit: AuditLog | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.sensors = sensors
        self.policy = policy or VoicePrivacyPolicy()
        self._mic_factory = mic_factory
        self._speaker_factory = speaker_factory
        self._wake = wake_detector or ReferenceWakeWordDetector(
            self.policy.wake_phrases,
            cooldown_seconds=self.policy.wake_cooldown_seconds,
            clock=clock,
        )
        self._vad = vad or EnergyVadDetector(
            rms_threshold=self.policy.vad_rms_threshold,
            start_frames=self.policy.vad_start_frames,
            hangover_frames=self.policy.vad_hangover_frames,
        )
        self._echo = echo_rejector or EchoRejector(
            enabled=self.policy.echo_rejection_enabled,
            correlation_threshold=self.policy.echo_correlation_threshold,
            barge_in_rms_ratio=self.policy.echo_barge_in_rms_ratio,
            vad_rms_threshold=self.policy.vad_rms_threshold,
            tail_seconds=self.policy.echo_tail_seconds,
            max_reference_frames=self.policy.max_reference_frames,
            clock=clock,
        )
        self._stt: SttAdapter = stt or UnavailableSttAdapter()
        self._tts: TtsAdapter = tts or UnavailableTtsAdapter()
        self._audit = audit
        self._clock = clock

        self._lock = threading.RLock()
        self._state = VoiceState.IDLE
        self._mic_handle_id: str | None = None
        self._speaker_handle_id: str | None = None
        self._playback_sink: PlaybackSink | None = None
        self._awake = not self.policy.wake_word_enabled
        self._utterance_buffer = bytearray()
        self._barge_in_streak = 0
        self._barge_in_count = 0
        self._echo_rejected_count = 0
        self._playback_cancel = threading.Event()

        self._mic_abort_token = self.sensors.register_abort_callback(
            SensorKind.MICROPHONE, self._on_microphone_killed
        )
        self._speaker_abort_token = self.sensors.register_abort_callback(
            SensorKind.SPEAKER, self._on_speaker_killed
        )

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @property
    def state(self) -> VoiceState:
        with self._lock:
            return self._state

    @property
    def buffer_size(self) -> int:
        with self._lock:
            return len(self._utterance_buffer)

    def capabilities(self) -> dict[str, object]:
        return {
            "wake_word": self.policy.wake_word_enabled,
            "local_stt": bool(self._stt.available),
            "stt_engine": self._stt.engine_name,
            "local_tts": bool(self._tts.available),
            "tts_engine": self._tts.engine_name,
            "echo_rejection": self.policy.echo_rejection_enabled,
            "allow_barge_in": self.policy.allow_barge_in,
            "sensors": self.sensors.status()["sensors"],
        }

    def metrics(self) -> dict[str, object]:
        with self._lock:
            return {
                "state": self._state.value,
                "awake": self._awake,
                "volatile_buffer_bytes": len(self._utterance_buffer),
                "barge_in_count": self._barge_in_count,
                "echo_rejected_count": self._echo_rejected_count,
                "mic_handle_active": self._mic_handle_id is not None,
                "speaker_handle_active": self._speaker_handle_id is not None,
            }

    def _audit_event(
        self,
        actor: str,
        action: str,
        resource: str,
        details: dict[str, object] | None = None,
    ) -> None:
        if self._audit is not None:
            self._audit.append(actor, action, resource, details)

    def _on_microphone_killed(self) -> None:
        with self._lock:
            handle_id = self._mic_handle_id
            self._mic_handle_id = None
            _wipe_bytearray(self._utterance_buffer)
            self._vad.reset()
            self._wake.reset()
            self._barge_in_streak = 0
            self._awake = not self.policy.wake_word_enabled
            if self._state is not VoiceState.CLOSED:
                self._state = VoiceState.KILLED
        if handle_id is not None:
            self.sensors.release_handle(handle_id, reason="microphone_killed")

    def _on_speaker_killed(self) -> None:
        self._playback_cancel.set()
        try:
            self._tts.stop()
        except Exception as exc:  # noqa: BLE001 - ensure kill still wipes reference buffer and handle
            _LOGGER.debug("TTS stop failed during speaker kill: %s", type(exc).__name__)
        self._echo.clear()
        with self._lock:
            handle_id = self._speaker_handle_id
            self._speaker_handle_id = None
            if self._state is VoiceState.SPEAKING:
                self._state = VoiceState.KILLED
        if handle_id is not None:
            self.sensors.release_handle(handle_id, reason="speaker_killed")

    def _ensure_not_closed(self) -> None:
        if self._state is VoiceState.CLOSED:
            raise VoicePrivacyError("Voice session is closed")

    def _ensure_mic_ready(self) -> None:
        self._ensure_not_closed()
        if self.sensors.is_killed(SensorKind.MICROPHONE):
            raise SensorKilledError("microphone sensor is killed")

    def start_listening(self, *, actor: str = "system") -> VoiceState:
        with self._lock:
            self._ensure_mic_ready()
            if self._mic_handle_id is None and self._mic_factory is not None:
                handle_id, _ = self.sensors.open_sensor(
                    SensorKind.MICROPHONE, self._mic_factory, actor=actor
                )
                self._mic_handle_id = handle_id
            self._awake = not self.policy.wake_word_enabled
            if self._state in {VoiceState.IDLE, VoiceState.KILLED, VoiceState.BARGE_IN}:
                self._state = VoiceState.LISTENING
            return self._state

    def stop_listening(self, *, actor: str = "system") -> VoiceState:
        with self._lock:
            handle_id = self._mic_handle_id
            self._mic_handle_id = None
            _wipe_bytearray(self._utterance_buffer)
            self._vad.reset()
            self._barge_in_streak = 0
            self._awake = not self.policy.wake_word_enabled
            if self._state is not VoiceState.CLOSED:
                self._state = VoiceState.IDLE
            state = self._state
        if handle_id is not None:
            self.sensors.release_handle(handle_id, actor=actor, reason="stop_listening")
        return state

    def barge_in(self, *, actor: str = "user") -> bool:
        """Interrupt active TTS playback and switch back to listening."""
        with self._lock:
            self._ensure_not_closed()
            if self._state is not VoiceState.SPEAKING:
                return False
            self._state = VoiceState.BARGE_IN
            self._playback_cancel.set()
            speaker_handle_id = self._speaker_handle_id
            self._speaker_handle_id = None
            playback_sink, self._playback_sink = self._playback_sink, None
            self._barge_in_count += 1
            self._barge_in_streak = 0

        try:
            self._tts.stop()
        except Exception as exc:  # noqa: BLE001 - barge-in must never hang on failing TTS stop
            _LOGGER.debug("TTS stop failed during barge-in: %s", type(exc).__name__)
        self._echo.mark_playback_stopped()
        if playback_sink is not None:
            try:
                playback_sink.stop()
            except Exception as exc:  # noqa: BLE001 - barge-in must still release the speaker
                _LOGGER.debug("Playback stop failed during barge-in: %s", type(exc).__name__)
        if speaker_handle_id is not None:
            self.sensors.release_handle(speaker_handle_id, actor=actor, reason="barge_in")

        self._audit_event(actor, "os_shell.voice_barge_in", "voice:session", {})
        with self._lock:
            if self.sensors.is_killed(SensorKind.MICROPHONE):
                self._state = VoiceState.KILLED
            elif self._state is VoiceState.BARGE_IN:
                self._state = VoiceState.LISTENING
        return True

    def _finalize_utterance(self, *, actor: str) -> str:
        with self._lock:
            raw_audio = bytes(self._utterance_buffer)
            _wipe_bytearray(self._utterance_buffer)
            previous_state = self._state
            self._state = VoiceState.TRANSCRIBING
        try:
            self._ensure_mic_ready()
            transcript = self._stt.transcribe(raw_audio, self.policy.sample_rate_hz)
            self._ensure_mic_ready()
        finally:
            del raw_audio
            with self._lock:
                self._vad.reset()
                self._awake = not self.policy.wake_word_enabled
                if self.sensors.is_killed(SensorKind.MICROPHONE):
                    self._state = VoiceState.KILLED
                elif self._state is VoiceState.TRANSCRIBING:
                    self._state = (
                        VoiceState.LISTENING
                        if previous_state is not VoiceState.CLOSED
                        else VoiceState.CLOSED
                    )
        sanitized = (
            redact_sensitive_text(transcript)
            if self.policy.redact_audit_transcripts
            else transcript
        )
        self._audit_event(
            actor,
            "os_shell.voice_transcribed",
            "voice:stt",
            {"chars": len(sanitized), "engine": self._stt.engine_name},
        )
        return transcript

    def transcribe_pcm16(
        self,
        pcm16: bytes | bytearray | memoryview,
        *,
        sample_rate_hz: int | None = None,
        actor: str = "user",
    ) -> str:
        """Transcribe one bounded PCM16 buffer locally and wipe volatile audio bytes."""
        if not isinstance(pcm16, (bytes, bytearray, memoryview)):
            raise TypeError("pcm16 must be bytes-like")
        rate = (
            self.policy.sample_rate_hz
            if sample_rate_hz is None
            else _require_positive_int(sample_rate_hz, "sample_rate_hz")
        )
        if len(pcm16) == 0 or len(pcm16) % 2 != 0:
            raise ValueError("PCM16 audio must contain a non-empty even number of bytes")
        if len(pcm16) > self.policy.max_utterance_bytes:
            raise ValueError("PCM16 utterance exceeds max_utterance_bytes")

        opened_temp_handle = False
        temp_handle_id: str | None = None
        volatile = bytearray(pcm16)
        with self._lock:
            self._ensure_mic_ready()
            if self._mic_handle_id is None and self._mic_factory is not None:
                temp_handle_id, _ = self.sensors.open_sensor(
                    SensorKind.MICROPHONE, self._mic_factory, actor=actor
                )
                self._mic_handle_id = temp_handle_id
                opened_temp_handle = True
            previous_state = self._state
            self._state = VoiceState.TRANSCRIBING
        try:
            transcript = self._stt.transcribe(bytes(volatile), rate)
            self._ensure_mic_ready()
        finally:
            _wipe_bytearray(volatile)
            with self._lock:
                if opened_temp_handle and self._mic_handle_id == temp_handle_id:
                    self._mic_handle_id = None
                else:
                    temp_handle_id = None
                if self.sensors.is_killed(SensorKind.MICROPHONE):
                    self._state = VoiceState.KILLED
                elif self._state is VoiceState.TRANSCRIBING:
                    self._state = (
                        previous_state
                        if previous_state is not VoiceState.CLOSED
                        else VoiceState.CLOSED
                    )
            if temp_handle_id is not None:
                self.sensors.release_handle(
                    temp_handle_id, actor=actor, reason="transcribe_complete"
                )

        sanitized = (
            redact_sensitive_text(transcript)
            if self.policy.redact_audit_transcripts
            else transcript
        )
        self._audit_event(
            actor,
            "os_shell.voice_transcribed",
            "voice:stt",
            {"chars": len(sanitized), "engine": self._stt.engine_name},
        )
        return transcript

    def trigger_wake_from_transcript(
        self, text: str, *, actor: str = "user"
    ) -> WakeWordMatch | None:
        """Evaluate a transcript snippet for wake-word activation when mic is active."""
        with self._lock:
            self._ensure_mic_ready()
            match = self._wake.detect_transcript(text)
            if match is None:
                return None
            self._awake = True
            if self._state in {VoiceState.IDLE, VoiceState.KILLED}:
                self._state = VoiceState.LISTENING
        self._audit_event(
            actor,
            "os_shell.voice_wake_detected",
            "voice:wake",
            {"phrase": match.phrase},
        )
        return match

    def process_audio_frame(
        self,
        frame: bytes | bytearray | memoryview,
        *,
        actor: str = "user",
    ) -> VoiceFrameResult:
        with self._lock:
            self._ensure_mic_ready()
            if self._state in {VoiceState.IDLE, VoiceState.KILLED}:
                self.start_listening(actor=actor)

        echo_result = self._echo.check(frame)
        if echo_result.is_echo:
            with self._lock:
                self._echo_rejected_count += 1
                self._barge_in_streak = 0
                return VoiceFrameResult(
                    state=self._state,
                    accepted=False,
                    echo_rejected=True,
                    utterance_bytes=len(self._utterance_buffer),
                )

        barge_in_triggered = False
        wake_matched: str | None = None

        with self._lock:
            self._ensure_mic_ready()
            vad_state = self._vad.process_frame(frame)

            if self._state is VoiceState.SPEAKING:
                if not self.policy.allow_barge_in:
                    return VoiceFrameResult(
                        state=self._state,
                        accepted=False,
                        vad=vad_state,
                        utterance_bytes=len(self._utterance_buffer),
                    )
                wake_hit = self._wake.detect_audio(frame) if self.policy.wake_word_enabled else None
                if wake_hit is not None:
                    wake_matched = wake_hit.phrase
                    self._awake = True
                if vad_state.frame_active or wake_hit is not None:
                    self._barge_in_streak += 1
                else:
                    self._barge_in_streak = 0

                if self._barge_in_streak >= self.policy.barge_in_frames or wake_hit is not None:
                    barge_in_triggered = self.barge_in(actor=actor)
                    self._awake = True
                    if vad_state.in_speech:
                        self._state = VoiceState.CAPTURING_SPEECH
                else:
                    return VoiceFrameResult(
                        state=self._state,
                        accepted=False,
                        vad=vad_state,
                        utterance_bytes=len(self._utterance_buffer),
                    )

            if not self._awake:
                wake_hit = self._wake.detect_audio(frame)
                if wake_hit is None:
                    return VoiceFrameResult(
                        state=self._state,
                        accepted=False,
                        vad=vad_state,
                        utterance_bytes=len(self._utterance_buffer),
                    )
                wake_matched = wake_hit.phrase
                self._awake = True
                self._audit_event(
                    actor,
                    "os_shell.voice_wake_detected",
                    "voice:wake",
                    {"phrase": wake_hit.phrase},
                )

            if vad_state.speech_started or (barge_in_triggered and vad_state.in_speech):
                self._state = VoiceState.CAPTURING_SPEECH

            if self._state is VoiceState.CAPTURING_SPEECH:
                raw_bytes = bytes(frame)
                remaining = self.policy.max_utterance_bytes - len(self._utterance_buffer)
                if remaining > 0:
                    self._utterance_buffer.extend(raw_bytes[:remaining])
                cap_reached = len(self._utterance_buffer) >= self.policy.max_utterance_bytes
                should_transcribe = vad_state.speech_ended or cap_reached
                buffered_size = len(self._utterance_buffer)
            else:
                should_transcribe = False
                buffered_size = len(self._utterance_buffer)

        transcript: str | None = None
        if should_transcribe and buffered_size > 0:
            transcript = self._finalize_utterance(actor=actor)

        with self._lock:
            return VoiceFrameResult(
                state=self._state,
                accepted=True,
                barge_in_triggered=barge_in_triggered,
                wake_word_matched=wake_matched,
                vad=vad_state,
                transcript=transcript,
                utterance_bytes=len(self._utterance_buffer),
            )

    def _should_stop_playback(self) -> bool:
        return self._playback_cancel.is_set() or self.sensors.is_killed(SensorKind.SPEAKER)

    def _playback_rate(self) -> int:
        if getattr(self._tts, "available", False) is not True:
            raise VoiceAdapterUnavailableError("No local TTS engine is installed")
        rate = getattr(self._tts, "output_sample_rate_hz", None)
        if isinstance(rate, bool) or not isinstance(rate, int) or rate <= 0:
            raise VoicePrivacyError("TTS engine does not report its output sample rate")
        return rate

    def speak(
        self,
        text: str,
        *,
        on_chunk: Callable[[bytes], None] | None = None,
        actor: str = "assistant",
    ) -> dict[str, object]:
        """Stream local TTS synthesis while feeding echo reference and supporting barge-in."""
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Speech text must be non-empty")
        with self._lock:
            self._ensure_not_closed()
            if self.sensors.is_killed(SensorKind.SPEAKER):
                raise SensorKilledError("speaker sensor is killed")
            self._playback_cancel.clear()
            sink: PlaybackSink | None = None
            if self._speaker_handle_id is None and self._speaker_factory is not None:
                handle_id, speaker_handle = self.sensors.open_sensor(
                    SensorKind.SPEAKER, self._speaker_factory, actor=actor
                )
                self._speaker_handle_id = handle_id
                if isinstance(speaker_handle, _TrackedHandle):
                    speaker_handle = speaker_handle.handle
                if _is_playback_sink(speaker_handle):
                    sink = speaker_handle
                    self._playback_sink = sink
            self._state = VoiceState.SPEAKING

        self._echo.start_playback()
        chunks_sent = 0
        bytes_sent = 0
        interrupted = False
        try:
            rate = self._playback_rate() if sink is not None else 0
            for chunk in self._tts.synthesize(text):
                if self._playback_cancel.is_set() or self.sensors.is_killed(SensorKind.SPEAKER):
                    interrupted = True
                    break
                self._echo.push_reference(chunk)
                if on_chunk is not None:
                    on_chunk(chunk)
                if sink is not None:
                    sink.write(chunk)
                chunks_sent += 1
                bytes_sent += len(chunk)
                if self._playback_cancel.is_set() or self.sensors.is_killed(SensorKind.SPEAKER):
                    interrupted = True
                    break
            if (
                sink is not None
                and not interrupted
                and not sink.drain(rate, self._should_stop_playback)
            ):
                interrupted = True
        finally:
            self._echo.mark_playback_stopped()
            with self._lock:
                speaker_handle_id = self._speaker_handle_id
                self._speaker_handle_id = None
                self._playback_sink = None
                if self.sensors.is_killed(SensorKind.SPEAKER):
                    self._state = VoiceState.KILLED
                elif self._state is VoiceState.SPEAKING:
                    self._state = (
                        VoiceState.LISTENING if self._mic_handle_id is not None else VoiceState.IDLE
                    )
            if speaker_handle_id is not None:
                self.sensors.release_handle(
                    speaker_handle_id,
                    actor=actor,
                    reason="barge_in" if interrupted else "playback_complete",
                )

        if self.sensors.is_killed(SensorKind.SPEAKER):
            raise SensorKilledError("speaker sensor was killed during playback")
        return {
            "completed": not interrupted,
            "interrupted": interrupted,
            "chunks": chunks_sent,
            "bytes": bytes_sent,
        }

    async def speak_async(
        self,
        text: str,
        *,
        chunks: AsyncIterator[bytes] | None = None,
        sample_rate_hz: int | None = None,
        on_chunk: Callable[[bytes], None] | None = None,
        actor: str = "assistant",
    ) -> dict[str, object]:
        """Async TTS playback supporting cooperative cancellation and speaker kill switch."""
        if not isinstance(text, str) or not text.strip():
            raise ValueError("Speech text must be non-empty")
        with self._lock:
            self._ensure_not_closed()
            if self.sensors.is_killed(SensorKind.SPEAKER):
                raise SensorKilledError("speaker sensor is killed")
            self._playback_cancel.clear()
            sink: PlaybackSink | None = None
            if self._speaker_handle_id is None and self._speaker_factory is not None:
                handle_id, speaker_handle = self.sensors.open_sensor(
                    SensorKind.SPEAKER, self._speaker_factory, actor=actor
                )
                self._speaker_handle_id = handle_id
                if isinstance(speaker_handle, _TrackedHandle):
                    speaker_handle = speaker_handle.handle
                if _is_playback_sink(speaker_handle):
                    sink = speaker_handle
                    self._playback_sink = sink
            self._state = VoiceState.SPEAKING

        self._echo.start_playback()
        chunks_sent = 0
        bytes_sent = 0
        interrupted = False
        try:
            if chunks is None:
                if sample_rate_hz is not None:
                    raise ValueError("sample_rate_hz only applies to caller-supplied chunks")
                rate = self._playback_rate() if sink is not None else 0
            elif sample_rate_hz is None:
                if sink is not None:
                    raise VoicePrivacyError(
                        "Caller-supplied chunks need sample_rate_hz for local playback"
                    )
                rate = 0
            else:
                rate = _require_positive_int(sample_rate_hz, "sample_rate_hz")
            if chunks is not None:
                async for chunk in chunks:
                    if self._playback_cancel.is_set() or self.sensors.is_killed(SensorKind.SPEAKER):
                        interrupted = True
                        break
                    self._echo.push_reference(chunk)
                    if on_chunk is not None:
                        on_chunk(chunk)
                    if sink is not None:
                        sink.write(chunk)
                    chunks_sent += 1
                    bytes_sent += len(chunk)
                    await asyncio.sleep(0)
            else:
                for chunk in self._tts.synthesize(text):
                    if self._playback_cancel.is_set() or self.sensors.is_killed(SensorKind.SPEAKER):
                        interrupted = True
                        break
                    self._echo.push_reference(chunk)
                    if on_chunk is not None:
                        on_chunk(chunk)
                    if sink is not None:
                        sink.write(chunk)
                    chunks_sent += 1
                    bytes_sent += len(chunk)
                    await asyncio.sleep(0)
            if (
                sink is not None
                and not interrupted
                and not await asyncio.to_thread(sink.drain, rate, self._should_stop_playback)
            ):
                interrupted = True
        except asyncio.CancelledError:
            self._playback_cancel.set()
            try:
                self._tts.stop()
            except Exception as exc:  # noqa: BLE001 - ensure speaker cleanup on task cancellation
                _LOGGER.debug("TTS stop failed during async cancellation: %s", type(exc).__name__)
            raise
        finally:
            self._echo.mark_playback_stopped()
            with self._lock:
                speaker_handle_id = self._speaker_handle_id
                self._speaker_handle_id = None
                self._playback_sink = None
                if self.sensors.is_killed(SensorKind.SPEAKER):
                    self._state = VoiceState.KILLED
                elif self._state is VoiceState.SPEAKING:
                    self._state = (
                        VoiceState.LISTENING if self._mic_handle_id is not None else VoiceState.IDLE
                    )
            if speaker_handle_id is not None:
                self.sensors.release_handle(
                    speaker_handle_id,
                    actor=actor,
                    reason="async_cleanup" if interrupted else "playback_complete",
                )

        if self.sensors.is_killed(SensorKind.SPEAKER):
            raise SensorKilledError("speaker sensor was killed during playback")
        return {
            "completed": not interrupted,
            "interrupted": interrupted,
            "chunks": chunks_sent,
            "bytes": bytes_sent,
        }

    def close(self, *, actor: str = "system") -> None:
        with self._lock:
            if self._state is VoiceState.CLOSED:
                return
            self._state = VoiceState.CLOSED
            self._playback_cancel.set()
            mic_handle_id = self._mic_handle_id
            speaker_handle_id = self._speaker_handle_id
            self._mic_handle_id = None
            self._speaker_handle_id = None
            _wipe_bytearray(self._utterance_buffer)
            self._vad.reset()
            self._barge_in_streak = 0

        self.sensors.unregister_abort_callback(SensorKind.MICROPHONE, self._mic_abort_token)
        self.sensors.unregister_abort_callback(SensorKind.SPEAKER, self._speaker_abort_token)
        self._echo.clear()

        for closer in (self._tts.stop, self._tts.close, self._stt.close, self._wake.close):
            try:
                closer()
            except Exception as exc:  # noqa: BLE001 - leak-free cleanup must continue through every resource
                _LOGGER.debug("Voice session closer failed: %s", type(exc).__name__)

        for handle_id in (mic_handle_id, speaker_handle_id):
            if handle_id is not None:
                self.sensors.release_handle(handle_id, actor=actor, reason="session_closed")

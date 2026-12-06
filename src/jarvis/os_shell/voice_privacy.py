"""Opt-in local voice pipeline and hardware sensor privacy controls.

Provides wake-word gating, deterministic voice-activity detection (VAD),
reference-aware echo rejection, barge-in interruption, bounded volatile audio
buffers, local STT/TTS adapter contracts, and per-sensor software kill switches
with guaranteed handle release and leak-free cleanup.

Importing this module opens no audio or camera devices and spawns no workers.
"""

from __future__ import annotations

import asyncio
import itertools
import logging
import math
import struct
import threading
import time
import uuid
from collections import deque
from collections.abc import AsyncIterator, Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, Self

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

    def synthesize(self, text: str) -> Iterator[bytes]:
        del text
        raise VoiceAdapterUnavailableError("No local TTS engine is installed")

    def stop(self) -> None:
        return None

    def close(self) -> None:
        return None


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
            self._barge_in_count += 1
            self._barge_in_streak = 0

        try:
            self._tts.stop()
        except Exception as exc:  # noqa: BLE001 - barge-in must never hang on failing TTS stop
            _LOGGER.debug("TTS stop failed during barge-in: %s", type(exc).__name__)
        self._echo.mark_playback_stopped()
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
            if self._speaker_handle_id is None and self._speaker_factory is not None:
                handle_id, _ = self.sensors.open_sensor(
                    SensorKind.SPEAKER, self._speaker_factory, actor=actor
                )
                self._speaker_handle_id = handle_id
            self._state = VoiceState.SPEAKING

        self._echo.start_playback()
        chunks_sent = 0
        bytes_sent = 0
        interrupted = False
        try:
            for chunk in self._tts.synthesize(text):
                if self._playback_cancel.is_set() or self.sensors.is_killed(SensorKind.SPEAKER):
                    interrupted = True
                    break
                self._echo.push_reference(chunk)
                if on_chunk is not None:
                    on_chunk(chunk)
                chunks_sent += 1
                bytes_sent += len(chunk)
                if self._playback_cancel.is_set() or self.sensors.is_killed(SensorKind.SPEAKER):
                    interrupted = True
                    break
        finally:
            self._echo.mark_playback_stopped()
            with self._lock:
                speaker_handle_id = self._speaker_handle_id
                self._speaker_handle_id = None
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
            if self._speaker_handle_id is None and self._speaker_factory is not None:
                handle_id, _ = self.sensors.open_sensor(
                    SensorKind.SPEAKER, self._speaker_factory, actor=actor
                )
                self._speaker_handle_id = handle_id
            self._state = VoiceState.SPEAKING

        self._echo.start_playback()
        chunks_sent = 0
        bytes_sent = 0
        interrupted = False
        try:
            if chunks is not None:
                async for chunk in chunks:
                    if self._playback_cancel.is_set() or self.sensors.is_killed(SensorKind.SPEAKER):
                        interrupted = True
                        break
                    self._echo.push_reference(chunk)
                    if on_chunk is not None:
                        on_chunk(chunk)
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
                    chunks_sent += 1
                    bytes_sent += len(chunk)
                    await asyncio.sleep(0)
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

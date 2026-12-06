from __future__ import annotations

import asyncio
import gc
import math
import struct
import threading
import weakref

import pytest

from jarvis.audit import AuditLog
from jarvis.database import Database
from jarvis.os_shell.voice_privacy import (
    EchoRejector,
    EnergyVadDetector,
    LocalVoiceSession,
    ReferenceWakeWordDetector,
    SensorKilledError,
    SensorKind,
    SensorPrivacyController,
    VoiceAdapterUnavailableError,
    VoicePrivacyPolicy,
    VoiceState,
    pcm16_rms,
)


def _tone_frame(amplitude: int, *, samples: int = 320, freq_cycles: float = 4.0) -> bytes:
    """Generate one deterministic little-endian PCM16 frame."""
    values = [
        max(
            -32768,
            min(32767, int(amplitude * math.sin(2.0 * math.pi * freq_cycles * i / samples))),
        )
        for i in range(samples)
    ]
    return struct.pack(f"<{samples}h", *values)


def _alt_tone_frame(amplitude: int, *, samples: int = 320) -> bytes:
    """Generate an orthogonal waveform (cosine/higher frequency) for double-talk tests."""
    values = [
        max(
            -32768,
            min(32767, int(amplitude * math.cos(2.0 * math.pi * 11.0 * i / samples))),
        )
        for i in range(samples)
    ]
    return struct.pack(f"<{samples}h", *values)


def _silence_frame(*, samples: int = 320) -> bytes:
    return b"\x00\x00" * samples


class FakeClock:
    def __init__(self, now: float = 100.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


class FakeHandle:
    def __init__(self, *, fail_close_times: int = 0) -> None:
        self.closed = False
        self.close_calls = 0
        self.fail_close_times = fail_close_times

    def close(self) -> None:
        self.close_calls += 1
        if self.fail_close_times > 0:
            self.fail_close_times -= 1
            raise OSError("device busy")
        self.closed = True


class FakeStt:
    engine_name = "fake-whisper"
    available = True

    def __init__(self, result: str = "turn on workspace", *, fail: bool = False) -> None:
        self.result = result
        self.fail = fail
        self.calls: list[tuple[int, int]] = []
        self.closed = False

    def transcribe(self, pcm16: bytes, sample_rate_hz: int) -> str:
        self.calls.append((len(pcm16), sample_rate_hz))
        if self.fail:
            raise RuntimeError("stt backend failed")
        return self.result

    def close(self) -> None:
        self.closed = True


class FakeTts:
    engine_name = "fake-piper"
    available = True

    def __init__(self, chunks: list[bytes], *, fail_stop: bool = False) -> None:
        self._chunks = chunks
        self.fail_stop = fail_stop
        self.stopped = False
        self.closed = False

    def synthesize(self, text: str):
        del text
        for chunk in self._chunks:
            if self.stopped:
                break
            yield chunk

    def stop(self) -> None:
        self.stopped = True
        if self.fail_stop:
            raise RuntimeError("stop failed")

    def close(self) -> None:
        self.closed = True


def _make_audit(tmp_path) -> tuple[Database, AuditLog]:
    database = Database(tmp_path / "voice-privacy.db")
    database.initialize()
    return database, AuditLog(database)


def test_policy_rejects_invalid_types_and_bounds() -> None:
    with pytest.raises(TypeError, match="sample_rate_hz"):
        VoicePrivacyPolicy(sample_rate_hz=True)
    with pytest.raises(ValueError, match="vad_rms_threshold"):
        VoicePrivacyPolicy(vad_rms_threshold=1.5)
    with pytest.raises(TypeError, match="wake_word_enabled"):
        VoicePrivacyPolicy(wake_word_enabled="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="pcm16|even"):
        pcm16_rms(b"\x01\x02\x03")


def test_sensor_kill_switches_release_handles_and_retry_failed_closes(tmp_path) -> None:
    db, audit = _make_audit(tmp_path)
    try:
        clock = FakeClock()
        sensors = SensorPrivacyController(audit=audit, clock=clock)
        mic = FakeHandle()
        cam = FakeHandle(fail_close_times=1)
        spk = FakeHandle()

        mic_id, _ = sensors.open_sensor(SensorKind.MICROPHONE, lambda: mic, actor="user")
        cam_id, _ = sensors.open_sensor(SensorKind.CAMERA, lambda: cam, actor="user")
        spk_id, _ = sensors.open_sensor(SensorKind.SPEAKER, lambda: spk, actor="user")
        assert set(sensors.active_handle_ids()) == {mic_id, cam_id, spk_id}

        cam_kill = sensors.kill(SensorKind.CAMERA, reason="hardware_privacy_toggle", actor="user")
        assert cam_kill["killed"] is True
        assert cam_kill["failed_closes"] == 1
        assert cam.closed is False
        assert sensors.failed_close_ids() == (cam_id,)

        # Killed camera refuses new acquisition and closes any returned handle immediately.
        leaked_candidate = FakeHandle()
        with pytest.raises(SensorKilledError, match="camera"):
            sensors.open_sensor(SensorKind.CAMERA, lambda: leaked_candidate, actor="user")
        assert leaked_candidate.closed is False  # factory never called because kill check is first

        rejected = FakeHandle()
        with pytest.raises(SensorKilledError, match="camera"):
            sensors.register_handle(SensorKind.CAMERA, rejected, actor="user")
        assert rejected.closed is True

        retry = sensors.retry_failed_closes(actor="system")
        assert retry == {"retried": 1, "closed": 1, "remaining_failed": 0}
        assert cam.closed is True
        assert sensors.failed_close_ids() == ()

        all_kill = sensors.kill_all(actor="user")
        assert all_kill["microphone"]["released_handles"] == 1
        assert all_kill["speaker"]["released_handles"] == 1
        assert mic.closed is True
        assert spk.closed is True
        assert sensors.active_handle_ids() == ()

        sensors.enable(SensorKind.MICROPHONE, actor="user")
        reopened = FakeHandle()
        reopened_id, _ = sensors.open_sensor(SensorKind.MICROPHONE, lambda: reopened, actor="user")
        assert sensors.active_handle_ids(SensorKind.MICROPHONE) == (reopened_id,)

        close_summary = sensors.close(actor="system")
        assert close_summary["closed"] is True
        assert close_summary["failed_closes"] == 0
        assert reopened.closed is True
        assert audit.verify()["valid"] is True
    finally:
        db.close()


def test_vad_hysteresis_and_echo_rejection_with_double_talk() -> None:
    clock = FakeClock()
    vad = EnergyVadDetector(rms_threshold=0.03, start_frames=2, hangover_frames=2)
    silence = _silence_frame()
    speech = _tone_frame(8000)

    assert not vad.process_frame(silence).in_speech
    # Single spike does not trigger speech.
    assert not vad.process_frame(speech).speech_started
    assert not vad.process_frame(silence).in_speech

    assert not vad.process_frame(speech).speech_started
    started = vad.process_frame(speech)
    assert started.speech_started is True
    assert started.in_speech is True
    assert vad.process_frame(silence).speech_ended is False
    ended = vad.process_frame(silence)
    assert ended.speech_ended is True
    assert ended.in_speech is False

    echo = EchoRejector(
        correlation_threshold=0.65,
        barge_in_rms_ratio=1.6,
        vad_rms_threshold=0.03,
        tail_seconds=0.3,
        clock=clock,
    )
    tts_ref = _tone_frame(10_000, freq_cycles=4.0)
    echo.push_reference(tts_ref)

    # Attenuated and 2-sample delayed acoustic echo must be rejected.
    delayed_samples = struct.unpack("<320h", _tone_frame(6_000, freq_cycles=4.0))
    shifted_echo = struct.pack("<320h", *([0, 0] + list(delayed_samples[:-2])))
    res_echo = echo.check(shifted_echo)
    assert res_echo.is_echo is True
    assert res_echo.reason == "correlated_echo"
    assert res_echo.correlation >= 0.65

    # Loud orthogonal user speech during playback must pass through for barge-in.
    user_voice = _alt_tone_frame(20_000)
    res_user = echo.check(user_voice)
    assert res_user.is_echo is False

    # Echo tail blocks residual echo right after playback stops, then clears after tail expires.
    echo.mark_playback_stopped()
    clock.advance(0.1)
    assert echo.check(shifted_echo).is_echo is True
    clock.advance(0.3)
    assert echo.check(shifted_echo).is_echo is False


def test_wake_word_cooldown_and_session_gating(tmp_path) -> None:
    db, audit = _make_audit(tmp_path)
    try:
        clock = FakeClock()
        sensors = SensorPrivacyController(audit=audit, clock=clock)
        stt = FakeStt("open status")
        wake_frame = _tone_frame(7000)
        scorer_calls = 0

        def scorer(frame: bytes):
            nonlocal scorer_calls
            scorer_calls += 1
            return ("hey jarvis", 0.95) if frame == wake_frame else None

        detector = ReferenceWakeWordDetector(
            ("hey jarvis",),
            cooldown_seconds=1.5,
            audio_scorer=scorer,
            clock=clock,
        )
        policy = VoicePrivacyPolicy(
            wake_word_enabled=True,
            vad_rms_threshold=0.03,
            vad_start_frames=2,
            vad_hangover_frames=1,
        )
        mic = FakeHandle()
        session = LocalVoiceSession(
            sensors,
            policy=policy,
            mic_factory=lambda: mic,
            wake_detector=detector,
            stt=stt,
            audit=audit,
            clock=clock,
        )
        session.start_listening(actor="user")

        # Speech before wake word is ignored.
        ignored = session.process_audio_frame(_tone_frame(9000))
        assert ignored.accepted is False
        assert session.buffer_size == 0

        # Wake word unlocks capture; subsequent frames record and transcribe.
        woke = session.process_audio_frame(wake_frame)
        assert woke.accepted is True
        assert woke.wake_word_matched == "hey jarvis"
        session.process_audio_frame(_tone_frame(9000))
        done = session.process_audio_frame(_silence_frame())
        assert done.transcript == "open status"
        assert session.buffer_size == 0

        # Cooldown prevents immediate re-trigger.
        assert detector.detect_transcript("hey jarvis") is None
        clock.advance(2.0)
        assert detector.detect_transcript("Hey   Jarvis check") is not None

        session.close()
        assert mic.closed is True
        assert audit.verify()["valid"] is True
    finally:
        db.close()


def test_barge_in_interrupts_tts_and_rejects_echo_while_preserving_audit(tmp_path) -> None:
    db, audit = _make_audit(tmp_path)
    try:
        clock = FakeClock()
        sensors = SensorPrivacyController(audit=audit, clock=clock)
        tts_chunk = _tone_frame(10_000, freq_cycles=4.0)
        tts = FakeTts([tts_chunk for _ in range(10)])
        stt = FakeStt("stop and check token=supersecret123")
        mic_handle = FakeHandle()
        spk_handle = FakeHandle()
        policy = VoicePrivacyPolicy(
            wake_word_enabled=False,
            vad_rms_threshold=0.03,
            vad_start_frames=2,
            vad_hangover_frames=1,
            barge_in_frames=2,
        )
        session = LocalVoiceSession(
            sensors,
            policy=policy,
            mic_factory=lambda: mic_handle,
            speaker_factory=lambda: spk_handle,
            stt=stt,
            tts=tts,
            audit=audit,
            clock=clock,
        )
        session.start_listening(actor="user")

        playback_ready = threading.Event()
        playback_result: dict[str, object] = {}

        def _run_tts() -> None:
            def _on_chunk(_chunk: bytes) -> None:
                playback_ready.set()
                threading.Event().wait(0.03)

            playback_result.update(session.speak("Reading briefing", on_chunk=_on_chunk))

        thread = threading.Thread(target=_run_tts)
        thread.start()
        assert playback_ready.wait(timeout=2.0)

        # Correlated echo during TTS playback must be rejected and NOT trigger barge-in.
        echo_res = session.process_audio_frame(_tone_frame(6_000, freq_cycles=4.0))
        assert echo_res.echo_rejected is True
        assert echo_res.barge_in_triggered is False

        # Orthogonal loud user speech triggers barge-in on 2nd frame and interrupts TTS.
        first_speech = session.process_audio_frame(_alt_tone_frame(20_000))
        assert first_speech.barge_in_triggered is False
        second_speech = session.process_audio_frame(_alt_tone_frame(20_000))
        assert second_speech.barge_in_triggered is True
        assert session.state is VoiceState.CAPTURING_SPEECH

        thread.join(timeout=2.0)
        assert not thread.is_alive()
        assert playback_result["interrupted"] is True
        assert tts.stopped is True
        assert spk_handle.closed is True

        # Finish user utterance and verify sensitive token is redacted in audit metadata (only count logged).
        clock.advance(0.5)
        final_res = session.process_audio_frame(_silence_frame())
        assert final_res.transcript == "stop and check token=supersecret123"
        assert session.buffer_size == 0
        entries = audit.list(limit=20)
        serialized = str(entries)
        assert "supersecret123" not in serialized
        assert any(e["action"] == "os_shell.voice_barge_in" for e in entries)

        session.close()
        assert mic_handle.closed is True
        assert sensors.active_handle_ids() == ()
        assert audit.verify()["valid"] is True
    finally:
        db.close()


def test_unavailable_adapters_and_bounded_buffer_wipe_on_error(tmp_path) -> None:
    db, audit = _make_audit(tmp_path)
    try:
        sensors = SensorPrivacyController(audit=audit)
        with LocalVoiceSession(sensors, audit=audit) as default_session:
            caps = default_session.capabilities()
            assert caps["local_stt"] is False
            assert caps["local_tts"] is False
            with pytest.raises(VoiceAdapterUnavailableError):
                default_session.speak("hello")

        # Bounded utterance cap wipes buffer even when STT raises.
        failing_stt = FakeStt(fail=True)
        policy = VoicePrivacyPolicy(
            vad_rms_threshold=0.03,
            vad_start_frames=1,
            vad_hangover_frames=2,
            max_utterance_bytes=1280,
        )
        with LocalVoiceSession(
            sensors, policy=policy, stt=failing_stt, audit=audit
        ) as bounded_session:
            bounded_session.start_listening()
            bounded_session.process_audio_frame(_tone_frame(9000))  # 640 bytes
            with pytest.raises(RuntimeError, match="stt backend failed"):
                bounded_session.process_audio_frame(_tone_frame(9000))  # hits 1280 cap
            assert bounded_session.buffer_size == 0
            assert failing_stt.calls == [(1280, 16000)]
    finally:
        db.close()


@pytest.mark.asyncio
async def test_async_speak_cancellation_and_kill_switch_leak_free_cleanup(tmp_path) -> None:
    db, audit = _make_audit(tmp_path)
    try:
        sensors = SensorPrivacyController(audit=audit)
        spk_handle = FakeHandle()
        mic_handle = FakeHandle()
        tts = FakeTts([_tone_frame(8000) for _ in range(50)])

        async def _exercise_session() -> weakref.ref[LocalVoiceSession]:
            session = LocalVoiceSession(
                sensors,
                mic_factory=lambda: mic_handle,
                speaker_factory=lambda: spk_handle,
                tts=tts,
                audit=audit,
            )
            session.start_listening()
            assert len(sensors.active_handle_ids(SensorKind.MICROPHONE)) == 1

            async def slow_chunks():
                for _ in range(20):
                    yield _tone_frame(8000)
                    await asyncio.sleep(0.05)

            task = asyncio.create_task(session.speak_async("long reply", chunks=slow_chunks()))
            await asyncio.sleep(0.02)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

            assert spk_handle.closed is True
            assert tts.stopped is True
            assert sensors.active_handle_ids(SensorKind.SPEAKER) == ()

            # Correlated tail echo right after cancellation is still rejected;
            # orthogonal loud user speech enters capture and is wiped on mic kill.
            assert session.process_audio_frame(_tone_frame(9000)).echo_rejected is True
            session.process_audio_frame(_alt_tone_frame(20_000))
            session.process_audio_frame(_alt_tone_frame(20_000))
            assert session.buffer_size > 0
            sensors.kill(SensorKind.MICROPHONE, actor="user")
            assert mic_handle.closed is True
            assert session.buffer_size == 0
            assert session.state is VoiceState.KILLED
            with pytest.raises(SensorKilledError):
                session.process_audio_frame(_tone_frame(9000))

            ref = weakref.ref(session)
            session.close()
            return ref

        # Session close leaves zero callback or handle leaks; weakref can be collected.
        session_ref = await _exercise_session()
        await asyncio.sleep(0)
        gc.collect()
        assert session_ref() is None
        assert sensors.active_handle_ids() == ()
        assert audit.verify()["valid"] is True
    finally:
        db.close()

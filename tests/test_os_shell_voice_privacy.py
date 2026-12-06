from __future__ import annotations

import asyncio
import contextlib
import gc
import io
import math
import struct
import subprocess
import sys
import threading
import time
import wave
import weakref
from pathlib import Path
from types import SimpleNamespace

import pytest

from jarvis.audit import AuditLog
from jarvis.database import Database
from jarvis.os_shell.voice_privacy import (
    EchoRejector,
    EnergyVadDetector,
    FasterWhisperSttAdapter,
    LocalVoiceSession,
    MacOsSayTtsAdapter,
    PiperTtsAdapter,
    ReferenceWakeWordDetector,
    SensorKilledError,
    SensorKind,
    SensorPrivacyController,
    VoiceAdapterUnavailableError,
    VoicePrivacyPolicy,
    VoiceState,
    WhisperCliSttAdapter,
    WindowsSpeechSttAdapter,
    WindowsSpeechTtsAdapter,
    discover_local_voice_adapters,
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


def _write_wav_file(path: Path, pcm16: bytes, *, sample_rate_hz: int = 16_000) -> None:
    with wave.open(str(path), "wb") as handle:
        handle.setnchannels(1)
        handle.setsampwidth(2)
        handle.setframerate(sample_rate_hz)
        handle.writeframes(pcm16)


@pytest.mark.skipif(
    sys.platform != "darwin" or not Path("/usr/bin/say").is_file(),
    reason="Real macOS /usr/bin/say integration check",
)
def test_macos_say_tts_adapter_and_session_speak_live(tmp_path: Path) -> None:
    db = Database(tmp_path / "voice-say.db")
    db.initialize()
    try:
        audit = AuditLog(db)
        sensors = SensorPrivacyController(audit=audit)
        speaker_handle = FakeHandle()
        tts = MacOsSayTtsAdapter(chunk_bytes=640)
        assert tts.available is True
        session = LocalVoiceSession(
            sensors,
            speaker_factory=lambda: speaker_handle,
            tts=tts,
            audit=audit,
        )
        observed_chunks: list[bytes] = []
        result = session.speak("JARVIS online", on_chunk=observed_chunks.append, actor="tester")
        assert result["completed"] is True
        assert result["interrupted"] is False
        assert result["chunks"] > 0
        assert result["bytes"] > 0
        assert len(observed_chunks) == result["chunks"]
        assert all(len(chunk) % 2 == 0 for chunk in observed_chunks)
        assert speaker_handle.closed is True
        assert sensors.active_handle_ids(SensorKind.SPEAKER) == ()
        session.close()
        assert audit.verify()["valid"] is True
    finally:
        db.close()


def test_local_stt_and_tts_subprocess_adapters_and_discovery(tmp_path: Path, monkeypatch) -> None:
    fake_cli = tmp_path / "whisper-cli"
    fake_cli.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_model = tmp_path / "ggml-base.en.bin"
    fake_model.write_bytes(b"model")
    fake_piper = tmp_path / "piper"
    fake_piper.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_piper_model = tmp_path / "en_US.onnx"
    fake_piper_model.write_bytes(b"onnx")
    voice_env = {
        "JARVIS_WHISPER_CLI": str(fake_cli),
        "JARVIS_WHISPER_MODEL": str(fake_model),
        "JARVIS_PIPER_BIN": str(fake_piper),
        "JARVIS_PIPER_MODEL": str(fake_piper_model),
    }
    _no_rate_stt, no_rate_tts = discover_local_voice_adapters(env=voice_env)
    assert not (isinstance(no_rate_tts, PiperTtsAdapter) and no_rate_tts.available)
    (tmp_path / "en_US.onnx.json").write_text('{"audio": {"sample_rate": 22050}}', encoding="utf-8")

    stt, tts = discover_local_voice_adapters(
        env={
            "JARVIS_WHISPER_CLI": str(fake_cli),
            "JARVIS_WHISPER_MODEL": str(fake_model),
            "JARVIS_PIPER_BIN": str(fake_piper),
            "JARVIS_PIPER_MODEL": str(fake_piper_model),
        }
    )
    assert isinstance(stt, WhisperCliSttAdapter)
    assert isinstance(tts, PiperTtsAdapter)
    assert stt.available is True and tts.available is True
    assert tts.output_sample_rate_hz == 22_050

    disabled_stt, disabled_tts = discover_local_voice_adapters(
        env={"JARVIS_LOCAL_STT": "none", "JARVIS_LOCAL_TTS": "disabled"}
    )
    assert disabled_stt.available is False and disabled_stt.engine_name == "none"
    assert disabled_tts.available is False and disabled_tts.engine_name == "none"

    class FakeWhisperProc:
        def __init__(self, command, **_kwargs) -> None:
            self.command = command
            self.returncode = 0

        def poll(self):
            return self.returncode

        def communicate(self, timeout=None):
            del timeout
            wav_file = Path(self.command[self.command.index("-f") + 1])
            assert wav_file.is_file()
            return b"status report\n", b""

    monkeypatch.setattr(subprocess, "Popen", FakeWhisperProc)
    assert stt.transcribe(_tone_frame(7000), 16_000) == "status report"

    raw_pcm = _tone_frame(9000, samples=320) + _tone_frame(5000, samples=160)

    class FakePiperProc:
        def __init__(self, command, **_kwargs) -> None:
            self.command = command
            self.stdin = io.BytesIO()
            self.stdout = io.BytesIO(raw_pcm)
            self.stderr = io.BytesIO()
            self.returncode = 0

        def poll(self):
            return 0

        def wait(self, timeout=None):
            del timeout
            return 0

    monkeypatch.setattr(subprocess, "Popen", FakePiperProc)
    chunks = list(tts.synthesize("systems nominal"))
    assert b"".join(chunks) == raw_pcm

    # Windows System.Speech STT/TTS adapters write and clean up ephemeral WAV files via env var.
    fake_ps = tmp_path / "powershell.exe"
    fake_ps.write_text("ps", encoding="utf-8")
    monkeypatch.setattr(sys, "platform", "win32")

    win_tts = WindowsSpeechTtsAdapter(powershell_executable=fake_ps, chunk_bytes=320)
    win_stt = WindowsSpeechSttAdapter(powershell_executable=fake_ps)
    assert win_tts.available is True and win_stt.available is True

    class FakeWinSpeechProc:
        def __init__(self, command, **kwargs) -> None:
            del command
            env = kwargs["env"]
            self._wav_path = Path(env["JARVIS_VOICE_WAV_PATH"])
            self.stdin = io.BytesIO()
            self.stderr = io.BytesIO()
            self.returncode = 0
            if "SpeechSynthesizer" in kwargs.get("command_str", ""):
                _write_wav_file(self._wav_path, raw_pcm)

        def poll(self):
            return 0

        def communicate(self, timeout=None):
            del timeout
            assert self._wav_path.is_file()
            return b"windows voice ok", b""

    def fake_win_popen(command, **kwargs):
        proc = FakeWinSpeechProc(command, env=kwargs["env"], command_str=command[-1])
        if "SpeechSynthesizer" in command[-1]:
            _write_wav_file(Path(kwargs["env"]["JARVIS_VOICE_WAV_PATH"]), raw_pcm)
        return proc

    monkeypatch.setattr(subprocess, "Popen", fake_win_popen)
    assert b"".join(win_tts.synthesize("hello windows")) == raw_pcm
    assert win_stt.transcribe(raw_pcm, 16_000) == "windows voice ok"


def test_faster_whisper_adapter_and_session_transcribe_pcm16(tmp_path: Path, monkeypatch) -> None:
    model_dir = tmp_path / "fw-model"
    model_dir.mkdir()
    loaded_args: list[dict[str, object]] = []

    class FakeModel:
        def __init__(self, path: str, **kwargs) -> None:
            loaded_args.append({"path": path, **kwargs})

        def transcribe(self, audio_io: io.BytesIO, *, language: str):
            assert language == "en"
            with wave.open(audio_io, "rb") as wav_file:
                assert wav_file.getframerate() == 16_000
                assert wav_file.getsampwidth() == 2
            return [SimpleNamespace(text=" hello "), SimpleNamespace(text="jarvis ")], None

    fake_module = SimpleNamespace(WhisperModel=FakeModel)
    monkeypatch.setitem(sys.modules, "faster_whisper", fake_module)
    monkeypatch.setattr(
        "jarvis.os_shell.voice_privacy.importlib.util.find_spec",
        lambda name: object() if name == "faster_whisper" else None,
    )

    stt = FasterWhisperSttAdapter(model_path=model_dir)
    assert stt.available is True

    db = Database(tmp_path / "transcribe.db")
    db.initialize()
    try:
        audit = AuditLog(db)
        sensors = SensorPrivacyController(audit=audit)
        mic_handle = FakeHandle()
        session = LocalVoiceSession(
            sensors,
            mic_factory=lambda: mic_handle,
            stt=stt,
            audit=audit,
        )
        pcm = bytearray(_tone_frame(9000))
        transcript = session.transcribe_pcm16(pcm, sample_rate_hz=16_000, actor="tester")
        assert transcript == "hello jarvis"
        assert loaded_args == [
            {
                "path": str(model_dir),
                "device": "cpu",
                "compute_type": "int8",
                "local_files_only": True,
            }
        ]
        assert mic_handle.closed is True
        assert sensors.active_handle_ids(SensorKind.MICROPHONE) == ()

        sensors.kill(SensorKind.MICROPHONE, actor="tester")
        with pytest.raises(SensorKilledError):
            session.transcribe_pcm16(_tone_frame(9000))
        session.close()
        assert audit.verify()["valid"] is True
    finally:
        db.close()


class _RecordingSink:
    def __init__(self) -> None:
        self.events: list[object] = []
        self.buffer = bytearray()
        self.on_drain = None
        self.close_count = 0

    def write(self, pcm16: bytes) -> None:
        self.events.append("write")
        self.buffer.extend(pcm16)

    def drain(self, sample_rate_hz, should_stop) -> bool:
        self.events.append(("drain", sample_rate_hz, bytes(self.buffer)))
        if self.on_drain is not None:
            self.on_drain()
        return not should_stop()

    def stop(self) -> None:
        self.events.append("stop")

    def close(self) -> None:
        self.events.append("close")
        self.close_count += 1


@contextlib.contextmanager
def _sink_session(tmp_path, tts, sink):
    database, audit = _make_audit(tmp_path)
    try:
        sensors = SensorPrivacyController(audit=audit)
        session = LocalVoiceSession(
            sensors, stt=FakeStt(), tts=tts, audit=audit, speaker_factory=lambda: sink
        )
        yield sensors, session
    finally:
        database.close()


def _drains(sink):
    return [event for event in sink.events if isinstance(event, tuple)]


def _rated_tts(rate, *chunks):
    tts = FakeTts(list(chunks))
    tts.output_sample_rate_hz = rate
    return tts


def test_speak_drains_every_chunk_at_adapter_rate_before_release(tmp_path) -> None:
    first, second = _tone_frame(1000), _tone_frame(2000)
    sink = _RecordingSink()
    with _sink_session(tmp_path, _rated_tts(22_050, first, second), sink) as (_sensors, session):
        result = session.speak("hello operator")
    assert result["completed"] is True and result["interrupted"] is False
    assert _drains(sink) == [("drain", 22_050, first + second)]
    assert sink.events.index(_drains(sink)[0]) < sink.events.index("close")
    assert sink.close_count == 1


@pytest.mark.asyncio
async def test_speak_async_drains_every_chunk_before_release(tmp_path) -> None:
    first, second = _tone_frame(1000), _tone_frame(2000)
    sink = _RecordingSink()
    with _sink_session(tmp_path, _rated_tts(24_000, first, second), sink) as (_sensors, session):
        result = await session.speak_async("hello operator")
    assert result["completed"] is True
    assert _drains(sink) == [("drain", 24_000, first + second)]
    assert sink.events.index(_drains(sink)[0]) < sink.events.index("close")
    assert sink.close_count == 1


@pytest.mark.asyncio
async def test_speak_async_caller_chunks_need_explicit_rate(tmp_path) -> None:
    from jarvis.os_shell.voice_privacy import VoicePrivacyError

    chunk = _tone_frame(1000)

    async def chunks():
        yield chunk

    sink = _RecordingSink()
    with _sink_session(tmp_path, _rated_tts(22_050), sink) as (_sensors, session):
        with pytest.raises(VoicePrivacyError, match="sample_rate_hz"):
            await session.speak_async("hello operator", chunks=chunks())
        assert _drains(sink) == [] and sink.close_count == 1
        result = await session.speak_async("hello operator", chunks=chunks(), sample_rate_hz=48_000)
    assert result["completed"] is True
    assert _drains(sink) == [("drain", 48_000, chunk)]


def test_barge_in_during_playback_stops_sink_before_release(tmp_path) -> None:
    sink = _RecordingSink()
    outcome: dict[str, bool] = {}
    tts = _rated_tts(16_000, _tone_frame(1000))
    with _sink_session(tmp_path, tts, sink) as (_sensors, session):
        sink.on_drain = lambda: outcome.setdefault("barged", session.barge_in())
        result = session.speak("hello operator")
    assert outcome["barged"] is True
    assert result["interrupted"] is True and result["completed"] is False
    assert sink.events.index("stop") < sink.events.index("close")
    assert sink.close_count == 1


def test_speaker_kill_from_another_thread_stops_drain_promptly() -> None:
    from jarvis.os_shell.voice_privacy import LocalWavPlaybackSink

    started = threading.Event()
    counts = {"halt": 0, "close": 0}

    class _BlockingSink(LocalWavPlaybackSink):
        def _start(self, wav_path):
            started.set()
            return "playing"

        def _finished(self, active):
            return False

        def _halt(self, active):
            counts["halt"] += 1

        def close(self):
            counts["close"] += 1
            super().close()

    sink = _BlockingSink(poll_seconds=0.01)
    sensors = SensorPrivacyController()
    session = LocalVoiceSession(
        sensors,
        stt=FakeStt(),
        tts=_rated_tts(16_000, _tone_frame(1000)),
        speaker_factory=lambda: sink,
    )
    timing: dict[str, object] = {}

    def killer() -> None:
        timing["started"] = started.wait(5)
        timing["killed"] = time.monotonic()
        sensors.kill(SensorKind.SPEAKER)

    thread = threading.Thread(target=killer)
    thread.start()
    with pytest.raises(SensorKilledError):
        session.speak("hello operator")
    elapsed = time.monotonic() - timing["killed"]
    thread.join(5)
    assert timing.get("started") is True
    assert elapsed < 1.0
    assert counts == {"halt": 1, "close": 1}
    sink.stop()
    sink.close()
    assert counts["halt"] == 1


def test_speak_fails_closed_before_synthesis_when_tts_rate_is_unknown(tmp_path) -> None:
    from jarvis.os_shell.voice_privacy import VoicePrivacyError

    tts = FakeTts([_tone_frame(1000)])
    tts.output_sample_rate_hz = None
    calls: list[str] = []
    original = tts.synthesize
    tts.synthesize = lambda text: calls.append(text) or original(text)
    sink = _RecordingSink()
    with (
        _sink_session(tmp_path, tts, sink) as (_sensors, session),
        pytest.raises(VoicePrivacyError, match="sample rate"),
    ):
        session.speak("hello operator")
    assert calls == [] and _drains(sink) == [] and sink.close_count == 1


def test_local_wav_playback_sink_plays_private_wav_and_stops(tmp_path) -> None:
    import wave

    from jarvis.os_shell.voice_privacy import LocalWavPlaybackSink, VoicePrivacyError

    seen: dict[str, object] = {"halted": 0}

    class _Sink(LocalWavPlaybackSink):
        def _start(self, wav_path):
            with wave.open(str(wav_path), "rb") as wav_file:
                seen["rate"] = wav_file.getframerate()
                seen["frames"] = wav_file.readframes(wav_file.getnframes())
            seen["path"] = wav_path
            return "fake"

        def _finished(self, active):
            return True

        def _halt(self, active):
            seen["halted"] += 1

    pcm = _tone_frame(1500)
    sink = _Sink(poll_seconds=0.01)
    sink.write(pcm[:320])
    sink.write(pcm[320:])
    assert sink.drain(24_000, lambda: False) is True
    assert seen["rate"] == 24_000 and seen["frames"] == pcm
    assert not seen["path"].exists()
    sink.write(pcm)
    assert sink.drain(24_000, lambda: True) is False
    assert seen["halted"] == 2
    sink.close()
    with pytest.raises(VoicePrivacyError):
        sink.write(pcm)


def test_wav_reader_rejects_unexpected_sample_rate(tmp_path) -> None:
    from jarvis.os_shell.voice_privacy import VoicePrivacyError, _iter_wav_pcm16_chunks

    path = tmp_path / "speech.wav"
    _write_wav_file(path, _tone_frame(1000), sample_rate_hz=22_050)
    with pytest.raises(VoicePrivacyError, match="sample rate"):
        list(_iter_wav_pcm16_chunks(path, chunk_bytes=640, expected_rate_hz=16_000))
    chunks = _iter_wav_pcm16_chunks(path, chunk_bytes=640, expected_rate_hz=22_050)
    assert b"".join(chunks) == _tone_frame(1000)


def test_piper_reads_rate_from_model_config_and_fails_closed(tmp_path) -> None:
    from jarvis.os_shell.voice_privacy import PiperTtsAdapter

    exe = tmp_path / "piper.exe"
    exe.write_bytes(b"x")
    model = tmp_path / "voice.onnx"
    model.write_bytes(b"x")
    missing = PiperTtsAdapter(executable=exe, model_path=model)
    assert missing.available is False and missing.output_sample_rate_hz is None
    (tmp_path / "voice.onnx.json").write_text('{"audio": {"sample_rate": 22050}}', encoding="utf-8")
    configured = PiperTtsAdapter(executable=exe, model_path=model)
    assert configured.available is True and configured.output_sample_rate_hz == 22_050


def _tone_pcm16(seconds: float, rate: int = 22050) -> bytes:
    import math
    import struct

    count = int(rate * seconds)
    return b"".join(
        struct.pack("<h", int(6000 * math.sin(2 * math.pi * 440 * i / rate))) for i in range(count)
    )


def _play_real_tone(seconds: float, kill_after: float | None) -> tuple[bool | None, float, float]:
    from jarvis.os_shell.voice_privacy import LocalWavPlaybackSink, VoicePrivacyError

    sink = LocalWavPlaybackSink(poll_seconds=0.01)
    sink.write(_tone_pcm16(seconds))
    outcome: list[bool] = []
    errors: list[VoicePrivacyError] = []
    ended: list[float] = []

    def play() -> None:
        try:
            outcome.append(sink.drain(22050, lambda: False))
        except VoicePrivacyError as exc:
            errors.append(exc)
        ended.append(time.perf_counter())

    thread = threading.Thread(target=play, daemon=True)
    begin = killed = time.perf_counter()
    thread.start()
    if kill_after is not None:
        time.sleep(kill_after)
        killed = time.perf_counter()
        sink.close()
    thread.join(10)
    assert not thread.is_alive()
    if errors and isinstance(errors[0].__cause__, OSError):
        pytest.skip(f"No usable Windows audio device: {errors[0].__cause__}")
    assert not errors
    return (outcome[0] if outcome else None), ended[0] - begin, ended[0] - killed


@pytest.mark.skipif(sys.platform != "win32", reason="Real Windows MCI playback check")
def test_windows_mci_playback_finishes_on_its_own() -> None:
    ok, elapsed, _ = _play_real_tone(0.5, None)
    assert ok is True
    assert 0.4 <= elapsed < 3.0


@pytest.mark.skipif(sys.platform != "win32", reason="Real Windows MCI playback check")
def test_windows_speaker_kill_stops_real_mci_playback_within_one_second() -> None:
    ok, _, after_kill = _play_real_tone(5.0, 1.0)
    assert ok is False
    assert after_kill < 1.0

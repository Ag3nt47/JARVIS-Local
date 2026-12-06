from __future__ import annotations

import base64
import struct

import httpx
import pytest

from jarvis.api import create_app
from jarvis.config import Settings
from jarvis.os_shell.voice_privacy import LocalVoiceSession, VoiceState


def _pcm16_sample() -> bytes:
    return struct.pack("<320h", *([1200, -1200] * 160))


class _WorkingStt:
    engine_name = "test-stt"
    available = True

    def transcribe(self, pcm16: bytes, sample_rate_hz: int) -> str:
        assert len(pcm16) > 0
        assert sample_rate_hz == 16_000
        return "runtime voice verified"

    def close(self) -> None:
        return None


class _WorkingTts:
    engine_name = "test-tts"
    available = True

    def __init__(self) -> None:
        self.stopped = False

    def synthesize(self, text: str):
        assert text == "Hello operator"
        yield _pcm16_sample()
        yield _pcm16_sample()

    def stop(self) -> None:
        self.stopped = True

    def close(self) -> None:
        return None


@pytest.mark.asyncio
async def test_voice_api_runtime_capabilities_kill_switches_and_adapters(
    settings: Settings, monkeypatch
) -> None:
    monkeypatch.setenv("JARVIS_LOCAL_STT", "none")
    monkeypatch.setenv("JARVIS_LOCAL_TTS", "none")

    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
            caps = await client.get("/api/voice/capabilities")
            assert caps.status_code == 200
            caps_body = caps.json()
            assert caps_body["local_stt"] is False
            assert caps_body["local_tts"] is False
            assert caps_body["stt_engine"] == "none"
            assert caps_body["tts_engine"] == "none"

            no_tts = await client.post("/api/voice/speak", json={"text": "Hello"})
            assert no_tts.status_code == 503

            no_stt = await client.post(
                "/api/voice/transcribe",
                json={"pcm16_base64": base64.b64encode(_pcm16_sample()).decode("ascii")},
            )
            assert no_stt.status_code == 503

            bad_b64 = await client.post(
                "/api/voice/transcribe",
                json={"pcm16_base64": "!!!not-base64!!!"},
            )
            assert bad_b64.status_code == 400

            # Replace adapters on the live session to verify full STT/TTS + kill-switch runtime path.
            services = app.state.services
            services.voice.close()
            tts = _WorkingTts()
            services.voice = LocalVoiceSession(
                services.sensors,
                stt=_WorkingStt(),
                tts=tts,
                audit=services.audit,
            )

            caps2 = (await client.get("/api/voice/capabilities")).json()
            assert caps2["local_stt"] is True and caps2["stt_engine"] == "test-stt"
            assert caps2["local_tts"] is True and caps2["tts_engine"] == "test-tts"

            spoken = await client.post("/api/voice/speak", json={"text": "Hello operator"})
            assert spoken.status_code == 200
            assert spoken.json()["completed"] is True
            assert spoken.json()["chunks"] == 2

            transcribed = await client.post(
                "/api/voice/transcribe",
                json={
                    "pcm16_base64": base64.b64encode(_pcm16_sample()).decode("ascii"),
                    "sample_rate_hz": 16_000,
                },
            )
            assert transcribed.status_code == 200
            assert transcribed.json()["transcript"] == "runtime voice verified"

            killed_mic = await client.post(
                "/api/voice/sensors/microphone/kill",
                json={"reason": "privacy_check"},
            )
            assert killed_mic.status_code == 200
            assert killed_mic.json()["killed"] is True

            blocked_stt = await client.post(
                "/api/voice/transcribe",
                json={"pcm16_base64": base64.b64encode(_pcm16_sample()).decode("ascii")},
            )
            assert blocked_stt.status_code == 423

            enabled_mic = await client.post(
                "/api/voice/sensors/microphone/enable",
                json={"reason": "resumed"},
            )
            assert enabled_mic.status_code == 200
            assert enabled_mic.json()["killed"] is False

            killed_spk = await client.post(
                "/api/voice/sensors/speaker/kill",
                json={"reason": "mute"},
            )
            assert killed_spk.status_code == 200
            blocked_tts = await client.post("/api/voice/speak", json={"text": "Hello operator"})
            assert blocked_tts.status_code == 423

            barge = await client.post("/api/voice/barge-in")
            assert barge.status_code == 200
            assert barge.json()["barge_in"] is False

            status = await client.get("/api/voice/status")
            assert status.status_code == 200
            assert status.json()["sensors"]["sensors"]["speaker"]["killed"] is True

    assert app.state.services.voice.state is VoiceState.CLOSED
    assert app.state.services.sensors.active_handle_ids() == ()

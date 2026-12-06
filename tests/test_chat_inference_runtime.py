from __future__ import annotations

import pytest

from jarvis.config import Settings, load_settings
from jarvis.os_shell import inference_runtime
from jarvis.os_shell.inference_runtime import ChatInferenceRuntime


def settings_for(tmp_path, **overrides):
    return Settings(
        project_root=tmp_path,
        data_dir=tmp_path / "data",
        allowed_roots=(tmp_path,),
        **overrides,
    )


class Backend:
    def __init__(self):
        self.models = []
        self.closes = 0
        self.close_failures = 0

    async def chat(self, messages, *, model=None, tools=None):
        self.models.append(model)
        return {
            "model": model,
            "message": {"role": "assistant", "content": "answer"},
        }

    async def close(self):
        self.closes += 1
        if self.close_failures:
            self.close_failures -= 1
            raise RuntimeError("close failed")


@pytest.mark.asyncio
async def test_default_router_borrows_ollama_and_uses_selected_model(tmp_path):
    ollama = Backend()
    settings = settings_for(tmp_path, inference_chat_model="selected")
    runtime = ChatInferenceRuntime(settings, ollama)

    reply = await runtime.router.chat([{"role": "user", "content": "hello"}])
    assert reply["message"]["content"] == "answer"
    assert ollama.models == ["selected"]

    await runtime.close()
    await runtime.close()
    assert ollama.closes == 0


@pytest.mark.asyncio
async def test_llama_cpp_routes_chat_and_closes_only_its_owned_client(tmp_path, monkeypatch):
    ollama = Backend()
    llama = Backend()
    monkeypatch.setattr(inference_runtime, "LlamaCppProvider", lambda *args, **kwargs: llama)
    settings = settings_for(
        tmp_path, inference_backend="llama_cpp", inference_chat_model="split-model"
    )
    runtime = ChatInferenceRuntime(settings, ollama)

    await runtime.router.chat([{"role": "user", "content": "hello"}])
    assert llama.models == ["split-model"]
    assert ollama.models == []

    await runtime.close()
    await runtime.close()
    assert llama.closes == 1
    assert ollama.closes == 0


@pytest.mark.asyncio
async def test_failed_owned_close_can_be_retried(tmp_path, monkeypatch):
    llama = Backend()
    llama.close_failures = 1
    monkeypatch.setattr(inference_runtime, "LlamaCppProvider", lambda *args, **kwargs: llama)
    runtime = ChatInferenceRuntime(settings_for(tmp_path, inference_backend="llama_cpp"), Backend())

    with pytest.raises(RuntimeError, match="close failed"):
        await runtime.close()
    await runtime.close()
    await runtime.close()
    assert llama.closes == 2


@pytest.mark.parametrize(
    "url",
    [
        "http://peer.example:8080",
        "http://127.0.0.1:8080/prefix",
        "http://user:password@localhost:8080",
        "http://localhost:8080?token=value",
        "http://localhost:8080#fragment",
        "http://localhost:99999",
        "http://localhost:0",
    ],
)
def test_llama_cpp_configuration_rejects_unsafe_origins(tmp_path, url):
    settings = settings_for(tmp_path, inference_backend="llama_cpp", llama_cpp_base_url=url)
    with pytest.raises(ValueError):
        settings.validate()


@pytest.mark.parametrize(
    "overrides",
    [
        {"inference_backend": "unknown"},
        {"inference_chat_model": ""},
        {"inference_chat_model": "   "},
        {"inference_backend": "llama_cpp", "llama_cpp_max_tokens": 0},
        {"inference_backend": "llama_cpp", "llama_cpp_max_tokens": True},
    ],
)
def test_invalid_chat_configuration_fails_before_client_creation(tmp_path, overrides):
    with pytest.raises(ValueError):
        ChatInferenceRuntime(settings_for(tmp_path, **overrides), Backend())


def test_inference_environment_overrides_configuration(tmp_path, monkeypatch):
    path = tmp_path / "config.toml"
    path.write_text(
        '[inference]\nbackend = "ollama"\nmodel = "file-model"\n'
        '[llama_cpp]\nbase_url = "http://localhost:8080"\nmax_tokens = 128\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("JARVIS_INFERENCE_BACKEND", "llama_cpp")
    monkeypatch.setenv("JARVIS_INFERENCE_MODEL", "environment-model")
    monkeypatch.setenv("JARVIS_LLAMA_CPP_BASE_URL", "http://127.0.0.1:8092")
    monkeypatch.setenv("JARVIS_LLAMA_CPP_MAX_TOKENS", "256")

    settings = load_settings(path)
    assert settings.inference_backend == "llama_cpp"
    assert settings.chat_model == "environment-model"
    assert settings.llama_cpp_base_url == "http://127.0.0.1:8092"
    assert settings.llama_cpp_max_tokens == 256

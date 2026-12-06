from __future__ import annotations

import asyncio
import ssl

import pytest

from jarvis.api import create_app
from jarvis.config import Settings, load_settings
from jarvis.os_shell import inference_runtime
from jarvis.os_shell.inference_router import InferenceRoute
from jarvis.os_shell.inference_runtime import (
    ChatInferenceRuntime,
    InferenceEnrollmentError,
)
from jarvis.os_shell.peer_control import (
    PEER_INFERENCE_SCOPE,
    PeerEnrollmentRegistry,
    PeerInferenceEnrollment,
)
from jarvis.providers.ollama import OllamaError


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


class Signer:
    def __init__(self, key_id="local.signer"):
        self.key_id = key_id

    def sign(self, payload):
        assert isinstance(payload, bytes)
        return b"s" * 64


class TlsHandle:
    def __init__(self, trust_id="peer.trust", on_create=None):
        self.trust_id = trust_id
        self.on_create = on_create

    def create_context(self):
        if self.on_create is not None:
            self.on_create()
        return ssl.create_default_context()


def enrollment(
    *,
    signer_id="local.signer",
    trust_id="peer.trust",
    peer_key_id="peer.key",
    peer_key_sha256="a" * 64,
    models=("selected", "override"),
    on_tls=None,
):
    return PeerInferenceEnrollment(
        peer_id="peer.node",
        origin="https://peer.example",
        peer_key_id=peer_key_id,
        peer_key_sha256=peer_key_sha256,
        models=frozenset(models),
        scopes=frozenset({PEER_INFERENCE_SCOPE}),
        signer=Signer(signer_id),
        tls=TlsHandle(trust_id, on_tls),
    )


class PeerStream:
    def __init__(self, provider, model):
        self.provider = provider
        self.model = model
        self.index = 0
        self.closed = False

    def __aiter__(self):
        return self

    async def __anext__(self):
        if not self.provider.authorize(self.provider.peer_id, self.provider.origin, self.model):
            raise OllamaError("peer enrollment revoked")
        if self.index == 0:
            self.index += 1
            return {"content": "partial", "done": False, "model": self.model}
        if self.index == 1:
            self.index += 1
            return {"content": "done", "done": True, "model": self.model}
        raise StopAsyncIteration

    async def aclose(self):
        self.closed = True


class PeerBackend:
    def __init__(
        self,
        origin,
        model,
        *,
        peer_id,
        local_peer_id,
        key_id,
        authorize,
        signer,
        ssl_context,
        **kwargs,
    ):
        self.origin = origin
        self.model = model
        self.peer_id = peer_id
        self.local_peer_id = local_peer_id
        self.key_id = key_id
        self.authorize = authorize
        self.signer = signer
        self.ssl_context = ssl_context
        self.options = kwargs
        self.calls = []
        self.streams = []
        self.close_failures = []
        self.close_attempts = 0
        self.closed = False

    async def chat(self, messages, *, model=None, tools=None, options=None):
        selected = self.model if model is None else model
        self.calls.append((messages, selected, tools, options))
        if not self.authorize(self.peer_id, self.origin, selected):
            raise OllamaError("peer enrollment revoked")
        assert len(self.signer(b"payload")) == 64
        if not self.authorize(self.peer_id, self.origin, selected):
            raise OllamaError("peer enrollment revoked")
        return {
            "model": selected,
            "message": {"role": "assistant", "content": f"peer:{selected}"},
        }

    def stream_chat(self, messages, *, model=None):
        selected = self.model if model is None else model
        stream = PeerStream(self, selected)
        self.streams.append(stream)
        return stream

    async def close(self):
        self.close_attempts += 1
        if self.close_failures:
            raise self.close_failures.pop(0)
        self.closed = True


def install_peer_backend(monkeypatch):
    instances = []

    def factory(*args, **kwargs):
        provider = PeerBackend(*args, **kwargs)
        instances.append(provider)
        return provider

    monkeypatch.setattr(inference_runtime, "FederatedProvider", factory)
    return instances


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


@pytest.mark.asyncio
async def test_enrolled_peer_routes_whole_model_with_stable_router_and_override(
    tmp_path, monkeypatch
):
    peers = install_peer_backend(monkeypatch)
    registry = PeerEnrollmentRegistry((enrollment(),))
    ollama = Backend()
    runtime = ChatInferenceRuntime(
        settings_for(tmp_path, inference_chat_model="selected"),
        ollama,
        peer_enrollments=registry,
        local_peer_id="local.node",
    )
    router = runtime.router

    assert await runtime.refresh_enrollments() == 0
    result = await router.chat(
        [{"role": "user", "content": "hello"}],
        model="override",
        route=InferenceRoute(("peer.node",)),
    )

    assert runtime.router is router
    assert result["message"]["content"] == "peer:override"
    assert result["inference"] == {"target": "peer.node", "mode": "whole_model"}
    assert ollama.models == []
    assert peers[0].local_peer_id == "local.node"
    assert peers[0].key_id == "local.signer"
    assert peers[0].calls[0][1] == "override"
    assert peers[0].options["timeout_seconds"] == 300.0

    await runtime.close()
    assert peers[0].close_attempts == 1
    assert ollama.closes == 0


@pytest.mark.asyncio
async def test_same_peer_replacement_publishes_before_failed_close_and_retries(
    tmp_path, monkeypatch
):
    peers = install_peer_backend(monkeypatch)
    registry = PeerEnrollmentRegistry((enrollment(),))
    runtime = ChatInferenceRuntime(
        settings_for(tmp_path, inference_chat_model="selected"),
        Backend(),
        peer_enrollments=registry,
        local_peer_id="local.node",
    )
    await runtime.refresh_enrollments()
    old = peers[0]
    old.close_failures.append(RuntimeError("retirement failed"))
    replacement = enrollment(
        signer_id="local.replacement",
        trust_id="peer.replacement",
        peer_key_id="peer.replacement",
        peer_key_sha256="b" * 64,
    )
    snapshot = registry.replace_authenticated((replacement,))

    with pytest.raises(RuntimeError, match="retirement failed"):
        await runtime.refresh_enrollments()

    assert runtime.enrollment_generation == snapshot.generation
    assert runtime.pending_peer_closes == 1
    assert old.authorize(old.peer_id, old.origin, "selected") is False
    result = await runtime.router.chat(
        [],
        route=InferenceRoute(("peer.node",)),
    )
    assert result["message"]["content"] == "peer:selected"
    assert peers[1].key_id == "local.replacement"

    assert await runtime.refresh_enrollments() == snapshot.generation
    assert old.close_attempts == 2
    assert runtime.pending_peer_closes == 0
    await runtime.close()
    assert old.close_attempts == 2
    assert peers[1].close_attempts == 1
    assert runtime.pending_peer_closes == 0


@pytest.mark.asyncio
async def test_failed_refresh_leaves_previous_generation_live_but_unauthorized(
    tmp_path, monkeypatch
):
    peers = install_peer_backend(monkeypatch)
    registry = PeerEnrollmentRegistry((enrollment(),))
    runtime = ChatInferenceRuntime(
        settings_for(tmp_path, inference_chat_model="selected"),
        Backend(),
        peer_enrollments=registry,
        local_peer_id="local.node",
    )
    await runtime.refresh_enrollments()

    def fail_tls():
        raise RuntimeError("custody unavailable")

    registry.replace_authenticated((enrollment(trust_id="failed.trust", on_tls=fail_tls),))
    with pytest.raises(RuntimeError, match="custody unavailable"):
        await runtime.refresh_enrollments()
    with pytest.raises(OllamaError, match="revoked"):
        await runtime.router.chat([], route=InferenceRoute(("peer.node",)))

    assert len(peers) == 1
    assert runtime.enrollment_generation == 0
    await runtime.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("binding", ["signer", "tls"])
async def test_peer_client_captures_opaque_trust_bindings(tmp_path, monkeypatch, binding):
    install_peer_backend(monkeypatch)
    enrolled = enrollment()
    registry = PeerEnrollmentRegistry((enrolled,))
    runtime = ChatInferenceRuntime(
        settings_for(tmp_path, inference_chat_model="selected"),
        Backend(),
        peer_enrollments=registry,
        local_peer_id="local.node",
    )
    await runtime.refresh_enrollments()

    if binding == "signer":
        enrolled.signer.key_id = "mutated.signer"
    else:
        enrolled.tls.trust_id = "mutated.trust"
    with pytest.raises(OllamaError, match="revoked"):
        await runtime.router.chat([], route=InferenceRoute(("peer.node",)))

    await runtime.close()


@pytest.mark.asyncio
async def test_refresh_rechecks_generation_changed_during_client_construction(
    tmp_path, monkeypatch
):
    peers = install_peer_backend(monkeypatch)
    registry = PeerEnrollmentRegistry()
    runtime = ChatInferenceRuntime(
        settings_for(tmp_path, inference_chat_model="selected"),
        Backend(),
        peer_enrollments=registry,
        local_peer_id="local.node",
    )
    assert await runtime.refresh_enrollments() == 0

    def revoke_while_building():
        registry.replace_authenticated(())

    registry.replace_authenticated((enrollment(on_tls=revoke_while_building),))
    with pytest.raises(InferenceEnrollmentError, match="generation changed"):
        await runtime.refresh_enrollments()

    assert runtime.enrollment_generation == 0
    assert peers[0].close_attempts == 1
    assert runtime.pending_peer_closes == 0
    local = await runtime.router.chat([])
    assert local["message"]["content"] == "answer"
    await runtime.close()


@pytest.mark.asyncio
async def test_active_stream_is_not_closed_while_generation_is_replaced(tmp_path, monkeypatch):
    peers = install_peer_backend(monkeypatch)
    registry = PeerEnrollmentRegistry((enrollment(),))
    runtime = ChatInferenceRuntime(
        settings_for(tmp_path, inference_chat_model="selected"),
        Backend(),
        peer_enrollments=registry,
        local_peer_id="local.node",
    )
    await runtime.refresh_enrollments()
    old = peers[0]
    stream = runtime.router.stream_chat([], route=InferenceRoute(("peer.node",)))
    assert (await anext(stream))["content"] == "partial"

    registry.replace_authenticated(
        (
            enrollment(
                signer_id="local.replacement",
                trust_id="peer.replacement",
                peer_key_id="peer.replacement",
                peer_key_sha256="b" * 64,
            ),
        )
    )
    await runtime.refresh_enrollments()
    assert old.close_attempts == 0
    assert runtime.pending_peer_closes == 1

    with pytest.raises(OllamaError, match="revoked"):
        await anext(stream)
    assert old.streams[0].closed
    await stream.aclose()

    await runtime.close()
    assert old.close_attempts == 1
    assert peers[1].close_attempts == 1


@pytest.mark.asyncio
async def test_cancelled_peer_close_is_retained_for_shutdown_retry(tmp_path, monkeypatch):
    peers = install_peer_backend(monkeypatch)
    registry = PeerEnrollmentRegistry((enrollment(),))
    ollama = Backend()
    runtime = ChatInferenceRuntime(
        settings_for(tmp_path, inference_chat_model="selected"),
        ollama,
        peer_enrollments=registry,
        local_peer_id="local.node",
    )
    await runtime.refresh_enrollments()
    cancellation = asyncio.CancelledError("cancel peer close")
    peers[0].close_failures.append(cancellation)

    with pytest.raises(asyncio.CancelledError) as caught:
        await runtime.close()
    assert caught.value is cancellation
    assert runtime.pending_peer_closes == 1
    assert peers[0].close_attempts == 1

    await runtime.close()
    assert peers[0].close_attempts == 2
    assert runtime.pending_peer_closes == 0
    assert ollama.closes == 0


@pytest.mark.asyncio
async def test_application_injects_and_refreshes_peer_enrollments_before_startup(
    tmp_path, monkeypatch
):
    peers = install_peer_backend(monkeypatch)
    registry = PeerEnrollmentRegistry((enrollment(),))
    app = create_app(
        settings_for(tmp_path, inference_chat_model="selected"),
        peer_enrollments=registry,
        local_peer_id="local.node",
    )
    services = app.state.services
    router = services.inference.router
    assert services.chat.provider is router

    async def stop_background():
        return None

    monkeypatch.setattr(services.scheduler, "start", lambda: None)
    monkeypatch.setattr(services.scheduler, "stop", stop_background)
    monkeypatch.setattr(services.system_health, "start", lambda: None)
    monkeypatch.setattr(services.system_health, "stop", stop_background)

    async with app.router.lifespan_context(app):
        assert services.inference.router is router
        assert services.inference.enrollment_generation == 0
        response = await router.chat([], route=InferenceRoute(("peer.node",)))
        assert response["inference"]["target"] == "peer.node"

    assert peers[0].close_attempts == 1

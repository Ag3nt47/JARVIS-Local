from __future__ import annotations

import asyncio
import json
from dataclasses import replace

import anyio
import httpx
import pytest

import jarvis.api as api_module
from jarvis.api import ChatRequest, create_app
from jarvis.os_shell import inference_runtime

CLEANUPS = [
    "streams",
    "system_health",
    "scheduler",
    "audit",
    "communications",
    "inference",
    "provider",
    "federation",
    "database",
    "logging",
]


def disable_background(app, monkeypatch):
    async def idle_stop():
        pass

    for component in (
        app.state.services.scheduler,
        app.state.services.system_health,
    ):
        monkeypatch.setattr(component, "start", lambda: None)
        monkeypatch.setattr(component, "stop", idle_stop)


class Backend:
    def __init__(self):
        self.requests = []
        self.closes = 0

    async def chat(self, messages, *, model=None, tools=None):
        self.requests.append(("chat", model))
        return {
            "model": model,
            "message": {"role": "assistant", "content": "llama reply"},
        }

    async def stream_chat(self, messages, *, model=None):
        self.requests.append(("stream", model))
        yield {"model": model, "content": "llama reply", "done": False}
        yield {"model": model, "content": "", "done": True}

    async def close(self):
        self.closes += 1


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["chat", "stream"])
async def test_selected_backend_serves_both_endpoints(settings, monkeypatch, mode):
    backend = Backend()
    monkeypatch.setattr(
        inference_runtime,
        "LlamaCppProvider",
        lambda *args, **kwargs: backend,
    )
    selected = replace(
        settings,
        inference_backend="llama_cpp",
        inference_chat_model="split-model",
    )
    app = create_app(selected)
    services = app.state.services
    disable_background(app, monkeypatch)

    # Keep memory's existing embedding path usable without network access.
    # Any accidental Ollama chat request fails this test.
    def ollama_request(request):
        if request.url.path not in {"/api/embed", "/api/embeddings"}:
            raise AssertionError(f"Unexpected Ollama request: {request.url.path}")
        body = json.loads(request.content)
        inputs = body.get("input", body.get("prompt", ""))
        count = len(inputs) if isinstance(inputs, list) else 1
        vector = [1.0] + [0.0] * 767
        return httpx.Response(
            200,
            json={
                "embeddings": [vector for _ in range(count)],
                "embedding": vector,
            },
        )

    await services.provider._client.aclose()
    services.provider._client = httpx.AsyncClient(
        base_url=selected.ollama_base_url,
        transport=httpx.MockTransport(ollama_request),
        trust_env=False,
    )
    path = "/api/chat" if mode == "chat" else "/api/chat/stream"
    route = next(route for route in app.routes if getattr(route, "path", None) == path)
    body = ChatRequest(
        messages=[{"role": "user", "content": "backend routing probe"}],
        use_tools=False,
    )

    async with asyncio.timeout(5):
        async with app.router.lifespan_context(app):
            response = await route.endpoint(body)
            if mode == "chat":
                assert "llama reply" in str(response)
            else:
                chunks = []

                async def receive():
                    await asyncio.Event().wait()

                async def send(message):
                    if message["type"] == "http.response.body":
                        chunks.append(message.get("body", b""))

                await response(
                    {
                        "type": "http",
                        "method": "POST",
                        "path": path,
                        "asgi": {"version": "3.0", "spec_version": "2.4"},
                    },
                    receive,
                    send,
                )
                frames = [
                    json.loads(line) for line in b"".join(chunks).decode().splitlines() if line
                ]
                assert any(frame.get("content") == "llama reply" for frame in frames)
                assert frames[-1]["done"] is True

            assert backend.requests == [(mode, "split-model")]
            assert backend.closes == 0

    assert backend.closes == 1


def observe_shutdown(app, monkeypatch, failures=(), blocker=None, block_at="inference"):
    services = app.state.services
    events = []
    completed = []
    errors = {name: RuntimeError(f"{name} cleanup probe") for name in failures}

    for name, owner, method in (
        ("streams", app.state.chat_stream_cleanup, "shutdown"),
        ("system_health", services.system_health, "stop"),
        ("scheduler", services.scheduler, "stop"),
        ("communications", services.communications, "close"),
        ("inference", services.inference, "close"),
        ("provider", services.provider, "close"),
    ):
        original = getattr(owner, method)

        async def close(*args, _name=name, _original=original, **kwargs):
            events.append(_name)
            # Production must protect this checkpoint and the real close.
            await anyio.lowlevel.checkpoint()
            if _name == block_at and blocker is not None:
                entered, release = blocker
                entered.set()
                await release.wait()
            await _original(*args, **kwargs)
            completed.append(_name)
            if _name in errors:
                raise errors[_name]

        monkeypatch.setattr(owner, method, close)

    original_audit = services.audit.append

    def audit(*args, **kwargs):
        stopping = len(args) > 1 and args[1] == "server.stopped"
        if stopping:
            events.append("audit")
        result = original_audit(*args, **kwargs)
        if stopping:
            completed.append("audit")
            if "audit" in errors:
                raise errors["audit"]
        return result

    monkeypatch.setattr(services.audit, "append", audit)

    for name, owner, method in (
        ("federation", services.federation, "close"),
        ("database", services.database, "close"),
        ("logging", api_module, "_close_logging"),
    ):
        original = getattr(owner, method)

        def close(*args, _name=name, _original=original, **kwargs):
            events.append(_name)
            result = _original(*args, **kwargs)
            completed.append(_name)
            if _name in errors:
                raise errors[_name]
            return result

        monkeypatch.setattr(owner, method, close)

    return events, completed, errors


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failures",
    [
        ("streams",),
        ("system_health",),
        ("scheduler",),
        ("audit",),
        ("communications",),
        ("inference",),
        ("provider",),
        ("federation",),
        ("database",),
        ("logging",),
        ("communications", "provider"),
    ],
)
async def test_shutdown_attempts_all_steps_and_preserves_first_error(
    settings, monkeypatch, failures
):
    app = create_app(settings)
    disable_background(app, monkeypatch)
    events, completed, errors = observe_shutdown(app, monkeypatch, failures)

    with pytest.raises(RuntimeError) as caught:
        async with app.router.lifespan_context(app):
            pass

    assert events == CLEANUPS
    assert completed == CLEANUPS
    assert caught.value is errors[failures[0]]


@pytest.mark.asyncio
async def test_shutdown_preserves_existing_lifespan_error(settings, monkeypatch):
    app = create_app(settings)
    disable_background(app, monkeypatch)
    events, completed, _ = observe_shutdown(app, monkeypatch, failures=("inference",))
    original_error = RuntimeError("lifespan body probe")

    with pytest.raises(RuntimeError) as caught:
        async with app.router.lifespan_context(app):
            raise original_error

    assert caught.value is original_error
    assert events == CLEANUPS
    assert completed == CLEANUPS


@pytest.mark.asyncio
@pytest.mark.parametrize("cancellation", ["anyio", "asyncio"])
async def test_cancelled_body_completes_checkpointing_closes(settings, monkeypatch, cancellation):
    app = create_app(settings)
    disable_background(app, monkeypatch)
    services = app.state.services
    original_closes = (
        services.communications.close,
        services.inference.close,
        services.provider.close,
    )
    events, completed, _ = observe_shutdown(app, monkeypatch)
    entered = anyio.Event()
    scopes = []
    observed_cancellation = []

    async def run_lifespan():
        with anyio.CancelScope() as scope:
            scopes.append(scope)
            try:
                async with app.router.lifespan_context(app):
                    entered.set()
                    await anyio.sleep_forever()
            except asyncio.CancelledError as exc:
                observed_cancellation.append(exc)
                raise

    task = asyncio.create_task(run_lifespan())
    try:
        await asyncio.wait_for(entered.wait(), timeout=3)
        if cancellation == "anyio":
            scopes[0].cancel()
        else:
            assert task.cancel()

        results = await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), timeout=3)
        assert len(observed_cancellation) == 1
        if cancellation == "anyio":
            assert results == [None]
        else:
            assert isinstance(results[0], asyncio.CancelledError)
        assert events == CLEANUPS
        assert completed == CLEANUPS
    finally:
        if not task.done():
            task.cancel()
        await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), timeout=3)
        # Teardown retries are outside the observed production shutdown.
        # They cannot add entries to the completion assertions above.
        for close in original_closes:
            await close()


@pytest.mark.asyncio
@pytest.mark.parametrize("cancellation", ["none", "anyio", "asyncio"])
async def test_hung_close_does_not_prevent_later_closes(settings, monkeypatch, cancellation):
    app = create_app(settings)
    disable_background(app, monkeypatch)
    services = app.state.services
    original_closes = (
        services.communications.close,
        services.inference.close,
        services.provider.close,
    )
    monkeypatch.setattr(api_module, "_SERVICE_SHUTDOWN_TIMEOUT_SECONDS", 0.25, raising=False)
    entered = anyio.Event()
    release = anyio.Event()
    events, completed, _ = observe_shutdown(app, monkeypatch, blocker=(entered, release))
    scopes = []
    failures = []

    async def run_lifespan():
        with anyio.CancelScope() as scope:
            scopes.append(scope)
            try:
                async with app.router.lifespan_context(app):
                    pass
            except (TimeoutError, asyncio.CancelledError) as exc:
                failures.append(exc)

    task = asyncio.create_task(run_lifespan())
    try:
        await asyncio.wait_for(entered.wait(), timeout=3)
        assert not task.done()
        if cancellation == "anyio":
            scopes[0].cancel()
        elif cancellation == "asyncio":
            assert task.cancel()

        await asyncio.wait_for(task, timeout=3)

        assert not release.is_set()
        assert len(failures) == 1
        expected = asyncio.CancelledError if cancellation == "asyncio" else TimeoutError
        assert isinstance(failures[0], expected)
        assert events == CLEANUPS
        assert completed == [name for name in CLEANUPS if name != "inference"]
    finally:
        release.set()
        if not task.done():
            task.cancel()
        await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), timeout=3)
        for close in original_closes:
            await close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "active_close",
    ["streams", "system_health", "scheduler", "communications", "inference", "provider"],
)
async def test_direct_cancellation_during_close_finishes_each_step_once(
    settings, monkeypatch, active_close
):
    app = create_app(settings)
    disable_background(app, monkeypatch)
    services = app.state.services
    original_closes = (
        services.communications.close,
        services.inference.close,
        services.provider.close,
    )
    entered = anyio.Event()
    release = anyio.Event()
    events, completed, _ = observe_shutdown(
        app,
        monkeypatch,
        blocker=(entered, release),
        block_at=active_close,
    )
    observed = []

    async def run_lifespan():
        try:
            async with app.router.lifespan_context(app):
                pass
        except asyncio.CancelledError as exc:
            observed.append(exc)
            raise

    task = asyncio.create_task(run_lifespan())
    try:
        await asyncio.wait_for(entered.wait(), timeout=3)
        assert task.cancel("cancel during active close")
        await asyncio.sleep(0)
        assert not task.done()
        release.set()

        with pytest.raises(asyncio.CancelledError) as caught:
            await asyncio.wait_for(task, timeout=3)

        assert len(observed) == 1
        assert caught.value is observed[0]
        assert caught.value.args == ("cancel during active close",)
        assert events == CLEANUPS
        assert completed == CLEANUPS
    finally:
        release.set()
        if not task.done():
            task.cancel()
        await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), timeout=3)
        for close in original_closes:
            await close()


@pytest.mark.asyncio
async def test_stream_coordinator_drains_before_database_shutdown(settings, monkeypatch):
    import jarvis.api as api_module

    monkeypatch.setattr(api_module, "_CHAT_STREAM_SHUTDOWN_TIMEOUT_SECONDS", 0.01)
    monkeypatch.setattr(api_module, "_SHUTDOWN_CANCEL_GRACE_SECONDS", 0.01)
    app = create_app(settings)
    disable_background(app, monkeypatch)
    services = app.state.services
    original_closes = (
        services.communications.close,
        services.inference.close,
        services.provider.close,
    )
    events, completed, _ = observe_shutdown(app, monkeypatch)
    entered = anyio.Event()
    release = anyio.Event()

    async def cancellation_resistant_shutdown(*, timeout):
        events.append("streams")
        entered.set()
        while not release.is_set():
            try:
                await release.wait()
            except asyncio.CancelledError:
                # Stay alive beyond the former outer deadline and grace.
                continue
        completed.append("streams")

    monkeypatch.setattr(
        app.state.chat_stream_cleanup,
        "shutdown",
        cancellation_resistant_shutdown,
    )

    async def run_lifespan():
        async with app.router.lifespan_context(app):
            pass

    task = asyncio.create_task(run_lifespan())
    try:
        await asyncio.wait_for(entered.wait(), timeout=3)
        assert task.cancel("cancel while draining streams")
        await asyncio.sleep(0.1)

        # The former wrapper abandoned this coordinator after 0.03 seconds.
        # No later cleanup, including database closure, may run yet.
        assert not task.done()
        assert events == ["streams"]
        assert completed == []

        release.set()
        with pytest.raises(asyncio.CancelledError) as caught:
            await asyncio.wait_for(task, timeout=3)

        assert caught.value.args == ("cancel while draining streams",)
        assert events == CLEANUPS
        assert completed == CLEANUPS
    finally:
        release.set()
        if not task.done():
            task.cancel()
        await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), timeout=3)
        for close in original_closes:
            await close()


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", ["ollama", "llama_cpp"])
async def test_active_model_reporting_preserves_ollama_metadata(settings, monkeypatch, backend):
    configured = replace(
        settings,
        inference_backend=backend,
        inference_chat_model="selected-chat-model",
    )
    app = create_app(configured)
    disable_background(app, monkeypatch)
    services = app.state.services
    inventory = [{"name": configured.ollama_chat_model}]
    ollama_probes = []
    llama_probes = []

    async def ollama_health():
        ollama_probes.append(True)
        return True

    async def ollama_models():
        return inventory

    def llama_health(request):
        assert request.method == "GET"
        assert request.url.path == "/health"
        llama_probes.append(request.url.path)
        return httpx.Response(200, json={"status": "ok"})

    monkeypatch.setattr(services.provider, "health", ollama_health)
    monkeypatch.setattr(services.provider, "list_models", ollama_models)
    endpoints = {
        route.path: route.endpoint
        for route in app.routes
        if getattr(route, "path", None) in {"/api/health", "/api/models"}
    }

    async with app.router.lifespan_context(app):
        owned = services.inference._owned
        assert (owned is not None) == (backend == "llama_cpp")
        if owned is not None:
            await owned._client.aclose()
            owned._client = httpx.AsyncClient(
                base_url=owned.base_url,
                transport=httpx.MockTransport(llama_health),
                timeout=1,
                trust_env=False,
            )

        health = await endpoints["/api/health"]()
        models = await endpoints["/api/models"]()

        assert health["chat"] == {
            "backend": backend,
            "model": "selected-chat-model",
            "ready": True,
        }
        assert health["status"] == "healthy"
        assert health["ollama"]["ready"] is True
        assert health["ollama"]["chat_model"] == configured.ollama_chat_model
        assert models["defaults"]["chat"] == "selected-chat-model"
        assert models["defaults"]["embedding"] == configured.ollama_embed_model
        assert models["models_provider"] == "ollama"
        assert models["models"] == inventory
        assert ollama_probes == [True]
        assert llama_probes == (["/health"] if backend == "llama_cpp" else [])


@pytest.mark.asyncio
@pytest.mark.parametrize("llama_status", [200, 503])
async def test_llama_cpp_readiness_is_independent_of_ollama(settings, monkeypatch, llama_status):
    configured = replace(
        settings,
        inference_backend="llama_cpp",
        inference_chat_model="selected-llama-model",
    )
    app = create_app(configured)
    disable_background(app, monkeypatch)
    services = app.state.services
    llama_probes = []
    ollama_probes = []

    async def ollama_unavailable():
        ollama_probes.append(False)
        return False

    def llama_health(request):
        assert request.method == "GET"
        assert request.url.path == "/health"
        llama_probes.append(request.url.path)
        return httpx.Response(llama_status)

    monkeypatch.setattr(services.provider, "health", ollama_unavailable)
    endpoint = next(
        route.endpoint for route in app.routes if getattr(route, "path", None) == "/api/health"
    )

    async with app.router.lifespan_context(app):
        owned = services.inference._owned
        assert owned is not None
        await owned._client.aclose()
        owned._client = httpx.AsyncClient(
            base_url=owned.base_url,
            transport=httpx.MockTransport(llama_health),
            timeout=1,
            trust_env=False,
        )

        health = await endpoint()

        assert health["chat"] == {
            "backend": "llama_cpp",
            "model": "selected-llama-model",
            "ready": llama_status == 200,
        }
        assert health["ollama"]["ready"] is False
        assert health["ollama"]["chat_model"] == configured.ollama_chat_model
        assert health["status"] == "degraded"
        assert llama_probes == ["/health"]
        assert ollama_probes == [False]

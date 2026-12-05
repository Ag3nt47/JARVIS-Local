from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import suppress

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI
from starlette.requests import ClientDisconnect

import jarvis.api as api_module
from jarvis.api import ChatRequest, create_app
from jarvis.config import Settings

CHAT_BODY = {
    "messages": [{"role": "user", "content": "stream lifecycle test"}],
    "use_tools": False,
}


@pytest_asyncio.fixture
async def streaming_app(settings: Settings) -> AsyncIterator[FastAPI]:
    app = create_app(settings)
    services = app.state.services
    try:
        yield app
    finally:
        await services.communications.close()
        await services.provider.close()
        services.federation.close()
        services.database.close()


async def make_response(app):
    route = next(
        route for route in app.routes if getattr(route, "path", None) == "/api/chat/stream"
    )
    return await route.endpoint(ChatRequest(**CHAT_BODY))


def scope(version="2.4"):
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": version},
    }


async def no_disconnect():
    await asyncio.Event().wait()
    return {"type": "http.disconnect"}


def collect_frames(message, frames):
    if message["type"] == "http.response.body":
        frames.extend(
            json.loads(line) for line in message.get("body", b"").decode().splitlines() if line
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", ["complete", "error", "incomplete"])
async def test_public_stream_records_terminal_state_and_closes(streaming_app, monkeypatch, outcome):
    services = streaming_app.state.services
    closed = asyncio.Event()

    async def source(messages, *, model=None):
        try:
            yield {"model": "test-chat", "content": "partial", "done": False}
            if outcome == "error":
                raise RuntimeError("upstream-private-detail")
            if outcome == "complete":
                yield {"model": "test-chat", "content": " reply", "done": True}
        finally:
            closed.set()

    monkeypatch.setattr(services.provider, "stream_chat", source)
    transport = httpx.ASGITransport(app=streaming_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/api/chat/stream", json=CHAT_BODY)

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/x-ndjson")
    frames = [json.loads(line) for line in response.text.splitlines()]
    turn_id = response.headers["X-JARVIS-Turn-ID"]
    assert frames[0]["content"] == "partial"
    assert all(frame["turn_id"] == turn_id for frame in frames)
    assert frames[-1]["done"] is True
    assert closed.is_set()
    assert "upstream-private-detail" not in response.text
    turn = services.orchestration.get(turn_id)
    if outcome == "complete":
        assert "".join(frame.get("content", "") for frame in frames) == "partial reply"
        assert turn["state"] == "completed"
    else:
        assert frames[-1]["error"] == "stream_failed"
        assert turn["state"] == "failed"


@pytest.mark.asyncio
async def test_terminal_delivery_follows_provider_close_and_turn_completion(
    streaming_app, monkeypatch
):
    services = streaming_app.state.services
    closed = asyncio.Event()
    frames = []

    async def source(messages, *, model=None):
        try:
            yield {"content": "reply", "done": True}
        finally:
            closed.set()

    monkeypatch.setattr(services.provider, "stream_chat", source)
    response = await make_response(streaming_app)
    turn_id = response.headers["X-JARVIS-Turn-ID"]

    async def send(message):
        collect_frames(message, frames)
        if frames and frames[-1].get("done"):
            assert closed.is_set()
            assert services.orchestration.get(turn_id)["state"] == "completed"

    await response(scope(), no_disconnect, send)
    assert len(frames) == 1
    assert frames[0]["content"] == "reply"


@pytest.mark.asyncio
async def test_cancellation_during_finalization_prevents_success(streaming_app, monkeypatch):
    services = streaming_app.state.services
    frames = []
    closed = asyncio.Event()

    async def source(messages, *, model=None):
        try:
            yield {"content": "uncommitted reply", "done": True}
        finally:
            services.orchestration.request_cancel(turn_id)
            closed.set()

    monkeypatch.setattr(services.provider, "stream_chat", source)
    response = await make_response(streaming_app)
    turn_id = response.headers["X-JARVIS-Turn-ID"]

    async def send(message):
        collect_frames(message, frames)

    await response(scope(), no_disconnect, send)
    assert closed.is_set()
    assert len(frames) == 1
    assert frames[0]["cancelled"] is True
    assert "content" not in frames[0]
    assert services.orchestration.get(turn_id)["state"] == "cancelled"


@pytest.mark.asyncio
async def test_requested_cancellation_interrupts_stalled_generation(streaming_app, monkeypatch):
    services = streaming_app.state.services
    waiting = asyncio.Event()
    closed = asyncio.Event()
    producer_tasks = []
    frames = []

    async def source(messages, *, model=None):
        producer_tasks.append(asyncio.current_task())
        try:
            waiting.set()
            await asyncio.Event().wait()
            yield {"content": "unreachable", "done": True}
        finally:
            closed.set()

    monkeypatch.setattr(services.provider, "stream_chat", source)
    response = await make_response(streaming_app)
    turn_id = response.headers["X-JARVIS-Turn-ID"]

    async def send(message):
        collect_frames(message, frames)

    serving = asyncio.create_task(response(scope(), no_disconnect, send))
    try:
        await asyncio.wait_for(waiting.wait(), 3)
        services.orchestration.request_cancel(turn_id)
        await asyncio.wait_for(serving, 3)
    finally:
        if not serving.done():
            serving.cancel()
            with suppress(asyncio.CancelledError):
                await serving

    assert closed.is_set()
    assert producer_tasks and all(task.done() for task in producer_tasks)
    assert frames[-1]["cancelled"] is True
    assert services.orchestration.get(turn_id)["state"] == "cancelled"


@pytest.mark.asyncio
@pytest.mark.parametrize("transport", ["asgi_disconnect", "task_cancel"])
async def test_transport_cancellation_closes_stalled_generation(
    streaming_app, monkeypatch, transport
):
    services = streaming_app.state.services
    waiting = asyncio.Event()
    closed = asyncio.Event()
    producer_tasks = []

    async def source(messages, *, model=None):
        producer_tasks.append(asyncio.current_task())
        try:
            waiting.set()
            await asyncio.Event().wait()
            yield {"content": "unreachable", "done": True}
        finally:
            closed.set()

    monkeypatch.setattr(services.provider, "stream_chat", source)
    response = await make_response(streaming_app)
    turn_id = response.headers["X-JARVIS-Turn-ID"]

    async def receive():
        await waiting.wait()
        return {"type": "http.disconnect"}

    async def send(message):
        pass

    version = "2.3" if transport == "asgi_disconnect" else "2.4"
    serving = asyncio.create_task(response(scope(version), receive, send))
    try:
        await asyncio.wait_for(waiting.wait(), 3)
        if transport == "task_cancel":
            serving.cancel()
            with pytest.raises(asyncio.CancelledError):
                await serving
        else:
            await asyncio.wait_for(serving, 3)
    finally:
        if not serving.done():
            serving.cancel()
            with suppress(asyncio.CancelledError):
                await serving

    assert closed.is_set()
    assert producer_tasks and all(task.done() for task in producer_tasks)
    assert services.orchestration.get(turn_id)["state"] == "cancelled"


@pytest.mark.asyncio
@pytest.mark.parametrize("failure_stage", ["headers", "body"])
async def test_send_failure_closes_response_and_cancels_turn(
    streaming_app, monkeypatch, failure_stage
):
    services = streaming_app.state.services
    started = asyncio.Event()
    closed = asyncio.Event()

    async def source(messages, *, model=None):
        started.set()
        try:
            yield {"content": "partial", "done": False}
            await asyncio.Event().wait()
        finally:
            closed.set()

    monkeypatch.setattr(services.provider, "stream_chat", source)
    response = await make_response(streaming_app)
    turn_id = response.headers["X-JARVIS-Turn-ID"]

    async def send(message):
        target = "http.response.start" if failure_stage == "headers" else "http.response.body"
        if message["type"] == target:
            raise OSError("client disconnected")

    with pytest.raises(ClientDisconnect):
        await response(scope(), no_disconnect, send)

    assert services.orchestration.get(turn_id)["state"] == "cancelled"
    if failure_stage == "body":
        assert started.is_set()
        assert closed.is_set()
    else:
        assert not started.is_set()


async def release_deferred_cleanup(serving, release=None):
    if release is not None:
        release.set()
    if not serving.done():
        serving.cancel()
    _, pending = await asyncio.wait({serving}, timeout=3)
    assert not pending
    with suppress(asyncio.CancelledError, Exception):
        serving.result()

    cleanup_tasks = set(api_module._CHAT_STREAM_CLEANUP_TASKS)
    if cleanup_tasks:
        _, pending = await asyncio.wait(cleanup_tasks, timeout=3)
        assert not pending
    await asyncio.sleep(0)
    assert not api_module._CHAT_STREAM_CLEANUP_TASKS


@pytest.mark.asyncio
@pytest.mark.parametrize("cancellation", ["requested", "task_cancel"])
async def test_cancellation_resistant_generation_has_bounded_response_cleanup(
    streaming_app, monkeypatch, cancellation
):
    services = streaming_app.state.services
    waiting = asyncio.Event()
    resisting = asyncio.Event()
    release = asyncio.Event()
    closed = asyncio.Event()
    frames = []
    monkeypatch.setattr(api_module, "_CHAT_STREAM_CLEANUP_TIMEOUT_SECONDS", 0.05)

    async def source(messages, *, model=None):
        try:
            waiting.set()
            while not release.is_set():
                try:
                    await release.wait()
                except asyncio.CancelledError:
                    resisting.set()
            yield {"content": "late reply", "done": True}
        finally:
            closed.set()

    monkeypatch.setattr(services.provider, "stream_chat", source)
    response = await make_response(streaming_app)
    turn_id = response.headers["X-JARVIS-Turn-ID"]

    async def send(message):
        collect_frames(message, frames)

    serving = asyncio.create_task(response(scope(), no_disconnect, send))
    try:
        await asyncio.wait_for(waiting.wait(), 3)
        if cancellation == "requested":
            services.orchestration.request_cancel(turn_id)
        else:
            serving.cancel()

        await asyncio.wait_for(resisting.wait(), 3)
        assert services.orchestration.get(turn_id)["state"] == "cancelled"

        done, _ = await asyncio.wait({serving}, timeout=2)
        assert serving in done
        if cancellation == "task_cancel":
            with pytest.raises(asyncio.CancelledError):
                serving.result()
        else:
            serving.result()
            assert frames[-1]["cancelled"] is True

        assert not closed.is_set()
        assert api_module._CHAT_STREAM_CLEANUP_TASKS
    finally:
        await release_deferred_cleanup(serving, release)

    assert closed.is_set()
    assert services.orchestration.get(turn_id)["state"] == "cancelled"


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", ["complete", "disconnect"])
@pytest.mark.parametrize("late_error", [False, True])
async def test_stalled_provider_close_has_bounded_response_cleanup(
    streaming_app, monkeypatch, outcome, late_error
):
    services = streaming_app.state.services
    closing = asyncio.Event()
    release = asyncio.Event()
    closed = asyncio.Event()
    frames = []
    monkeypatch.setattr(api_module, "_CHAT_STREAM_CLEANUP_TIMEOUT_SECONDS", 0.05)

    class Upstream:
        def __init__(self):
            self.sent = False

        async def __anext__(self):
            if self.sent:
                raise StopAsyncIteration
            self.sent = True
            return {"content": "reply", "done": outcome == "complete"}

        async def aclose(self):
            closing.set()
            await release.wait()
            closed.set()
            if late_error:
                raise RuntimeError("late-private-cleanup-detail")

    monkeypatch.setattr(services.provider, "stream_chat", lambda *args, **kwargs: Upstream())
    response = await make_response(streaming_app)
    turn_id = response.headers["X-JARVIS-Turn-ID"]

    async def send(message):
        if outcome == "disconnect" and message["type"] == "http.response.body":
            raise OSError("client disconnected")
        collect_frames(message, frames)

    serving = asyncio.create_task(response(scope(), no_disconnect, send))
    try:
        await asyncio.wait_for(closing.wait(), 3)
        if outcome == "disconnect":
            assert services.orchestration.get(turn_id)["state"] == "cancelled"

        done, _ = await asyncio.wait({serving}, timeout=2)
        assert serving in done
        if outcome == "disconnect":
            with pytest.raises(ClientDisconnect):
                serving.result()
        else:
            serving.result()
            assert frames[-1]["error"] == "stream_failed"
            assert services.orchestration.get(turn_id)["state"] == "failed"

        assert not closed.is_set()
        assert api_module._CHAT_STREAM_CLEANUP_TASKS
    finally:
        await release_deferred_cleanup(serving, release)

    assert closed.is_set()


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", ["requested", "task_cancel", "cancel_during_close", "complete"])
async def test_cleanup_error_preserves_cancellation_and_hides_provider_details(
    streaming_app, monkeypatch, outcome
):
    services = streaming_app.state.services
    waiting = asyncio.Event()
    closing = asyncio.Event()
    frames = []

    class Upstream:
        def __init__(self):
            self.sent = False

        async def __anext__(self):
            if outcome in {"complete", "cancel_during_close"}:
                if self.sent:
                    raise StopAsyncIteration
                self.sent = True
                return {"content": "reply", "done": True}
            waiting.set()
            await asyncio.Event().wait()
            raise StopAsyncIteration

        async def aclose(self):
            closing.set()
            if outcome == "cancel_during_close":
                services.orchestration.request_cancel(turn_id)
            raise RuntimeError("private-cleanup-detail")

    monkeypatch.setattr(services.provider, "stream_chat", lambda *args, **kwargs: Upstream())
    response = await make_response(streaming_app)
    turn_id = response.headers["X-JARVIS-Turn-ID"]

    async def send(message):
        collect_frames(message, frames)

    serving = asyncio.create_task(response(scope(), no_disconnect, send))
    try:
        if outcome in {"requested", "task_cancel"}:
            await asyncio.wait_for(waiting.wait(), 3)
            if outcome == "requested":
                services.orchestration.request_cancel(turn_id)
            else:
                serving.cancel()

        done, _ = await asyncio.wait({serving}, timeout=3)
        assert serving in done
        if outcome == "task_cancel":
            with pytest.raises(asyncio.CancelledError):
                serving.result()
        else:
            serving.result()
            if outcome == "complete":
                assert frames[-1]["error"] == "stream_failed"
            else:
                assert frames[-1]["cancelled"] is True
                assert "content" not in frames[-1]

        expected_state = "failed" if outcome == "complete" else "cancelled"
        assert services.orchestration.get(turn_id)["state"] == expected_state
        assert closing.is_set()
        assert "private-cleanup-detail" not in json.dumps(frames)
    finally:
        await release_deferred_cleanup(serving)

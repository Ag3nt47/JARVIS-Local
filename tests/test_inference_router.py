from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, suppress

import httpx
import pytest

from jarvis.os_shell.inference_router import (
    InferenceRoute,
    InferenceRouteError,
    InferenceRouter,
    InferenceUnavailable,
    PeerInferenceTarget,
)
from jarvis.providers.ollama import OllamaError, OllamaProvider, OllamaUnavailable

MODEL = "qwen3:4b"
REMOTE_FIRST = InferenceRoute(("mac", "local"))


def frame(content="", *, done=False):
    return {"content": content, "done": done, "model": MODEL}


class Stream:
    def __init__(self, items, *, block=False, close_error=None):
        self.items = iter(items)
        self.block = block
        self.close_error = close_error
        self.closed = False
        self.reads = 0
        self.waiting = asyncio.Event()

    def __aiter__(self):
        return self

    async def __anext__(self):
        await asyncio.sleep(0)
        try:
            item = next(self.items)
        except StopIteration:
            if self.block:
                self.waiting.set()
                await asyncio.Event().wait()
            raise StopAsyncIteration from None
        self.reads += 1
        if isinstance(item, BaseException):
            raise item
        return item

    async def aclose(self):
        self.closed = True
        if self.close_error is not None:
            raise self.close_error


class Provider:
    def __init__(self, name, *, stream=None, error=None, before_open=None):
        self.name = name
        self.stream = stream or Stream([frame(name), frame(done=True)])
        self.error = error
        self.before_open = before_open
        self.calls = []
        self.response = {"message": {"content": name}}

    async def chat(self, messages, *, model=None, tools=None):
        self.calls.append(("chat", messages, model, tools))
        await asyncio.sleep(0)
        if self.error is not None:
            raise self.error
        return self.response

    def stream_chat(self, messages, *, model=None):
        self.calls.append(("stream", messages, model))
        if self.before_open is not None:
            self.before_open()
        if self.error is not None:
            raise self.error
        return self.stream


def make_router(local, peer=None, *, allowed=("mac",), models=(MODEL,), route=None):
    peers = () if peer is None else (PeerInferenceTarget("mac", peer, frozenset(models)),)
    return InferenceRouter(
        local,
        default_model=MODEL,
        peers=peers,
        authorized_peer_ids=allowed,
        default_route=route,
    )


@pytest.mark.asyncio
async def test_default_stays_local_even_when_peer_is_authorized():
    local, peer = Provider("local"), Provider("peer")
    router = make_router(local, peer)
    result = await router.chat([])
    fragments = [part async for part in router.stream_chat([])]
    assert result["inference"] == {"target": "local", "mode": "whole_model"}
    assert all(part["inference"]["target"] == "local" for part in fragments)
    assert peer.calls == []


@pytest.mark.asyncio
async def test_remote_chat_preserves_messages_tools_and_tool_calls():
    local, peer = Provider("local"), Provider("peer")
    peer.response = {
        "message": {"content": "", "tool_calls": [{"function": {"name": "find_files"}}]},
        "inference": {"target": "untrusted"},
    }
    router = make_router(local, peer)
    messages = [{"role": "user", "content": "Find my project"}]
    tools = [{"type": "function", "function": {"name": "find_files"}}]
    result = await router.chat(messages, tools=tools, route=REMOTE_FIRST)
    assert peer.calls[0][1] is messages
    assert peer.calls[0][3] is tools
    assert result["message"] == peer.response["message"]
    assert result["inference"]["target"] == "mac"
    assert local.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("targets", "allowed"),
    [
        (("local", "unknown"), ("mac",)),
        (("local", "mac"), ()),
    ],
)
async def test_entire_route_is_validated_before_any_provider_call(targets, allowed):
    local, peer = Provider("local"), Provider("peer")
    router = make_router(local, peer, allowed=allowed)
    with pytest.raises(InferenceRouteError):
        await router.chat([], route=InferenceRoute(targets))
    assert local.calls == peer.calls == []


@pytest.mark.asyncio
async def test_missing_peer_model_requires_an_explicit_local_fallback():
    local, peer = Provider("local"), Provider("peer")
    router = make_router(local, peer, models=("different-model",))
    with pytest.raises(InferenceRouteError, match="advertises"):
        await router.chat([], route=InferenceRoute(("mac",)))
    assert local.calls == peer.calls == []
    result = await router.chat([], route=REMOTE_FIRST)
    assert result["inference"]["target"] == "local"
    assert peer.calls == []


@pytest.mark.asyncio
async def test_chat_falls_back_only_for_typed_availability_failure():
    local = Provider("local")
    peer = Provider("peer", error=InferenceUnavailable("peer offline"))
    router = make_router(local, peer)
    assert (await router.chat([], route=REMOTE_FIRST))["inference"]["target"] == "local"

    local.calls.clear()
    peer.error = OllamaError("invalid response")
    with pytest.raises(OllamaError, match="invalid response"):
        await router.chat([], route=REMOTE_FIRST)
    assert local.calls == []


@pytest.mark.asyncio
async def test_failed_stream_closes_before_fallback_starts():
    failed = Stream([InferenceUnavailable("peer disconnected")])
    peer = Provider("peer", stream=failed)

    def check_closed():
        assert failed.closed

    local = Provider("local", before_open=check_closed)
    router = make_router(local, peer)
    fragments = [part async for part in router.stream_chat([], route=REMOTE_FIRST)]
    assert all(part["inference"]["target"] == "local" for part in fragments)
    assert local.stream.closed


@pytest.mark.asyncio
@pytest.mark.parametrize("content", ["", "partial"])
async def test_no_fallback_after_any_fragment(content):
    failure = InferenceUnavailable("peer disconnected")
    stream = Stream([frame(content), failure])
    local, peer = Provider("local"), Provider("peer", stream=stream)
    iterator = make_router(local, peer).stream_chat([], route=REMOTE_FIRST)
    try:
        assert (await anext(iterator))["content"] == content
        with pytest.raises(InferenceUnavailable) as caught:
            await anext(iterator)
        assert caught.value is failure
        assert stream.closed
        assert local.calls == []
    finally:
        await iterator.aclose()


@pytest.mark.asyncio
async def test_terminal_content_is_delivered_after_close_without_extra_reads():
    stream = Stream([frame("Hello"), frame(" there", done=True), "unread"])
    local, peer = Provider("local"), Provider("peer", stream=stream)
    iterator = make_router(local, peer).stream_chat([], route=REMOTE_FIRST)
    try:
        assert (await anext(iterator))["content"] == "Hello"
        terminal = await anext(iterator)
        assert terminal["content"] == " there"
        assert terminal["done"] is True
        assert stream.closed
        assert stream.reads == 2
        assert local.calls == []
    finally:
        await iterator.aclose()


@pytest.mark.asyncio
async def test_caller_close_releases_partial_stream_without_fallback():
    stream = Stream([frame("partial")], block=True)
    local, peer = Provider("local"), Provider("peer", stream=stream)
    iterator = make_router(local, peer).stream_chat([], route=REMOTE_FIRST)
    try:
        await anext(iterator)
    finally:
        await iterator.aclose()
    assert stream.closed
    assert local.calls == []


@pytest.mark.asyncio
async def test_cancelled_read_propagates_and_closes_without_fallback():
    stream = Stream([], block=True)
    local, peer = Provider("local"), Provider("peer", stream=stream)
    iterator = make_router(local, peer).stream_chat([], route=REMOTE_FIRST)
    reader = asyncio.create_task(anext(iterator))
    try:
        await asyncio.wait_for(stream.waiting.wait(), timeout=5)
        reader.cancel()
        with pytest.raises(asyncio.CancelledError):
            await reader
        assert stream.closed
        assert local.calls == []
    finally:
        reader.cancel()
        with suppress(asyncio.CancelledError):
            await reader
        await iterator.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "items",
    [
        [],
        [frame("incomplete")],
        [{}],
        [{"content": "", "done": "true"}],
        [{"content": 1, "done": False}],
    ],
)
async def test_malformed_or_incomplete_stream_never_triggers_fallback(items):
    stream = Stream(items)
    local, peer = Provider("local"), Provider("peer", stream=stream)
    router = make_router(local, peer)
    with pytest.raises(InferenceRouteError):
        async for _ in router.stream_chat([], route=REMOTE_FIRST):
            pass
    assert stream.closed
    assert local.calls == []


@pytest.mark.asyncio
async def test_cleanup_failure_does_not_mask_original_failure():
    failure = InferenceUnavailable("lost after partial output")
    stream = Stream(
        [frame("partial"), failure],
        close_error=RuntimeError("cleanup failed"),
    )
    local, peer = Provider("local"), Provider("peer", stream=stream)
    iterator = make_router(local, peer).stream_chat([], route=REMOTE_FIRST)
    try:
        await anext(iterator)
        with pytest.raises(InferenceUnavailable) as caught:
            await anext(iterator)
        assert caught.value is failure
        assert any("cleanup" in note for note in failure.__notes__)
        assert local.calls == []
    finally:
        await iterator.aclose()


@pytest.mark.asyncio
async def test_concurrent_requests_keep_their_targets_independent():
    local, peer = Provider("local"), Provider("peer")
    router = make_router(local, peer)

    async def collect(route):
        return [part async for part in router.stream_chat([], route=route)]

    local_result, peer_result = await asyncio.gather(
        collect(InferenceRoute()),
        collect(InferenceRoute(("mac",))),
    )
    assert {part["inference"]["target"] for part in local_result} == {"local"}
    assert {part["inference"]["target"] for part in peer_result} == {"mac"}
    assert local.stream.closed and peer.stream.closed


@asynccontextmanager
async def local_transport(handler):
    # "tool" in the URL detects accidental toolless retries on connection errors.
    provider = OllamaProvider(
        "http://tool-worker.invalid:11434", MODEL, "embed-model", timeout_seconds=1
    )
    await provider._client.aclose()
    provider._client = httpx.AsyncClient(
        base_url=provider.base_url,
        transport=httpx.MockTransport(handler),
        timeout=1,
    )
    try:
        yield provider
    finally:
        await provider.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize(
    "error_type",
    [
        httpx.ConnectError,
        httpx.ReadTimeout,
        httpx.ReadError,
        httpx.RemoteProtocolError,
    ],
)
async def test_real_local_transport_failure_reaches_peer(error_type, streaming):
    requests = []

    def fail(request):
        requests.append(request)
        raise error_type("worker disconnected", request=request)

    peer = Provider("peer")
    tools = [{"type": "function", "function": {"name": "find_files"}}]
    messages = [{"role": "user", "content": "Find my project"}]
    async with local_transport(fail) as local:
        router = make_router(local, peer)
        route = InferenceRoute(("local", "mac"))
        if streaming:
            result = [item async for item in router.stream_chat(messages, route=route)]
            assert result
            assert all(item["inference"]["target"] == "mac" for item in result)
        else:
            result = await router.chat(messages, tools=tools, route=route)
            assert result["inference"]["target"] == "mac"
            assert peer.calls[0][3] is tools
            assert "tools_supported" not in result

    assert len(requests) == 1
    assert len(peer.calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize(
    "error_type",
    [httpx.DecodingError, httpx.LocalProtocolError],
)
async def test_non_network_request_errors_do_not_trigger_fallback(error_type, streaming):
    requests = []

    def fail(request):
        requests.append(request)
        raise error_type("invalid response or request", request=request)

    peer = Provider("peer")
    async with local_transport(fail) as local:
        router = make_router(local, peer)
        route = InferenceRoute(("local", "mac"))
        with pytest.raises(OllamaError) as caught:
            if streaming:
                async for _ in router.stream_chat([], route=route):
                    pass
            else:
                await router.chat([], route=route)
        assert not isinstance(caught.value, OllamaUnavailable)

    assert len(requests) == 1
    assert peer.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("streaming", [False, True])
@pytest.mark.parametrize("response_kind", [400, 401, 403, 404, 500, "json", "shape"])
async def test_http_and_payload_errors_do_not_trigger_peer_fallback(response_kind, streaming):
    requests = []

    def respond(request):
        requests.append(request)
        if isinstance(response_kind, int):
            return httpx.Response(response_kind, json={"error": "request rejected"})
        if response_kind == "json":
            return httpx.Response(200, content=b"not-json\n")
        return httpx.Response(200, content=b"[]\n")

    peer = Provider("peer")
    async with local_transport(respond) as local:
        router = make_router(local, peer)
        route = InferenceRoute(("local", "mac"))
        with pytest.raises(OllamaError) as caught:
            if streaming:
                async for _ in router.stream_chat([], route=route):
                    pass
            else:
                await router.chat([], route=route)
        assert not isinstance(caught.value, OllamaUnavailable)

    assert len(requests) == 1
    assert peer.calls == []


class DisconnectingBody(httpx.AsyncByteStream):
    def __init__(self, partial):
        self.partial = partial
        self.closed = False

    async def __aiter__(self):
        if self.partial:
            yield b'{"message":{"content":"partial"},"done":false}\n'
        raise httpx.ReadError("worker disconnected")

    async def aclose(self):
        self.closed = True


@pytest.mark.asyncio
@pytest.mark.parametrize("partial", [False, True])
async def test_real_stream_disconnect_fallback_depends_on_prior_output(partial):
    body = DisconnectingBody(partial)

    def respond(request):
        return httpx.Response(200, stream=body)

    def check_closed():
        assert body.closed

    peer = Provider("peer", before_open=check_closed)
    async with local_transport(respond) as local:
        iterator = make_router(local, peer).stream_chat([], route=InferenceRoute(("local", "mac")))
        try:
            if partial:
                first = await anext(iterator)
                assert first["content"] == "partial"
                assert first["inference"]["target"] == "local"
                with pytest.raises(OllamaUnavailable):
                    await anext(iterator)
                assert peer.calls == []
            else:
                fragments = [item async for item in iterator]
                assert fragments
                assert all(item["inference"]["target"] == "mac" for item in fragments)
                assert len(peer.calls) == 1
            assert body.closed
        finally:
            await iterator.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("partial", [False, True])
async def test_cleanup_cancellation_is_never_suppressed(partial):
    items = (
        [frame("partial"), InferenceUnavailable("disconnected")]
        if partial
        else [OllamaError("invalid response")]
    )
    stream = Stream(items, close_error=asyncio.CancelledError())
    local, peer = Provider("local"), Provider("peer", stream=stream)
    iterator = make_router(local, peer).stream_chat([], route=REMOTE_FIRST)
    try:
        if partial:
            await anext(iterator)
        with pytest.raises(asyncio.CancelledError):
            await anext(iterator)
        assert stream.closed
        assert local.calls == []
    finally:
        await iterator.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("late_error", [False, True])
async def test_deferred_terminal_cleanup_remains_owned_and_reports_errors(late_error):
    closing = asyncio.Event()
    release = asyncio.Event()
    cleanup_error = RuntimeError("provider cleanup probe")

    class Upstream:
        def __init__(self):
            self.reads = 0
            self.closed = False

        async def __anext__(self):
            self.reads += 1
            if self.reads != 1:
                raise AssertionError("Unexpected read after terminal")
            return {"content": "last", "done": True}

        async def aclose(self):
            closing.set()
            await release.wait()
            self.closed = True
            if late_error:
                raise cleanup_error

    upstream = Upstream()
    local = Provider("local", stream=upstream)
    peer = Provider("peer")
    iterator = make_router(local, peer).stream_chat([], close_before_terminal=False)
    closer = None
    try:
        terminal = await asyncio.wait_for(anext(iterator), timeout=2)
        assert terminal["done"] is True
        assert terminal["content"] == "last"
        assert upstream.reads == 1
        assert not closing.is_set()
        assert not upstream.closed

        closer = asyncio.create_task(iterator.aclose())
        await asyncio.wait_for(closing.wait(), timeout=2)
        assert not closer.done()

        release.set()
        if late_error:
            with pytest.raises(RuntimeError) as caught:
                await asyncio.wait_for(closer, timeout=2)
            assert caught.value is cleanup_error
        else:
            await asyncio.wait_for(closer, timeout=2)

        assert upstream.closed
        assert upstream.reads == 1
        assert peer.calls == []
    finally:
        release.set()
        if closer is not None:
            await asyncio.wait_for(asyncio.gather(closer, return_exceptions=True), timeout=2)
        await iterator.aclose()
